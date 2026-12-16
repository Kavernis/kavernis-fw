"""A scripted Ethernet host for transaction tests. Not a Linux observation."""

import subprocess
from dataclasses import replace

import pytest
import yaml
from kavernis.backends import network_links, networkd
from kavernis.backends.ethernet import EthernetObservation
from kavernis.backends.network_runtime import NetworkRuntimeSnapshot, RuntimeLink
from kavernis.core.network import load_network
from network_helpers import physical, service, write_desired

PERMANENT = "52:54:00:11:22:33"
CUSTOM = "02:11:22:33:44:55"
PATH = "pci-0000:01:00.0"
STOCK = "/usr/lib/systemd/network/99-default.link"


class PhysicalHost:
    """One managed Ethernet NIC, eth1, plus optional neighbours.

    Driver details are returned only for links named in the requested scope, like
    the real inspector, so a caller that forgets the scope sees unknown values.
    """

    def __init__(self, state):
        self.state = state
        self.mac = PERMANENT
        self.permanent = PERMANENT
        self.path = PATH
        self.selected = STOCK
        self.missing = False
        self.wake: str | None = None
        self.supported_modes = None
        self.autoneg_only_speeds = frozenset()
        self.ethernet_device = True
        self.hide_ethernet = False
        self.admin_up: bool | None = None  # a hand-made override
        self.dropins: tuple[str, ...] | None = ()
        self.others: list[RuntimeLink] = []
        self.scopes: list[tuple[str, ...]] = []

    def inspect(self, timeout, ethernet=()):
        self.scopes.append(tuple(sorted(ethernet)))
        directory = self.state.paths.networkd_path
        others = tuple(self._configured(item) for item in self.others)
        if self.missing:
            return NetworkRuntimeSnapshot(others)
        config = directory / "10-kavernis-lan-nic.network"
        content = config.read_text() if config.exists() else ""
        up = "ActivationPolicy=always-down" not in content
        if self.admin_up is not None:
            up = self.admin_up
        addresses = frozenset(
            line.removeprefix("Address=")
            for line in content.splitlines()
            if line.startswith("Address=")
        )
        detailed = "eth1" in ethernet and not self.hide_ethernet
        return NetworkRuntimeSnapshot(
            (
                RuntimeLink(
                    "eth1",
                    ifindex=5,
                    path=self.path if self.ethernet_device else None,
                    ethernet_device=self.ethernet_device,
                    ethernet=EthernetObservation(
                        permanent_mac=self.permanent,
                        wake_modes=self.wake if detailed else None,
                        supported_modes=self.supported_modes if detailed else None,
                        autoneg_only_speeds=self.autoneg_only_speeds,
                    ),
                    link_file=self.selected,
                    link_dropins=self.dropins,
                    mac_address=self.mac,
                    admin_up=up,
                    carrier=True if up else None,
                    network_file=str(config),
                    setup_state="configured",
                    addresses=addresses,
                    configured_static_addresses=addresses,
                ),
                *others,
            )
        )

    def _configured(self, link):
        """Report the `.network` file networkd would select for another NIC."""
        directory = self.state.paths.networkd_path
        for path in sorted(directory.glob("10-kavernis-*.network")):
            if f"\nName={link.name}\n" in path.read_text():
                return replace(link, network_file=str(path))
        return link


def neighbour(name="eth2", permanent="52:54:00:aa:bb:cc", mac=None, path=None):
    """Another Ethernet NIC. permanent=None models an unobservable one."""
    return RuntimeLink(
        name,
        ifindex=9,
        path=path or "pci-0000:02:00.0",
        ethernet_device=True,
        ethernet=EthernetObservation(permanent_mac=permanent),
        mac_address=mac or permanent,
        setup_state="configured",
    )


@pytest.fixture
def physical_host(tmp_path, monkeypatch):
    monkeypatch.setattr(network_links, "_SYSTEM_DIRECTORIES", ())
    state = service(tmp_path)
    write_desired(state.paths.devices_path.parent)
    host = PhysicalHost(state)
    state.inspector = host
    calls = []

    def reload(_, *, check):
        calls.append(check)
        return subprocess.CompletedProcess(["networkctl", "reload"], 0, "", "")

    monkeypatch.setattr(networkd.NativeNetworkdOperations, "reload", reload)
    return state, host, calls


def write_settings(state, **settings):
    state.paths.devices_path.write_text(
        yaml.safe_dump(
            {
                "version": 2,
                "devices": [physical("lan-nic", "eth1") | settings],
            }
        )
    )


def status(state):
    return state.status(load_network(state.paths).files)


def install(state, **settings):
    """Apply settings and return the installed `.link` name, if any."""
    write_settings(state, **settings)
    state.apply(confirmed=True)
    links = sorted(state.paths.networkd_path.glob("10-kavernis-*.link"))
    return links[0].name if links else None


def reinitialize(state, host, name, mac=None):
    """What udev does for a NIC: select the installed file and set its MAC."""
    host.selected = str(state.paths.networkd_path / name)
    if mac is not None:
        host.mac = mac
