import subprocess
from dataclasses import replace

import pytest
import yaml
from kavernis.backends import ethernet, network_links, networkd
from kavernis.backends.ethernet import EthernetObservation
from kavernis.backends.network_links import EthernetIdentity, recorded_links
from kavernis.backends.network_runtime import (
    NetworkRuntimeSnapshot,
    RuntimeLink,
    RuntimeVerificationError,
    parse_snapshot,
)
from kavernis.core.network import NetworkStatusKind, load_network, plan_network
from kavernis.core.network_risk import NetworkRiskAcknowledgementRequired
from network_helpers import desired, physical, service, write_desired
from pydantic import ValidationError

PERMANENT = "52:54:00:11:22:33"
CUSTOM = "02:11:22:33:44:55"
PATH = "pci-0000:01:00.0"
STOCK = "/usr/lib/systemd/network/99-default.link"


@pytest.mark.parametrize(
    "settings",
    [
        {"mac_address": "00:00:00:00:00:00"},
        {"mac_address": "ff:ff:ff:ff:ff:ff"},
        {"mac_address": "01:11:22:33:44:55"},
        {"mac_address": "02:11:22:33:44"},
        {"mac_address": "02:11:22:33:44:gg"},
        {"mac_address": "02-11-22-33-44-55"},
        {"mac_address": None},
        {"enabled": "true"},
        {"enabled": None},
        {"ethernet": None},
        {"ethernet": {"wake_on_lan": 1}},
        {"ethernet": {"autonegotiation": "false"}},
        {"ethernet": {"duplex": "auto"}},
        {"ethernet": {"speed": 1000}},
        {"ethernet": {"autonegotiation": True, "duplex": "half"}},
        {"ethernet": {"autonegotiation": False, "speed": -10}},
        {"ethernet": {"autonegotiation": False, "speed": "1000"}},
        {"ethernet": {"autonegotiation": False, "speed": True}},
        {"ethernet": {"unknown": False}},
        {"unknown": False},
    ],
)
def test_rejects_invalid_physical_settings(settings):
    with pytest.raises(ValidationError):
        desired([physical() | settings])


@pytest.mark.parametrize(
    "virtual",
    [
        {
            "id": "v",
            "name": "vlan10",
            "type": "vlan",
            "vlan": {"parent": "nic", "tag": 10},
        },
        {"id": "v", "name": "br0", "type": "bridge", "bridge": {"members": ["nic"]}},
    ],
)
@pytest.mark.parametrize(
    "setting",
    [
        {"mac_address": CUSTOM},
        {"enabled": True},
        {"ethernet": {"wake_on_lan": False}},
    ],
)
def test_physical_only_fields(virtual, setting):
    with pytest.raises(ValidationError):
        desired([physical(), virtual | setting])


def test_native_rendering_is_narrow_and_leaves_omitted_properties_unmanaged():
    config = desired(
        [
            physical()
            | {
                "enabled": False,
                "mac_address": "02:11:22:33:44:AA",
                "ethernet": {"autonegotiation": False, "speed": 2500, "duplex": "full"},
            }
        ]
    )
    binding = {"nic": EthernetIdentity(PATH, PERMANENT)}
    candidate = plan_network(config, binding)
    assert candidate == plan_network(config, binding)
    (link,) = [name for name in candidate.files if name.endswith(".link")]
    assert link < "99-default.link"
    content = candidate.files[link]
    assert content.startswith(
        f"[Match]\nType=ether\nPath={PATH}\nPermanentMACAddress={PERMANENT}\n\n"
    )
    assert "MACAddress=02:11:22:33:44:aa\n" in content
    assert "AutoNegotiation=no\nBitsPerSecond=2500000000\nDuplex=full\n" in content
    assert "WakeOnLan=" not in content and "MACAddressPolicy=" not in content
    assert (
        "ActivationPolicy=always-down\n" in candidate.files["10-kavernis-nic.network"]
    )
    assert ".link" not in "".join(plan_network(desired([physical()])).files)
    for enabled, native in ((True, "magic"), (False, "off")):
        wake = plan_network(
            desired([physical() | {"ethernet": {"wake_on_lan": enabled}}]), binding
        )
        (policy,) = [
            data for name, data in wake.files.items() if name.endswith(".link")
        ]
        assert f"WakeOnLan={native}\n" in policy
        assert (
            "AutoNegotiation=" not in policy
            and "MACAddress=" not in policy.split("[Link]")[1]
        )
    with pytest.raises(networkd.NetworkdValidationError):
        networkd.validate(
            networkd.NetworkdConfiguration({link: content.replace(PATH, "*")})
        )


def test_typed_observation_reports_distinct_admin_carrier_and_counters():
    (link,) = parse_snapshot(
        [
            {
                "ifindex": 2,
                "ifname": "eth1",
                "link_type": "ether",
                "flags": ["UP"],
                "operstate": "DOWN",
                "address": CUSTOM,
                "mtu": 9000,
                "stats64": {
                    "rx": {"bytes": 2**40, "packets": 5, "errors": 0, "dropped": 7},
                    "tx": {"bytes": 500, "packets": 0, "errors": 3},
                },
            }
        ],
        [],
        [],
        [],
        {
            "Interfaces": [
                {
                    "Index": 2,
                    "Name": "eth1",
                    "Type": "ether",
                    "Driver": "e1000",
                    "OperationalState": "no-carrier",
                    "AdministrativeState": "configured",
                    "PermanentHardwareAddress": [82, 84, 0, 17, 34, 51],
                    "Path": PATH,
                }
            ]
        },
    ).links
    assert link.admin_up is True and link.carrier is False
    assert link.kernel_operstate == "DOWN" and link.networkd_operstate == "no-carrier"
    assert link.setup_state == "configured" and link.driver == "e1000"
    assert link.mac_address == CUSTOM and link.ethernet.permanent_mac == PERMANENT
    assert link.statistics.rx_bytes == 2**40 and link.statistics.rx_errors == 0
    assert link.statistics.rx_dropped == 7 and link.statistics.tx_dropped is None


def test_ethtool_parses_fields_and_degrades_on_permission_or_missing_sysfs(
    tmp_path, monkeypatch
):
    parsed = ethernet.parse_ethtool(
        "Settings for eth1:\n"
        "\tSupported link modes: 10baseT/Half 10baseT/Full\n"
        "\t                      100baseT/Full\n"
        "\tSpeed: 100Mb/s\n\tDuplex: Full\n\tAuto-negotiation: off\n"
        "\tSupports Wake-on: pg\n\tWake-on: g\n",
        PERMANENT,
    )
    assert parsed.speed == 100 and parsed.duplex == "full"
    assert parsed.autonegotiation is False and parsed.wake_modes == "g"
    assert parsed.supported_modes == {(10, "half"), (10, "full"), (100, "full")}
    device = tmp_path / "eth1"
    device.mkdir()
    (device / "ifindex").write_text("2\n")

    def denied(*args, **kwargs):
        raise PermissionError("ethtool unavailable")

    monkeypatch.setattr(ethernet.subprocess, "run", denied)
    assert ethernet.observe_ethernet("eth1", 2, PERMANENT, 1, tmp_path) == (
        EthernetObservation(permanent_mac=PERMANENT)
    )
    assert (
        ethernet.observe_ethernet("eth1", 3, PERMANENT, 1, tmp_path)
        == EthernetObservation()
    )


class PhysicalHost:
    def __init__(self, state):
        self.state = state
        self.mac = PERMANENT
        self.permanent = PERMANENT
        self.selected = STOCK
        self.missing = False

    def inspect(self, timeout):
        if self.missing:
            return NetworkRuntimeSnapshot(())
        directory = self.state.paths.networkd_path
        config = directory / "10-kavernis-lan-nic.network"
        content = config.read_text() if config.exists() else ""
        up = "ActivationPolicy=always-down" not in content
        addresses = frozenset(
            line.removeprefix("Address=")
            for line in content.splitlines()
            if line.startswith("Address=")
        )
        return NetworkRuntimeSnapshot(
            (
                RuntimeLink(
                    "eth1",
                    ifindex=5,
                    path=PATH,
                    ethernet_device=True,
                    ethernet=EthernetObservation(permanent_mac=self.permanent),
                    link_file=self.selected,
                    mac_address=self.mac,
                    admin_up=up,
                    carrier=up,
                    network_file=str(config),
                    setup_state="configured",
                    addresses=addresses,
                    configured_static_addresses=addresses,
                ),
            )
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


def test_physical_transaction_pending_drift_rollback_and_release(physical_host):
    state, host, calls = physical_host
    state.apply(confirmed=True)
    original = status(state).applied_revision
    write_settings(state, enabled=False, mac_address=CUSTOM)
    _, transition, risk = state.preview(load_network(state.paths))
    assert risk.requires_confirmation
    assert [
        (change.property, change.affected) for change in transition.physical_changes
    ] == [
        ("enabled", ("interface lan",)),
        ("mac_address", ("interface lan",)),
    ]
    with pytest.raises(NetworkRiskAcknowledgementRequired):
        state.apply()
    assert calls == [True] and not list(state.paths.networkd_path.glob("*.link"))
    state.apply(confirmed=True)
    assert status(state).kind is NetworkStatusKind.LINK_ACTIVATION_PENDING
    applied = state.store.get_domain_state("network")
    ((name, identity),) = recorded_links(applied.artifact_contents).values()
    assert identity == EthernetIdentity(PATH, PERMANENT)
    managed = state.paths.networkd_path / name
    host.selected = str(managed)
    assert status(state).kind is NetworkStatusKind.LINK_VERIFICATION_FAILED
    host.mac = CUSTOM
    assert status(state).kind is NetworkStatusKind.IN_SYNC
    managed.write_text("external edit")
    assert status(state).kind is NetworkStatusKind.DRIFT_DETECTED
    state.apply(confirmed=True)
    assert managed.read_bytes() == applied.artifact_contents[name]
    assert original
    state.rollback(original, confirmed=True)
    assert not managed.exists() and host.mac == CUSTOM
    assert status(state).kind is NetworkStatusKind.LINK_ACTIVATION_PENDING


def test_foreign_policies_and_ethernet_identity_mismatch(physical_host):
    state, host, calls = physical_host
    state.apply(confirmed=True)
    write_settings(state, mac_address=CUSTOM)
    directory = state.paths.networkd_path
    unrelated = directory / "20-unrelated.link"
    unrelated.write_text("[Match]\nPath=pci-0000:02:00.0\n[Link]\nWakeOnLan=magic\n")
    conflict = directory / "90-late.link"
    conflict.write_text("[Match]\nOriginalName=*\n[Link]\nWakeOnLan=off\n")
    with pytest.raises(ValueError, match=r"conflicting .link policy .*90-late"):
        state.apply(confirmed=True)
    assert calls == [True] and conflict.exists()
    conflict.unlink()
    state.apply(confirmed=True)
    host.permanent = "52:54:00:22:33:44"
    with pytest.raises(ValueError, match="identity mismatch"):
        state.apply(confirmed=True)
    assert "pci-0000:02:00.0" in unrelated.read_text()
    assert calls == [True, True]


def test_runtime_failure_and_unavailable_nic_preserve_receipt(physical_host):
    state, host, _ = physical_host
    state.apply(confirmed=True)
    old = state.store.get_domain_state("network")
    write_settings(state, mac_address=CUSTOM)
    candidate, _, _ = state.preview(load_network(state.paths))
    host.selected = str(
        state.paths.networkd_path
        / next(name for name in candidate.files if name.endswith(".link"))
    )
    with pytest.raises(RuntimeVerificationError, match="Ethernet verification failed"):
        state.apply(confirmed=True)
    assert state.store.get_domain_state("network") == old
    assert not list(state.paths.networkd_path.glob("*.link"))
    host.missing = True
    assert status(state).devices[0].observed is None


def test_known_unsupported_mode_is_refused_before_mutation(physical_host, monkeypatch):
    state, host, calls = physical_host
    inspect = host.inspect

    def with_capabilities(timeout):
        (link,) = inspect(timeout).links
        return NetworkRuntimeSnapshot(
            (
                replace(
                    link,
                    ethernet=replace(
                        link.ethernet,
                        supported_modes=frozenset({(1000, "full"), (100, "half")}),
                    ),
                ),
            )
        )

    monkeypatch.setattr(host, "inspect", with_capabilities)
    write_settings(
        state, ethernet={"speed": 1000, "duplex": "half", "autonegotiation": False}
    )
    with pytest.raises(ValueError, match="no requested speed/duplex mode"):
        state.apply(confirmed=True)
    assert not calls and not state.paths.networkd_path.exists()


def test_managed_link_drop_in_is_refused(physical_host):
    state, _, calls = physical_host
    state.apply(confirmed=True)
    write_settings(state, mac_address=CUSTOM)
    candidate, _, _ = state.preview(load_network(state.paths))
    name = next(name for name in candidate.files if name.endswith(".link"))
    dropin = state.paths.networkd_path / f"{name}.d/99-override.conf"
    dropin.parent.mkdir()
    dropin.write_text("[Match]\nPath=\nPermanentMACAddress=\n")
    with pytest.raises(ValueError, match="conflicting .link drop-ins"):
        state.apply(confirmed=True)
    assert calls == [True] and dropin.exists()
