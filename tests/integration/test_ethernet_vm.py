"""Ethernet policy on the host harness's dedicated emulated PCI NIC."""

import json
import os
import subprocess
import time
from pathlib import Path

import pytest
import yaml
from kavernis.backends.network_runtime import RuntimeVerificationError
from kavernis.core.network import (
    NetworkStatePaths,
    NetworkStateService,
    NetworkStatusKind,
    load_network,
)
from kavernis.core.network_link_status import LinkSettingState
from kavernis.core.network_risk import NetworkRiskAcknowledgementRequired

PERMANENT = "52:54:00:4b:56:01"
CUSTOM = "02:4b:56:00:00:02"
FIXTURE = "ethernet-test"
BOOT_ID = Path("/proc/sys/kernel/random/boot_id")
PERSISTENT = Path("/var/lib/kavernis-ethernet-reboot-test")
SENTINEL = Path("/etc/kavernis/disposable-networkd-test-image")
RUN_MARKER = Path("/run/kavernis-disposable-networkd-test-vm")
PHASE = os.environ.get("KAVERNIS_ETHERNET_REBOOT_PHASE")


def command(*args, check=True):
    return subprocess.run(args, check=check, capture_output=True, text=True, timeout=20)


def setup(root, directory):
    if os.environ.get("KAVERNIS_DISPOSABLE_NETWORKD_VM") != "1":
        pytest.skip("requires the disposable VM gate")
    assert os.geteuid() == 0
    command("systemd-detect-virt", "--vm")
    assert SENTINEL.is_file() and not SENTINEL.is_symlink()
    assert SENTINEL.read_text() == "KAVERNIS_DISPOSABLE_NETWORKD_TEST_IMAGE=1\n"
    assert (PHASE is None and RUN_MARKER.is_file()) or PHASE in ("prepare", "verify")
    assert command("systemctl", "--version").stdout.split()[1] == "257"
    state = NetworkStateService(
        NetworkStatePaths(
            devices_path=root / "devices.yaml",
            interfaces_path=root / "interfaces.yaml",
            routing_path=root / "routing.yaml",
            history_path=root / "history",
            database_path=root / "state.db",
            networkd_path=directory,
            lock_path=root / "network.lock",
        )
    )
    matches = [
        item
        for item in state.inspector.inspect(10).links
        if item.ethernet.permanent_mac == PERMANENT
    ]
    assert len(matches) == 1, "expected the dedicated emulated PCIe Ethernet NIC"
    (nic,) = matches
    assert nic.ethernet_device and nic.driver == "e1000e" and nic.path
    assert all(
        route.get("dev") != nic.name
        for route in json.loads(command("ip", "-j", "route", "show", "default").stdout)
    )
    management = Path("/run/kavernis-network-vm-management-interface")
    assert not management.exists() or management.read_text().strip() != nic.name
    return state, nic


def write(state, name, **settings):
    state.paths.devices_path.write_text(
        yaml.safe_dump(
            {
                "version": 2,
                "devices": [
                    {"id": FIXTURE, "type": "physical", "name": name, **settings},
                ],
            }
        )
    )
    state.paths.interfaces_path.write_text("version: 2\ninterfaces: []\n")


def detailed(state, nic):
    """Driver capabilities cost a subprocess per NIC, so they are requested."""
    snapshot = state.inspector.inspect(10, ethernet=[nic.name])
    return next(link for link in snapshot.links if link.name == nic.name)


def report(state):
    return state.status(load_network(state.paths).files)


def observed(state):
    (device,) = report(state).devices
    assert device.observed is not None
    return device.observed


def reinitialize_udev(name):
    # This fixture is already held administratively down. Send a single add
    # event to its exact sysfs path, using the procedure documented by systemd.
    command("udevadm", "control", "--reload")
    command("udevadm", "trigger", "--action=add", "--settle", f"/sys/class/net/{name}")


def clean(state, name):
    directory = state.paths.networkd_path
    for path in directory.glob(f"10-kavernis-{FIXTURE}.*"):
        path.unlink()
    for path in directory.glob(f"10-kavernis-{FIXTURE}-*.link"):
        path.unlink()
    command("networkctl", "reload")
    command("ip", "link", "set", name, "down")
    reinitialize_udev(name)
    command("ip", "link", "set", name, "address", PERMANENT)


@pytest.fixture
def dedicated_nic(tmp_path):
    state, nic = setup(tmp_path, Path("/run/systemd/network"))
    assert not list(state.paths.networkd_path.glob("10-kavernis-*"))
    try:
        yield state, nic
    finally:
        clean(state, nic.name)


@pytest.fixture
def production_nic(tmp_path):
    """The default production directory, which the other tests avoid."""
    state, nic = setup(tmp_path, Path("/etc/systemd/network"))
    assert not list(state.paths.networkd_path.glob("10-kavernis-*"))
    try:
        yield state, nic
    finally:
        clean(state, nic.name)


def test_policy_in_the_production_directory_is_selected_by_udev(production_nic):
    state, nic = production_nic
    write(state, nic.name, enabled=False, mac_address=CUSTOM)
    state.apply(confirmed=True)
    reinitialize_udev(nic.name)
    active = observed(state)
    assert active.link_file.startswith("/etc/systemd/network/10-kavernis-")
    assert active.mac_address == CUSTOM and active.admin_up is False
    assert report(state).kind is NetworkStatusKind.IN_SYNC


def test_ethernet_selection_activation_and_release(dedicated_nic):
    state, nic = dedicated_nic
    write(state, nic.name, enabled=True)
    state.apply(confirmed=True)
    enabled_revision = report(state).applied_revision
    assert observed(state).admin_up is True
    # networkd 257 selected the file whose [Match] names the hardware.
    network = state.paths.networkd_path / f"10-kavernis-{FIXTURE}.network"
    assert network.read_text().startswith(
        f"[Match]\nName={nic.name}\nPath={nic.path}\nPermanentMACAddress={PERMANENT}\n"
    )
    assert observed(state).network_file == str(network)
    # Administrative activation completes before the emulated PHY negotiates.
    deadline = time.monotonic() + 8
    active = observed(state)
    while (active.carrier is not True or active.kernel_operstate != "UP") and (
        time.monotonic() < deadline
    ):
        time.sleep(0.1)
        active = observed(state)
    assert active.carrier is True
    assert active.kernel_operstate == "UP"
    write(state, nic.name, enabled=False, mac_address=CUSTOM)
    with pytest.raises(NetworkRiskAcknowledgementRequired):
        state.apply()
    candidate = state.apply(confirmed=True)
    filename = next(item for item in candidate.files if item.endswith(".link"))
    active = observed(state)
    # The kernel reports no carrier for an administratively down interface.
    assert active.admin_up is False and active.carrier is None
    assert active.kernel_operstate == "DOWN"
    assert active.mac_address == PERMANENT
    assert active.ethernet.permanent_mac == PERMANENT
    assert report(state).kind is NetworkStatusKind.LINK_ACTIVATION_PENDING
    assert active.statistics.rx_bytes is not None
    assert active.statistics.tx_packets is not None
    reinitialize_udev(nic.name)
    active = observed(state)
    assert active.link_file == str(state.paths.networkd_path / filename)
    assert active.mac_address == CUSTOM and active.ethernet.permanent_mac == PERMANENT
    assert active.ethernet.autonegotiation is not None
    assert report(state).kind is NetworkStatusKind.IN_SYNC
    assert enabled_revision
    state.rollback(enabled_revision, confirmed=True)
    assert not list(state.paths.networkd_path.glob("*.link"))
    assert observed(state).mac_address == CUSTOM
    assert observed(state).admin_up is True
    assert report(state).kind is NetworkStatusKind.LINK_ACTIVATION_PENDING


def test_network_policy_for_other_hardware_is_not_selected(dedicated_nic):
    state, nic = dedicated_nic
    write(state, nic.name, enabled=True)
    state.apply(confirmed=True)
    network = state.paths.networkd_path / f"10-kavernis-{FIXTURE}.network"
    other = network.read_text().replace(
        f"PermanentMACAddress={PERMANENT}", "PermanentMACAddress=52:54:00:99:99:99"
    )
    network.write_text(other)
    command("networkctl", "reload")
    deadline = time.monotonic() + 8
    while observed(state).network_file == str(network) and (
        time.monotonic() < deadline
    ):
        time.sleep(0.1)
    # Name alone no longer selects the policy: another NIC cannot receive it.
    assert observed(state).network_file != str(network)


def test_networkd_failure_preserves_ethernet_baseline(dedicated_nic, monkeypatch):
    state, nic = dedicated_nic
    write(state, nic.name, enabled=True)
    state.apply(confirmed=True)
    baseline = state.store.get_domain_state("network")
    record = state.store.record_successful_apply

    def fail_before_record(*args, **kwargs):
        assert observed(state).admin_up is False
        assert list(state.paths.networkd_path.glob(f"10-kavernis-{FIXTURE}-*.link"))
        raise RuntimeVerificationError("injected post-activation failure")

    write(state, nic.name, enabled=False, mac_address=CUSTOM)
    monkeypatch.setattr(state.store, "record_successful_apply", fail_before_record)
    with pytest.raises(RuntimeVerificationError, match="injected"):
        state.apply(confirmed=True)
    assert observed(state).admin_up is True
    assert not list(state.paths.networkd_path.glob(f"10-kavernis-{FIXTURE}-*.link"))
    assert state.store.get_domain_state("network") == baseline
    monkeypatch.setattr(state.store, "record_successful_apply", record)
    state.apply(confirmed=True)
    assert observed(state).admin_up is False


def test_forced_mode_and_wake_disable_when_emulated(dedicated_nic):
    state, nic = dedicated_nic
    capabilities = detailed(state, nic).ethernet
    if (
        capabilities.supported_modes is None
        or (100, "full") not in capabilities.supported_modes
    ):
        pytest.skip("e1000e does not report a supported 100 Mb/s full-duplex mode")
    write(
        state,
        nic.name,
        enabled=False,
        ethernet={
            "autonegotiation": False,
            "speed": 100,
            "duplex": "full",
            "wake_on_lan": False,
        },
    )
    state.apply(confirmed=True)
    reinitialize_udev(nic.name)
    write(
        state,
        nic.name,
        enabled=True,
        ethernet={
            "autonegotiation": False,
            "speed": 100,
            "duplex": "full",
            "wake_on_lan": False,
        },
    )
    state.apply(confirmed=True)
    (device,) = report(state).devices
    settings = {setting.property: setting.state for setting in device.settings}
    for key in ("autonegotiation", "speed", "duplex", "wake_on_lan"):
        assert settings[f"ethernet.{key}"] is LinkSettingState.MATCHES


def test_magic_packet_policy_when_emulated(dedicated_nic):
    state, nic = dedicated_nic
    supported = detailed(state, nic).ethernet.supported_wake_modes
    if supported is None or "g" not in supported:
        pytest.skip("e1000e does not expose magic-packet support on this virtual NIC")
    write(state, nic.name, enabled=False, ethernet={"wake_on_lan": True})
    state.apply(confirmed=True)
    reinitialize_udev(nic.name)
    assert observed(state).ethernet.wake_modes == "g"


@pytest.mark.skipif(PHASE is None, reason="two-phase Ethernet reboot scenario")
def test_ethernet_reboot():
    state, nic = setup(PERSISTENT, Path("/usr/local/lib/systemd/network"))
    marker = PERSISTENT / "boot-id"
    if PHASE == "prepare":
        PERSISTENT.mkdir()
        assert not list(state.paths.networkd_path.glob("10-kavernis-*"))
        write(state, nic.name, enabled=False, mac_address=CUSTOM)
        state.apply(confirmed=True)
        assert report(state).kind is NetworkStatusKind.LINK_ACTIVATION_PENDING
        marker.write_text(BOOT_ID.read_text())
    else:
        try:
            assert marker.read_text() != BOOT_ID.read_text()
            assert nic.admin_up is False
            assert nic.mac_address == CUSTOM and nic.ethernet.permanent_mac == PERMANENT
            assert report(state).kind is NetworkStatusKind.IN_SYNC
        finally:
            clean(state, nic.name)
