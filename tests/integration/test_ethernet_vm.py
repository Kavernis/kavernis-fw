"""Ethernet policy on the host harness's dedicated emulated PCI NIC."""

import json
import os
import subprocess
import time
from pathlib import Path

import pytest
import yaml
from kavernis.backends import networkd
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
SPARE_MAC = "52:54:00:4b:56:02"
CUSTOM = "02:4b:56:00:00:02"
FIXTURE = "ethernet-test"
BOOT_ID = Path("/proc/sys/kernel/random/boot_id")
PERSISTENT = Path("/var/lib/kavernis-ethernet-reboot-test")
SENTINEL = Path("/etc/kavernis/disposable-networkd-test-image")
RUN_MARKER = Path("/run/kavernis-disposable-networkd-test-vm")
PHASE = os.environ.get("KAVERNIS_ETHERNET_REBOOT_PHASE")


def command(*args, check=True):
    return subprocess.run(args, check=check, capture_output=True, text=True, timeout=20)


def setup(root, directory, permanent=PERMANENT):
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
        if item.ethernet.permanent_mac == permanent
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


def kernel_link(state, name):
    return next(link for link in state.inspector.inspect(10).links if link.name == name)


def management_name():
    routes = json.loads(command("ip", "-j", "route", "show", "default").stdout)
    (name,) = {route["dev"] for route in routes}
    marker = Path("/run/kavernis-network-vm-management-interface")
    if marker.is_file():
        assert name == marker.read_text().strip()
    return name


def reinitialize_udev(name):
    # This fixture is already held administratively down. Send a single add
    # event to its exact sysfs path, using the procedure documented by systemd.
    command("udevadm", "control", "--reload")
    command("udevadm", "trigger", "--action=add", "--settle", f"/sys/class/net/{name}")


def clean(state, name, device_id=FIXTURE, permanent=PERMANENT):
    directory = state.paths.networkd_path
    for path in directory.glob(f"10-kavernis-{device_id}.*"):
        path.unlink()
    for path in directory.glob(f"10-kavernis-{device_id}-*.link"):
        path.unlink()
    command("networkctl", "reload")
    (fixture,) = [
        item
        for item in state.inspector.inspect(10).links
        if item.ethernet.permanent_mac == permanent
    ]
    assert fixture.name == name, f"fixture name was not restored: {fixture.name}"
    command("ip", "link", "set", name, "down")
    reinitialize_udev(name)
    command("ip", "link", "set", name, "address", permanent)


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
    assert not state.backend.installed_artifacts(state.paths.networkd_path), (
        "the golden image management policy must be outside the Kavernis namespace"
    )
    try:
        yield state, nic
    finally:
        clean(state, nic.name)


def test_policy_in_the_production_directory_is_selected_by_udev(production_nic):
    state, nic = production_nic
    management = kernel_link(state, management_name())
    write(state, nic.name, enabled=False, mac_address=CUSTOM)
    state.apply(confirmed=True)
    reinitialize_udev(nic.name)
    active = observed(state)
    assert active.link_file.startswith("/etc/systemd/network/10-kavernis-")
    assert active.network_file == f"/etc/systemd/network/10-kavernis-{FIXTURE}.network"
    assert active.mac_address == CUSTOM and active.admin_up is False
    assert report(state).kind is NetworkStatusKind.IN_SYNC
    current_management = kernel_link(state, management_name())
    assert current_management.ifindex == management.ifindex
    assert current_management.mac_address == management.mac_address
    assert current_management.admin_up is True
    assert current_management.network_file == management.network_file
    policy = Path(active.link_file)
    original = policy.read_bytes()
    policy.write_bytes(original + b"# external edit\n")
    assert report(state).kind is NetworkStatusKind.DRIFT_DETECTED
    state.apply(confirmed=True)
    assert policy.read_bytes() == original
    assert report(NetworkStateService(state.paths)).kind is NetworkStatusKind.IN_SYNC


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


@pytest.mark.parametrize("selector", ["PermanentMACAddress", "Path"])
def test_network_policy_for_other_hardware_is_not_selected(production_nic, selector):
    state, nic = production_nic
    write(state, nic.name, enabled=True)
    state.apply(confirmed=True)
    network = state.paths.networkd_path / f"10-kavernis-{FIXTURE}.network"
    expected, different = {
        "PermanentMACAddress": (PERMANENT, SPARE_MAC),
        "Path": (nic.path, "pci-0000:7f:00.0"),
    }[selector]
    other = network.read_text().replace(
        f"{selector}={expected}", f"{selector}={different}"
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


def test_replacement_refusal_then_release_and_missing_nic_retirement(production_nic):
    state, nic = production_nic
    _, spare = setup(
        state.paths.devices_path.parent, state.paths.networkd_path, SPARE_MAC
    )
    directory = state.paths.networkd_path
    write(state, nic.name, enabled=False, mac_address=CUSTOM)
    state.apply(confirmed=True)
    reinitialize_udev(nic.name)
    baseline = state.store.get_domain_state("network")
    assert baseline and baseline.artifact_contents
    old_name = "kv-eth-removed"
    assert not Path(f"/sys/class/net/{old_name}").exists()
    command("ip", "link", "set", spare.name, "down")
    command("ip", "link", "set", nic.name, "name", old_name)
    try:
        command("ip", "link", "set", spare.name, "name", nic.name)
        try:
            reinitialize_udev(nic.name)
            assert kernel_link(state, nic.name).link_file.endswith("/99-default.link")
            command("ip", "link", "set", nic.name, "up")
            command("networkctl", "reload")
            replacement = kernel_link(state, nic.name)
            assert replacement.ethernet.permanent_mac == SPARE_MAC
            assert replacement.path == spare.path and replacement.path != nic.path
            assert replacement.admin_up is True and replacement.carrier is False
            assert replacement.network_file != str(
                directory / f"10-kavernis-{FIXTURE}.network"
            )
            assert replacement.mac_address == SPARE_MAC
            with pytest.raises(ValueError, match="applied Ethernet identity mismatch"):
                state.apply(confirmed=True)
            assert state.store.get_domain_state("network") == baseline
            for name, content in baseline.artifact_contents.items():
                assert (directory / name).read_bytes() == content

            write(state, nic.name)
            state.apply(confirmed=True)
            assert not list(directory.glob(f"10-kavernis-{FIXTURE}-*.link"))
            assert (
                "PermanentMACAddress="
                not in (directory / f"10-kavernis-{FIXTURE}.network").read_text()
            )
            assert observed(state).mac_address == SPARE_MAC
        finally:
            command("ip", "link", "set", nic.name, "down")
            (replacement,) = json.loads(
                command("ip", "-j", "link", "show", "dev", nic.name).stdout
            )
            # A second udev add can now record the predictable PCI name as an
            # alternative. Release that name on this fixture before restoring it.
            if spare.name in replacement.get("altnames", []):
                command(
                    "ip",
                    "link",
                    "property",
                    "del",
                    "dev",
                    nic.name,
                    "altname",
                    spare.name,
                )
            command("ip", "link", "set", nic.name, "name", spare.name)
        write(state, spare.name)
        desired = yaml.safe_load(state.paths.devices_path.read_text())
        desired["devices"][0]["id"] = f"{FIXTURE}-spare"
        state.paths.devices_path.write_text(yaml.safe_dump(desired))
        state.apply(confirmed=True)
        assert not (directory / f"10-kavernis-{FIXTURE}.network").exists()
        assert observed(state).network_file == str(
            directory / f"10-kavernis-{FIXTURE}-spare.network"
        )
    finally:
        (directory / f"10-kavernis-{FIXTURE}-spare.network").unlink(missing_ok=True)
        command("ip", "link", "set", spare.name, "down")
        command("ip", "link", "set", old_name, "name", nic.name)
        command("networkctl", "reload")


def test_observed_mac_collision_is_refused_before_installation(production_nic):
    state, nic = production_nic
    setup(state.paths.devices_path.parent, state.paths.networkd_path, SPARE_MAC)
    write(state, nic.name, mac_address=SPARE_MAC)
    with pytest.raises(ValueError, match="already used by the NIC"):
        state.apply(confirmed=True)
    assert not state.backend.installed_artifacts(state.paths.networkd_path)
    write(state, nic.name, mac_address=PERMANENT)
    state.apply(confirmed=True)
    assert state.store.get_domain_state("network") is not None


def test_unrelated_route_applies_during_live_wake_divergence(production_nic):
    state, nic = production_nic
    write(state, nic.name, enabled=False, ethernet={"wake_on_lan": True})
    state.apply(confirmed=True)
    reinitialize_udev(nic.name)
    assert observed(state).ethernet.wake_modes == "g"
    write(state, nic.name, enabled=True, ethernet={"wake_on_lan": True})
    state.paths.interfaces_path.write_text(
        "version: 2\ninterfaces:\n"
        f"- id: lan\n  name: LAN\n  device: {FIXTURE}\n"
        "  ipv4: {mode: static, addresses: [192.0.2.1/24]}\n"
    )
    state.apply(confirmed=True)
    command("ethtool", "-s", nic.name, "wol", "d")
    assert report(state).kind is NetworkStatusKind.LINK_VERIFICATION_FAILED
    state.paths.routing_path.write_text(
        "version: 2\ngateways: [{id: direct, interface: lan}]\n"
        "routes: [{id: test-route, network: 198.51.100.0/24, gateway: direct}]\n"
    )
    state.apply(confirmed=True)
    assert (
        "198.51.100.0/24"
        in command("ip", "-4", "route", "show", "dev", nic.name).stdout
    )
    assert observed(state).ethernet.wake_modes == "d"
    assert report(state).kind is NetworkStatusKind.LINK_VERIFICATION_FAILED


def test_unrelated_display_change_keeps_admin_divergence_visible(production_nic):
    state, nic = production_nic
    write(state, nic.name, enabled=True)
    interfaces = (
        f"version: 2\ninterfaces:\n- id: lan\n  name: LAN\n  device: {FIXTURE}\n"
    )
    state.paths.interfaces_path.write_text(interfaces)
    state.apply(confirmed=True)
    command("ip", "link", "set", nic.name, "down")
    assert report(state).kind is NetworkStatusKind.LINK_VERIFICATION_FAILED
    state.paths.interfaces_path.write_text(
        interfaces.replace("name: LAN", "name: LAN renamed")
    )
    state.apply()
    assert observed(state).admin_up is False
    assert report(state).kind is NetworkStatusKind.LINK_VERIFICATION_FAILED


def test_link_generation_replacement_interruption_and_recovery(
    production_nic, monkeypatch
):
    state, nic = production_nic
    write(state, nic.name, enabled=False, mac_address=CUSTOM)
    state.apply(confirmed=True)
    reinitialize_udev(nic.name)
    baseline = state.store.get_domain_state("network")
    assert baseline and baseline.artifact_contents
    directory = state.paths.networkd_path
    (old,) = directory.glob(f"10-kavernis-{FIXTURE}-*.link")
    foreign = directory / "90-kavernis-vm-unrelated.link"
    mask = directory / "05-vm-unused.link"
    foreign_content = b"[Match]\nKind=bridge\n[Link]\nDescription=Test foreign policy\n"
    with foreign.open("xb") as file:
        file.write(foreign_content)
    mask.symlink_to("/dev/null")
    install = networkd._install_artifact
    next_mac = "02:4b:56:00:00:03"

    def interrupt(path, content, previous):
        if path.suffix == ".link" and path != old:
            assert not list(directory.glob(f"10-kavernis-{FIXTURE}-*.link"))
            raise OSError("injected interruption between Ethernet generations")
        install(path, content, previous)

    try:
        write(state, nic.name, enabled=False, mac_address=next_mac)
        with monkeypatch.context() as patch:
            patch.setattr(networkd, "_install_artifact", interrupt)
            with pytest.raises(
                networkd.NetworkdApplyError, match="injected interruption"
            ):
                state.apply(confirmed=True)
        assert old.read_bytes() == baseline.artifact_contents[old.name]
        assert state.store.get_domain_state("network") == baseline

        # Exit the transaction process before its recovery handler can run.
        pid = os.fork()
        if pid == 0:

            def terminate(path, content, previous):
                if path.suffix == ".link" and path != old:
                    os._exit(73 if not old.exists() else 74)
                install(path, content, previous)

            networkd._install_artifact = terminate
            try:
                state.apply(confirmed=True)
            finally:
                os._exit(75)
        _, status = os.waitpid(pid, 0)
        assert os.waitstatus_to_exitcode(status) == 73
        assert not list(directory.glob(f"10-kavernis-{FIXTURE}-*.link"))
        assert state.store.get_domain_state("network") == baseline
        _, _, risk = state.preview(load_network(state.paths))
        assert any(
            drift.filename == old.name and drift.kind.value == "missing"
            for drift in risk.drift
        )
        state.rollback(baseline.revision, confirmed=True)
        assert old.read_bytes() == baseline.artifact_contents[old.name]

        write(state, nic.name, enabled=False, mac_address=next_mac)
        state.apply(confirmed=True)
        assert not old.exists()
        assert len(list(directory.glob(f"10-kavernis-{FIXTURE}-*.link"))) == 1
        assert report(state).kind is NetworkStatusKind.LINK_ACTIVATION_PENDING
        reinitialize_udev(nic.name)
        assert observed(state).mac_address == next_mac
        assert report(state).kind is NetworkStatusKind.IN_SYNC
        assert foreign.read_bytes() == foreign_content
        assert mask.is_symlink() and mask.resolve() == Path("/dev/null")
    finally:
        foreign.unlink()
        mask.unlink()


def test_native_foreign_policy_and_dropin_are_preserved(production_nic):
    state, nic = production_nic
    directory = state.paths.networkd_path
    write(state, nic.name, mac_address=CUSTOM)
    candidate, _, _ = state.preview(load_network(state.paths))
    (filename,) = [name for name in candidate.files if name.endswith(".link")]
    foreign = directory / "90-vm-competing.link"
    content = f"[Match]\nPath={nic.path}\n[Link]\nDescription=Test conflict\n"
    with foreign.open("x") as file:
        file.write(content)
    try:
        with pytest.raises(
            ValueError, match=r"conflicting .link policy .*90-vm-competing"
        ):
            state.apply(confirmed=True)
        assert foreign.read_text() == content
        assert not state.backend.installed_artifacts(directory)
    finally:
        foreign.unlink()
    dropin = directory / f"{filename}.d" / "10-test.conf"
    dropin.parent.mkdir()
    try:
        dropin.write_text("[Link]\nWakeOnLan=off\n")
        with pytest.raises(ValueError, match="conflicting .link drop-ins"):
            state.apply(confirmed=True)
        assert dropin.read_text() == "[Link]\nWakeOnLan=off\n"
        assert not state.backend.installed_artifacts(directory)
    finally:
        dropin.unlink()
        dropin.parent.rmdir()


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


def test_native_capabilities_refuse_unknown_mode_and_warn_about_base_t(production_nic):
    state, nic = production_nic
    driver = detailed(state, nic).ethernet
    assert (1000, "full") in driver.supported_modes
    forced = {"autonegotiation": False, "duplex": "full"}
    write(state, nic.name, ethernet=forced | {"speed": 25000})
    with pytest.raises(
        ValueError, match="driver reports no requested speed/duplex mode"
    ):
        state.apply(confirmed=True)
    assert not state.backend.installed_artifacts(state.paths.networkd_path)
    write(state, nic.name, ethernet=forced | {"speed": 1000})
    candidate, _, risk = state.preview(load_network(state.paths))
    assert any("twisted-pair BASE-T" in advisory for advisory in risk.advisories)
    (policy,) = [
        content for name, content in candidate.files.items() if name.endswith(".link")
    ]
    assert "BitsPerSecond=1000000000\n" in policy
    assert not state.backend.installed_artifacts(state.paths.networkd_path)


def test_native_ethtool_queries_are_scoped_to_the_requested_link(
    production_nic, monkeypatch
):
    state, nic = production_nic
    run = subprocess.run
    queries = []

    def trace(arguments, *args, **kwargs):
        if arguments[0] == "ethtool":
            queries.append(arguments)
        return run(arguments, *args, **kwargs)

    monkeypatch.setattr(subprocess, "run", trace)
    write(state, nic.name, enabled=False, mac_address=CUSTOM)
    state.apply(confirmed=True)
    assert queries == [["ethtool", nic.name]] * 3
    queries.clear()
    link = observed(state)
    assert link.ethernet.autonegotiation is not None
    assert queries == [["ethtool", nic.name]]


@pytest.mark.parametrize("observation", ["unavailable", "mismatch"])
def test_native_recovery_distinguishes_ethtool_loss_from_a_known_change(
    production_nic, monkeypatch, observation
):
    state, nic = production_nic
    settings = {"wake_on_lan": True}
    write(state, nic.name, enabled=False, ethernet=settings)
    state.apply(confirmed=True)
    reinitialize_udev(nic.name)
    baseline = state.store.get_domain_state("network")
    assert observed(state).ethernet.wake_modes == "g"
    unavailable = False
    run = subprocess.run

    def trace(arguments, *args, **kwargs):
        if unavailable and arguments == ["ethtool", nic.name]:
            raise PermissionError("injected observation failure")
        return run(arguments, *args, **kwargs)

    def interrupt(*args, **kwargs):
        nonlocal unavailable
        assert observed(state).admin_up is True
        if observation == "unavailable":
            unavailable = True
        else:
            command("ethtool", "-s", nic.name, "wol", "d")
        raise RuntimeVerificationError("injected recording failure")

    monkeypatch.setattr(subprocess, "run", trace)
    monkeypatch.setattr(state.store, "record_successful_apply", interrupt)
    write(state, nic.name, enabled=True, ethernet=settings)
    with pytest.raises(
        RuntimeVerificationError, match="injected recording failure"
    ) as error:
        state.apply(confirmed=True)
    assert state.store.get_domain_state("network") == baseline
    assert observed(state).admin_up is False
    notes = "\n".join(error.value.__notes__)
    if observation == "unavailable":
        assert "required static runtime restoration verified" in notes
        assert observed(state).ethernet.wake_modes is None
    else:
        assert "physical runtime changed across recovery" in notes
        assert observed(state).ethernet.wake_modes == "d"


@pytest.mark.skipif(PHASE is None, reason="two-phase Ethernet reboot scenario")
def test_ethernet_reboot():
    state, nic = setup(PERSISTENT, Path("/etc/systemd/network"))
    _, spare = setup(PERSISTENT, state.paths.networkd_path, SPARE_MAC)
    spare_id = f"{FIXTURE}-spare"
    marker = PERSISTENT / "boot-id"
    if PHASE == "prepare":
        PERSISTENT.mkdir()
        assert not state.backend.installed_artifacts(state.paths.networkd_path)
        write(state, nic.name, enabled=False, mac_address=CUSTOM)
        desired = yaml.safe_load(state.paths.devices_path.read_text())
        spare_config = {"id": spare_id, "type": "physical", "name": spare.name}
        desired["devices"].append(
            spare_config
            | {
                "enabled": False,
                "mac_address": "02:4b:56:00:00:04",
                "ethernet": {
                    "autonegotiation": False,
                    "speed": 100,
                    "duplex": "full",
                    "wake_on_lan": False,
                },
            }
        )
        state.paths.devices_path.write_text(yaml.safe_dump(desired))
        state.apply(confirmed=True)
        reinitialize_udev(spare.name)
        assert kernel_link(state, spare.name).mac_address == "02:4b:56:00:00:04"
        desired["devices"][-1] = spare_config
        state.paths.devices_path.write_text(yaml.safe_dump(desired))
        state.apply(confirmed=True)
        status = report(state)
        assert status.kind is NetworkStatusKind.LINK_ACTIVATION_PENDING
        released = next(device for device in status.devices if device.id == spare_id)
        assert released.installed_link is None and not released.settings
        assert released.observed.mac_address == "02:4b:56:00:00:04"
        assert released.activation is LinkSettingState.PENDING_ACTIVATION
        marker.write_text(BOOT_ID.read_text())
    else:
        try:
            assert marker.read_text() != BOOT_ID.read_text()
            assert nic.admin_up is False
            assert nic.mac_address == CUSTOM and nic.ethernet.permanent_mac == PERMANENT
            assert (
                nic.network_file
                == f"/etc/systemd/network/10-kavernis-{FIXTURE}.network"
            )
            assert Path(nic.link_file).parent == state.paths.networkd_path
            assert kernel_link(state, management_name()).admin_up is True
            status = report(state)
            assert status.kind is NetworkStatusKind.IN_SYNC
            released = next(
                device for device in status.devices if device.id == spare_id
            )
            assert released.installed_link is None and not released.settings
            assert released.activation is None
            assert released.observed.link_file.endswith("/99-default.link")
        finally:
            clean(state, nic.name)
            clean(state, spare.name, spare_id, SPARE_MAC)
