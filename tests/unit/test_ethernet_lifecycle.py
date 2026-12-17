"""Transaction scope, release, recovery and interruption of Ethernet policy."""

import pytest
from kavernis import cli
from kavernis.backends import networkd
from kavernis.backends.network_runtime import RuntimeLink, RuntimeVerificationError
from kavernis.core.network import NetworkStatusKind, load_network
from kavernis.core.network_link_status import (
    STABLE_PROPERTIES,
    LinkSettingState,
    changed_properties,
)
from physical_host import (
    CUSTOM,
    PERMANENT,
    STOCK,
    install,
    reinitialize,
    status,
    write_settings,
)


def set_address(state, address):
    path = state.paths.interfaces_path
    path.write_text(path.read_text().replace("192.168.10.1/24", address))


def wol_state(state):
    (device,) = status(state).devices
    return {s.property: s.state for s in device.settings}["ethernet.wake_on_lan"]


# C1: only what a transaction changes may make it fail


def test_unrelated_apply_survives_an_existing_wake_on_lan_divergence(physical_host):
    state, host, _ = physical_host
    name = install(state, ethernet={"wake_on_lan": False})
    reinitialize(state, host, name)
    host.wake = "d"
    assert status(state).kind is NetworkStatusKind.IN_SYNC

    host.wake = "g"  # an administrator re-enabled it by hand
    assert status(state).kind is NetworkStatusKind.LINK_VERIFICATION_FAILED
    set_address(state, "192.168.10.2/24")
    state.apply(confirmed=True)

    assert any("unrelated to this change" in w for w in state.warnings)
    shown = status(state)
    assert shown.kind is NetworkStatusKind.LINK_VERIFICATION_FAILED
    assert wol_state(state) is LinkSettingState.FAILED


def test_a_changed_wake_on_lan_setting_still_fails_its_own_transaction(physical_host):
    state, host, _ = physical_host
    name = install(state, ethernet={"wake_on_lan": True})
    reinitialize(state, host, name)
    host.wake = "g"
    assert status(state).kind is NetworkStatusKind.IN_SYNC
    old = state.store.get_domain_state("network")

    write_settings(state, ethernet={"wake_on_lan": False})
    candidate, _, _ = state.preview(load_network(state.paths))
    new = next(item for item in candidate.files if item.endswith(".link"))
    host.selected = str(state.paths.networkd_path / new)  # udev already switched
    with pytest.raises(RuntimeVerificationError, match="wake_on_lan"):
        state.apply(confirmed=True)
    assert state.store.get_domain_state("network") == old
    assert not (state.paths.networkd_path / new).exists()


def test_unknown_observation_is_never_reported_as_convergence(physical_host):
    state, host, _ = physical_host
    name = install(state, ethernet={"wake_on_lan": False})
    reinitialize(state, host, name)
    host.wake = None  # ethtool unavailable or the driver reports nothing
    shown = status(state)
    assert shown.kind is NetworkStatusKind.LINK_UNVERIFIED
    assert wol_state(state) is LinkSettingState.UNKNOWN


def test_foreign_udev_rule_overriding_the_mac_is_observable(physical_host):
    state, host, _ = physical_host
    name = install(state, mac_address=CUSTOM)
    reinitialize(state, host, name)
    host.mac = "02:aa:bb:cc:dd:ee"  # a foreign rule rewrote it after the .link
    shown = status(state)
    assert shown.kind is NetworkStatusKind.LINK_VERIFICATION_FAILED
    (setting,) = [s for s in shown.devices[0].settings if s.property == "mac_address"]
    assert setting.observed == "02:aa:bb:cc:dd:ee"
    assert setting.state is LinkSettingState.FAILED


def test_a_hand_edited_administrative_state_does_not_block_an_unrelated_apply(
    physical_host,
):
    state, host, _ = physical_host
    install(state, enabled=True)
    host.admin_up = False  # an administrator ran `ip link set eth1 down`
    set_address(state, "192.168.10.2/24")
    state.apply(confirmed=True)
    assert any("unrelated to this change" in w for w in state.warnings)
    (device,) = status(state).devices
    enabled = {s.property: s for s in device.settings}["enabled"]
    assert enabled.state is LinkSettingState.FAILED and enabled.observed is False


def test_a_changed_administrative_state_must_converge(physical_host):
    state, host, _ = physical_host
    install(state, enabled=True)
    old = state.store.get_domain_state("network")
    host.admin_up = True  # networkd did not take the link down
    write_settings(state, enabled=False)
    with pytest.raises(RuntimeVerificationError, match="expected administrative DOWN"):
        state.apply(confirmed=True)
    assert state.store.get_domain_state("network") == old


# C7: unknown is not a change


@pytest.mark.parametrize(
    "before,after,changed",
    [
        (PERMANENT, CUSTOM, ["mac_address"]),
        (PERMANENT, PERMANENT, []),
        (PERMANENT, None, []),
        (None, PERMANENT, []),
        (None, None, []),
    ],
)
def test_changed_properties_compares_only_known_values(before, after, changed):
    def link(mac):
        return RuntimeLink("eth1", mac_address=mac)

    assert changed_properties(link(before), link(after), STABLE_PROPERTIES) == changed
    assert changed_properties(None, link(after), STABLE_PROPERTIES) == []


def fail_record(state, host, monkeypatch, after):
    def record(*args, **kwargs):
        after()
        raise RuntimeVerificationError("injected failure")

    monkeypatch.setattr(state.store, "record_successful_apply", record)


def test_recovery_with_unobservable_driver_data_is_not_a_failure(
    physical_host, monkeypatch
):
    state, host, _ = physical_host
    install(state, ethernet={"wake_on_lan": False})
    host.wake = "d"
    fail_record(state, host, monkeypatch, lambda: setattr(host, "hide_ethernet", True))
    write_settings(state, ethernet={"wake_on_lan": True})
    with pytest.raises(RuntimeVerificationError, match="injected") as error:
        state.apply(confirmed=True)
    notes = " ".join(error.value.__notes__)
    assert "runtime restoration verified" in notes
    assert "changed across recovery" not in notes


def test_recovery_still_detects_a_real_change(physical_host, monkeypatch):
    state, host, _ = physical_host
    install(state, ethernet={"wake_on_lan": False})
    host.wake = "d"
    fail_record(state, host, monkeypatch, lambda: setattr(host, "mac", CUSTOM))
    write_settings(state, ethernet={"wake_on_lan": True})
    with pytest.raises(RuntimeVerificationError, match="injected") as error:
        state.apply(confirmed=True)
    assert "physical runtime changed across recovery" in " ".join(error.value.__notes__)


# C9: a released value is neither forgotten nor presented as a default


def test_release_is_reported_and_a_retained_mac_stays_visible(physical_host, capsys):
    state, host, _ = physical_host
    name = install(state, mac_address=CUSTOM, ethernet={"wake_on_lan": True})
    reinitialize(state, host, name, CUSTOM)
    host.wake = "g"
    assert status(state).kind is NetworkStatusKind.IN_SYNC

    write_settings(state)
    state.apply(confirmed=True)
    released = [w for w in state.warnings if w.startswith("eth1: released")]
    assert len(released) == 1
    assert "mac_address, ethernet.wake_on_lan" in released[0]
    assert "does not choose a replacement" in released[0]

    shown = status(state)  # udev still names the released file
    assert shown.kind is NetworkStatusKind.LINK_ACTIVATION_PENDING
    assert shown.devices[0].detail == "udev still reports a released .link policy"

    host.selected = STOCK  # a later udev event; the live MAC is still custom
    shown = status(state)
    assert shown.kind is NetworkStatusKind.IN_SYNC
    (note,) = shown.devices[0].notes
    assert CUSTOM in note and PERMANENT in note and "reboot" in note
    assert not shown.devices[0].settings  # no default value is invented

    cli._print_status(shown)
    assert "Note: effective MAC" in capsys.readouterr().out

    host.mac = PERMANENT  # the NIC was reinitialized
    assert not status(state).devices[0].notes


def test_released_enabled_state_is_not_reported_as_retained(physical_host):
    state, host, _ = physical_host
    install(state, enabled=False)
    write_settings(state)
    state.apply(confirmed=True)
    assert not [w for w in state.warnings if w.startswith("eth1: released")]


def test_rollback_after_release_restores_the_recorded_policy(physical_host):
    state, host, _ = physical_host
    name = install(state, mac_address=CUSTOM)
    reinitialize(state, host, name, CUSTOM)
    configured = status(state).applied_revision
    write_settings(state)
    state.apply(confirmed=True)
    assert not list(state.paths.networkd_path.glob("*.link"))

    state.rollback(configured, confirmed=True)
    (link,) = state.paths.networkd_path.glob("10-kavernis-*.link")
    assert link.name == name  # the exact earlier policy generation
    reinitialize(state, host, name)
    assert status(state).kind is NetworkStatusKind.IN_SYNC


# C10: driver queries are scoped and not repeated by verification polling


def test_driver_queries_are_limited_to_three_scoped_inspections(physical_host):
    state, host, _ = physical_host
    install(state, ethernet={"wake_on_lan": False})
    scoped = [scope for scope in host.scopes if scope]
    assert scoped == [("eth1",)] * 3
    assert () in host.scopes  # verification polling is cheap


def test_unmanaged_devices_are_not_queried_during_apply(physical_host):
    state, host, _ = physical_host
    state.apply(confirmed=True)
    assert not [scope for scope in host.scopes if scope]


# C11.2: an interruption never leaves two competing generations


def operations(monkeypatch):
    log = []
    install_artifact = networkd._install_artifact
    unlink = networkd.Path.unlink

    def record_install(path, content, previous):
        log.append(("install", path.name))
        install_artifact(path, content, previous)

    def record_unlink(path, *args, **kwargs):
        log.append(("unlink", path.name))
        unlink(path, *args, **kwargs)

    monkeypatch.setattr(networkd, "_install_artifact", record_install)
    monkeypatch.setattr(networkd.Path, "unlink", record_unlink)
    return log


def test_superseded_link_is_removed_before_the_new_one_is_installed(
    physical_host, monkeypatch
):
    state, host, _ = physical_host
    old = install(state, mac_address=CUSTOM)
    log = operations(monkeypatch)
    new = install(state, mac_address="02:11:22:33:44:66")
    assert new != old
    assert log.index(("unlink", old)) < log.index(("install", new))


def test_crash_between_withdrawal_and_installation_leaves_at_most_one_generation(
    physical_host, monkeypatch
):
    state, host, _ = physical_host
    old = install(state, mac_address=CUSTOM)
    monkeypatch.setattr(networkd, "_recover", lambda *args, **kwargs: "crashed")

    def die(*args, **kwargs):
        raise KeyboardInterrupt

    monkeypatch.setattr(networkd, "_install_artifact", die)
    write_settings(state, mac_address="02:11:22:33:44:66")
    with pytest.raises(KeyboardInterrupt):
        state.apply(confirmed=True)
    assert list(state.paths.networkd_path.glob("10-kavernis-*.link")) == []
    write_settings(state, mac_address=CUSTOM)
    shown = status(state)
    assert shown.kind is NetworkStatusKind.DRIFT_DETECTED
    assert [item.filename for item in shown.drift] == [old]


def test_interrupted_apply_restores_the_exact_previous_generation(
    physical_host, monkeypatch
):
    state, host, _ = physical_host
    old = install(state, mac_address=CUSTOM)
    before = (state.paths.networkd_path / old).read_bytes()
    install_artifact = networkd._install_artifact

    def fail_on_link(path, content, previous):
        if path.suffix == ".link" and content != before:
            raise OSError("disk full")
        install_artifact(path, content, previous)

    monkeypatch.setattr(networkd, "_install_artifact", fail_on_link)
    write_settings(state, mac_address="02:11:22:33:44:66")
    with pytest.raises(networkd.NetworkdApplyError, match="disk full"):
        state.apply(confirmed=True)
    (link,) = state.paths.networkd_path.glob("10-kavernis-*.link")
    assert link.name == old and link.read_bytes() == before
    assert status(state).kind is not NetworkStatusKind.DRIFT_DETECTED
