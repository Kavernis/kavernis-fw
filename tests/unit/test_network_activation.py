"""One network transaction across networkd and the service backends.

The orchestration lives in core. These tests run it against recording fakes so
every ordering and recovery rule is asserted without a host.
"""

import pytest
from kavernis.backends.networkd import NetworkdConfiguration
from kavernis.core.network_activation import activate_network
from kavernis.core.network_candidate import NetworkCandidate
from kavernis.core.network_transition import (
    NetworkTransitionPlan,
    TransitionOperation,
    TransitionOperationKind,
)
from kavernis.state.models import ApplyCommit, CommitPhase

OLD = {"svc/a": b"old-a", "svc/b": b"old-b"}
NEW = {"svc/a": b"new-a", "svc/b": b"new-b"}
LAN = NetworkdConfiguration({"10-kavernis-lan.network": "[Match]\n"})
NO_OPERATIONS = NetworkTransitionPlan((), (), (), (), ())
STRUCTURAL = NetworkTransitionPlan(
    (),
    (TransitionOperation(TransitionOperationKind.CREATE, "vlan", "vlan10", "x"),),
    (),
    ("vlan10",),
    (),
)


class FakeServices:
    def __init__(self, installed=None, active=True):
        self.events = []
        self.disk = dict(installed or {})
        self.active = active
        self.fail = {}
        self.garbage = []

    def _step(self, name, *detail):
        self.events.append((name, *detail))
        if name in self.fail:
            raise self.fail[name]

    def owns(self, filename):
        return filename.startswith("svc/")

    def installed(self):
        return dict(self.disk)

    def inspect_artifact_drift(self, expected):
        return ()

    def prepare(self, desired, installed):
        self._step("prepare", dict(desired), dict(installed))

    def quiesce(self, installed, desired=None, *, structural=False):
        self._step("quiesce")

    def withdraw(self, installed):
        self._step("withdraw")

    def install(self, artifacts):
        self._step("install", dict(artifacts))
        self.disk = dict(artifacts)

    def activate(self, artifacts):
        self._step("activate")
        self.active = True

    def all_active(self, artifacts):
        return self.active

    def abort(self, previous):
        self.events.append(("abort", dict(previous)))
        self.disk = dict(previous)
        return ["services stopped"] if self.fail.get("abort-note") else []

    def resume(self, previous):
        self.events.append(("resume", dict(previous)))
        return []

    def collect_garbage(self, applied):
        self.events.append(("garbage", dict(applied)))
        return self.garbage

    def observe(self, applied):
        return None


class FakeNetworkd:
    def __init__(self, order):
        self.order = order
        self.raise_in_apply = None
        self.after_record = None

    def activate(self, candidate, directory, **kw):
        self.order.append(("networkd", "mutate"))
        if self.raise_in_apply:
            self.order.append(("networkd", "recover"))
            raise self.raise_in_apply
        kw["verify"]()
        self.order.append(("networkd", "verified"))
        try:
            kw["record"]()
        except BaseException:
            self.order.append(("networkd", "recover"))
            raise
        if self.after_record:
            raise self.after_record


def run(services, networkd, desired, plan=NO_OPERATIONS, commit=None, record=None):
    order = services.events
    steps = []

    def record_step():
        order.append(("record",))
        if record:
            record()

    commit = commit or ApplyCommit()
    networkd.order = order
    warnings = activate_network(
        backend=networkd,
        services=services,
        candidate=NetworkCandidate(
            LAN, {name: data.decode() for name, data in desired.items()}
        ),
        directory=None,
        model=None,
        verify=lambda: order.append(("verify",)),
        verify_recovery=lambda: None,
        record=record_step,
        commit=commit,
        reload_timeout=1,
        transition_plan=plan,
    )
    return warnings, steps


def names(services):
    return [
        event[0:2] if event[0] == "networkd" else event[0] for event in services.events
    ]


def test_services_are_prepared_stopped_first_and_started_after_networkd_verified():
    services = FakeServices(OLD)
    run(services, FakeNetworkd(services.events), NEW)
    assert names(services) == [
        "prepare",
        "quiesce",
        ("networkd", "mutate"),
        "verify",
        ("networkd", "verified"),
        "install",
        "activate",
        "record",
        "garbage",
    ]
    assert services.disk == NEW


def test_unchanged_active_services_are_left_alone():
    services = FakeServices(OLD, active=True)
    run(services, FakeNetworkd(services.events), OLD)
    assert names(services) == [
        "prepare",
        ("networkd", "mutate"),
        "verify",
        ("networkd", "verified"),
        "record",
        "garbage",
    ]


def test_unchanged_services_that_are_not_running_are_started():
    services = FakeServices(OLD, active=False)
    run(services, FakeNetworkd(services.events), OLD)
    assert "activate" in names(services) and "install" not in names(services)
    assert "quiesce" not in names(services)


def test_a_structural_topology_change_restarts_the_services_on_the_links():
    services = FakeServices(OLD)
    run(services, FakeNetworkd(services.events), OLD, plan=STRUCTURAL)
    assert "quiesce" in names(services) and "activate" in names(services)


def test_a_structural_change_without_services_does_not_touch_them():
    services = FakeServices({})
    run(services, FakeNetworkd(services.events), {}, plan=STRUCTURAL)
    assert names(services) == [
        "prepare",
        ("networkd", "mutate"),
        "verify",
        ("networkd", "verified"),
        "record",
        "garbage",
    ]


def test_removing_the_services_withdraws_only_after_networkd_is_verified():
    """A networkd failure must not leave the delegation withdrawn for nothing."""
    services = FakeServices(OLD)
    run(services, FakeNetworkd(services.events), {})
    assert names(services) == [
        "prepare",
        "quiesce",
        ("networkd", "mutate"),
        "verify",
        ("networkd", "verified"),
        "withdraw",
        "install",
        "record",
        "garbage",
    ]
    assert services.disk == {}
    assert "activate" not in names(services)


def test_a_networkd_failure_never_withdraws_a_configuration_being_removed():
    services = FakeServices(OLD)
    networkd = FakeNetworkd(services.events)
    networkd.raise_in_apply = RuntimeError("reload failed")
    with pytest.raises(RuntimeError, match="reload failed"):
        run(services, networkd, {})
    assert "withdraw" not in names(services)
    assert names(services)[-2:] == ["abort", "resume"]
    assert services.disk == OLD


def test_changing_the_services_does_not_withdraw_their_addresses():
    services = FakeServices(OLD)
    run(services, FakeNetworkd(services.events), NEW)
    assert "withdraw" not in names(services)


def test_a_failed_withdrawal_aborts_the_removal_and_restores_the_services():
    services = FakeServices(OLD)
    services.fail["withdraw"] = RuntimeError("cannot withdraw")
    with pytest.raises(RuntimeError, match="cannot withdraw"):
        run(services, FakeNetworkd(services.events), {})
    assert names(services)[-3:] == [("networkd", "recover"), "abort", "resume"]
    assert services.disk == OLD


def test_a_failing_quiesce_restores_whatever_was_touched():
    services = FakeServices(OLD)
    services.fail["quiesce"] = RuntimeError("stop timed out")
    with pytest.raises(RuntimeError, match="stop timed out"):
        run(services, FakeNetworkd(services.events), NEW)
    assert ("networkd", "mutate") not in names(services)
    assert names(services)[-2:] == ["abort", "resume"]


def test_a_failed_preflight_leaves_everything_untouched():
    services = FakeServices(OLD)
    services.fail["prepare"] = RuntimeError("competing service")
    networkd = FakeNetworkd(services.events)
    with pytest.raises(RuntimeError, match="competing service"):
        run(services, networkd, NEW)
    assert names(services) == ["prepare"]
    assert services.disk == OLD


def test_a_service_that_fails_to_start_is_rolled_back_after_networkd_recovers():
    services = FakeServices(OLD)
    services.fail["activate"] = RuntimeError("dhcpcd did not start")
    with pytest.raises(RuntimeError, match="dhcpcd did not start"):
        run(services, FakeNetworkd(services.events), NEW)
    tail = names(services)[-3:]
    assert tail == [("networkd", "recover"), "abort", "resume"]
    assert services.disk == OLD
    assert ("resume", OLD) in services.events


def test_recording_failure_before_the_commit_restores_services_and_notes_it():
    services = FakeServices(OLD)
    services.fail["abort-note"] = True

    def record():
        raise RuntimeError("SQLite unavailable")

    with pytest.raises(RuntimeError, match="SQLite") as error:
        run(services, FakeNetworkd(services.events), NEW, record=record)
    assert services.disk == OLD
    assert "services stopped" in error.value.__notes__


def test_nothing_is_reverted_after_a_durable_or_uncertain_commit():
    for phase in (CommitPhase.COMMITTED, CommitPhase.COMMIT_ATTEMPTED):
        services = FakeServices(OLD)
        commit = ApplyCommit()

        def record(commit=commit, phase=phase):
            commit.phase = phase
            raise RuntimeError("interrupted after the write")

        with pytest.raises(RuntimeError, match="interrupted"):
            run(
                services,
                FakeNetworkd(services.events),
                NEW,
                commit=commit,
                record=record,
            )
        assert "abort" not in names(services) and "resume" not in names(services)
        assert services.disk == NEW


def test_unchanged_services_are_not_stopped_when_only_the_record_fails():
    services = FakeServices(OLD, active=True)

    def record():
        raise RuntimeError("SQLite unavailable")

    with pytest.raises(RuntimeError):
        run(services, FakeNetworkd(services.events), OLD, record=record)
    assert "abort" not in names(services) and "resume" not in names(services)


def test_a_networkd_failure_after_services_were_quiesced_restarts_them():
    services = FakeServices(OLD)
    networkd = FakeNetworkd(services.events)
    networkd.raise_in_apply = RuntimeError("reload failed")
    with pytest.raises(RuntimeError, match="reload failed"):
        run(services, networkd, NEW)
    assert names(services)[-2:] == ["abort", "resume"]
    assert services.disk == OLD


def test_an_interrupt_is_recovered_like_any_failure():
    services = FakeServices(OLD)
    services.fail["activate"] = KeyboardInterrupt()
    with pytest.raises(KeyboardInterrupt):
        run(services, FakeNetworkd(services.events), NEW)
    assert names(services)[-2:] == ["abort", "resume"]


def test_cleanup_warnings_are_returned_after_success():
    services = FakeServices(OLD)
    services.garbage = ["left /var/lib/x in place: unrecognised content"]
    warnings, _ = run(services, FakeNetworkd(services.events), NEW)
    assert warnings == ["left /var/lib/x in place: unrecognised content"]
    assert ("garbage", NEW_TEXT()) in services.events


def NEW_TEXT():
    return {name: data.decode() for name, data in NEW.items()}


def test_cleanup_never_runs_for_a_failed_operation():
    services = FakeServices(OLD)
    services.fail["activate"] = RuntimeError("boom")
    with pytest.raises(RuntimeError):
        run(services, FakeNetworkd(services.events), NEW)
    assert "garbage" not in names(services)
