"""Link identity checks around every native detach, delete and recovery cleanup.

Every scenario runs against the in-memory host model: a name alone never
authorizes a mutation, and recovery deletes only links this transaction created.
"""

import json
import subprocess
from dataclasses import replace

import pytest
from fake_network_host import (
    DELETE,
    DUMP,
    RELOAD,
    FakeHostRuntime,
    FakeNetworkHost,
    delete,
    detach,
    inspect,
)
from kavernis.backends import networkd
from kavernis.backends.networkd import NetworkdApplyError
from kavernis.core.network_transition import (
    LinkIdentity,
    TransitionOperation,
    TransitionOperationKind,
    plan_transition,
)
from kavernis.models.device import (
    BridgeSettings,
    DeviceKind,
    NetworkDevice,
    PhysicalSettings,
    VLANSettings,
)
from kavernis.models.network import NetworkModel

NIC = NetworkDevice("nic", "eth0", PhysicalSettings())
PORT = NetworkDevice("port", "eth1", PhysicalSettings())
VLAN = NetworkDevice("vlan", "vlan30", VLANSettings("nic", 30))
BRIDGE = NetworkDevice("bridge", "br0", BridgeSettings(("port",)))
PHYSICAL = NetworkModel((NIC, PORT), ())


class CandidateFailure(RuntimeError):
    pass


class Transaction:
    """One apply of ``new`` over an applied ``old`` on the fake host."""

    def __init__(self, tmp_path, monkeypatch, old, new):
        self.directory = tmp_path
        self.host = FakeNetworkHost(
            tmp_path,
            tuple(
                device.name
                for device in old.devices
                if isinstance(device.settings, PhysicalSettings)
            ),
        )
        self.old, self.new = old, new
        self.previous_files = networkd.generate(old).files
        for name, content in self.previous_files.items():
            (tmp_path / name).write_text(content)
            (tmp_path / name).chmod(0o644)
        self.host.reload()
        self.applied = json.loads(json.dumps(self.host.links))
        self.plan = plan_transition(old, new, FakeHostRuntime(self.host).inspect(1))
        self.recovery_verified = False
        monkeypatch.setattr(subprocess, "run", self.host.run)

    def apply(self, verify=None, **options):
        self.host.calls.clear()
        networkd.apply(
            networkd.generate(self.new),
            self.directory,
            model=self.new,
            transition_plan=self.plan,
            verify=verify,
            verify_recovery=self._verify_recovery,
            **options,
        )

    def fail(self, before_failure=None, **options) -> str:
        """Fail candidate verification and return the recovery report."""

        def verify():
            if before_failure is not None:
                before_failure()
            raise CandidateFailure("candidate verification failed")

        with pytest.raises(CandidateFailure) as caught:
            self.apply(verify, **options)
        return " ".join(caught.value.__notes__)

    def _verify_recovery(self):
        self.recovery_verified = True

    def files(self):
        return {path.name: path.read_text() for path in self.directory.iterdir()}

    def restored(self) -> bool:
        """Whether Linux again holds exactly the applied identities."""

        def identity(links):
            return {
                name: {key: value for key, value in link.items() if key != "ifindex"}
                for name, link in links.items()
            }

        return identity(self.host.links) == identity(self.applied)


def with_devices(model, *devices):
    replaced = {device.id for device in devices}
    return NetworkModel(
        (*(d for d in model.devices if d.id not in replaced), *devices), ()
    )


def refuse(arguments, stderr="Operation not permitted"):
    return subprocess.CompletedProcess(arguments, 1, "", stderr)


# --- F-2: identity is re-read immediately before each detach and delete -----


def test_delete_with_matching_identity_is_permitted(tmp_path, monkeypatch):
    run = Transaction(tmp_path, monkeypatch, with_devices(PHYSICAL, VLAN), PHYSICAL)
    operation = next(
        op for op in run.plan.operations if op.kind is TransitionOperationKind.DELETE
    )
    assert operation.identity == LinkIdentity(
        DeviceKind.VLAN, "eth0", 30, run.applied["vlan30"]["ifindex"]
    )
    run.apply()
    assert run.host.calls[:3] == [inspect("vlan30"), DUMP, delete("vlan30")]
    assert "vlan30" not in run.host.links


def retype_as_bridge(link):
    link["linkinfo"] = {"info_kind": "bridge", "info_data": {"stp_state": 0}}
    del link["link"]


def retag(link):
    link["linkinfo"]["info_data"]["id"] = 31


def reparent(link):
    link["link"] = "eth1"


def move_parent_to_other_namespace(link):
    link["link_netnsid"] = 0


@pytest.mark.parametrize(
    "change,reason",
    [
        (retype_as_bridge, "kind bridge instead of vlan"),
        (retag, "VLAN ID 31 instead of 30"),
        (reparent, "parent eth1 instead of eth0"),
        (move_parent_to_other_namespace, "parent is in another network namespace"),
    ],
)
def test_delete_of_a_link_with_changed_identity_is_refused(
    tmp_path, monkeypatch, change, reason
):
    run = Transaction(tmp_path, monkeypatch, with_devices(PHYSICAL, VLAN), PHYSICAL)
    change(run.host.links["vlan30"])
    with pytest.raises(NetworkdApplyError, match="refusing to delete vlan30") as error:
        run.apply()
    assert reason in str(error.value)
    assert not run.host.mutations()
    assert "vlan30" in run.host.links
    assert run.files() == run.previous_files


def test_delete_after_interface_index_change_is_refused(tmp_path, monkeypatch):
    run = Transaction(tmp_path, monkeypatch, with_devices(PHYSICAL, VLAN), PHYSICAL)
    # Same name, parent and VLAN ID, but a different kernel object.
    run.host.remove("vlan30")
    replacement = run.host.add_vlan("vlan30", "eth0", 30)
    with pytest.raises(NetworkdApplyError, match="refusing to delete vlan30") as error:
        run.apply()
    assert (
        f"interface index {replacement['ifindex']} instead of "
        f"{run.applied['vlan30']['ifindex']}" in str(error.value)
    )
    assert not run.host.mutations()
    assert run.host.links["vlan30"] is replacement


def test_delete_target_that_is_only_an_alternative_name_is_refused(
    tmp_path, monkeypatch
):
    run = Transaction(tmp_path, monkeypatch, with_devices(PHYSICAL, VLAN), PHYSICAL)
    run.host.remove("vlan30")
    run.host.add_vlan("foreign0", "eth0", 30, altnames=["vlan30"])
    with pytest.raises(NetworkdApplyError, match="alternative name of foreign0"):
        run.apply()
    assert not run.host.mutations()
    assert "foreign0" in run.host.links


@pytest.mark.parametrize("stdout", ["", "[]", "{}", '[{"ifname": "vlan30"}]'])
def test_delete_without_a_readable_identity_is_refused(tmp_path, monkeypatch, stdout):
    run = Transaction(tmp_path, monkeypatch, with_devices(PHYSICAL, VLAN), PHYSICAL)
    run.host.hooks.append(
        lambda arguments, kwargs: (
            subprocess.CompletedProcess(arguments, 0, stdout, "")
            if arguments == inspect("vlan30")
            else None
        )
    )
    with pytest.raises(NetworkdApplyError, match="cannot read link identity of vlan30"):
        run.apply()
    assert not run.host.mutations()


@pytest.mark.parametrize("kind", ["delete", "detach"])
def test_missing_target_is_refused_rather_than_assumed_converged(
    tmp_path, monkeypatch, kind
):
    run = Transaction(tmp_path, monkeypatch, with_devices(PHYSICAL, BRIDGE), PHYSICAL)
    if kind == "delete":
        run.host.links["eth1"].pop("master")
        run.host.remove("br0")
        name = "br0"
    else:
        # Not reachable through the plan's own steps; simulates a vanished port.
        run.host.remove("eth1")
        name = "eth1"
    with pytest.raises(
        NetworkdApplyError,
        match=f"refusing to {kind} {name}: link disappeared after planning",
    ):
        run.apply()
    assert not run.host.mutations()


def test_detach_from_the_expected_master_succeeds(tmp_path, monkeypatch):
    run = Transaction(tmp_path, monkeypatch, with_devices(PHYSICAL, BRIDGE), PHYSICAL)
    operation = run.plan.operations[0]
    assert operation.kind is TransitionOperationKind.DETACH
    assert operation.previous_master == "br0"
    assert operation.identity == LinkIdentity(
        DeviceKind.PHYSICAL, ifindex=run.applied["eth1"]["ifindex"]
    )
    run.apply()
    assert run.host.mutations() == [detach("eth1"), delete("br0")]
    assert run.host.calls[0] == inspect("eth1")
    assert set(run.host.links) == {"eth0", "eth1"}
    assert "master" not in run.host.links["eth1"]


def test_detach_from_an_unexpected_master_is_refused(tmp_path, monkeypatch):
    run = Transaction(tmp_path, monkeypatch, with_devices(PHYSICAL, BRIDGE), PHYSICAL)
    run.host.add_bridge("foreign-br")
    run.host.links["eth1"]["master"] = "foreign-br"  # adopted after planning
    with pytest.raises(
        NetworkdApplyError, match="cannot detach eth1 from unexpected master foreign-br"
    ):
        run.apply()
    assert not run.host.mutations()
    assert run.host.links["eth1"]["master"] == "foreign-br"
    assert "br0" in run.host.links


def test_detach_of_a_replaced_member_is_refused(tmp_path, monkeypatch):
    run = Transaction(tmp_path, monkeypatch, with_devices(PHYSICAL, BRIDGE), PHYSICAL)
    run.host.remove("eth1")
    run.host.add_vlan("eth1", "eth0", 7, master="br0")
    with pytest.raises(NetworkdApplyError, match="refusing to detach eth1") as error:
        run.apply()
    assert "kind vlan instead of a physical device" in str(error.value)
    assert not run.host.mutations()


def test_already_detached_member_is_a_no_op_not_a_failure(tmp_path, monkeypatch):
    run = Transaction(tmp_path, monkeypatch, with_devices(PHYSICAL, BRIDGE), PHYSICAL)
    del run.host.links["eth1"]["master"]
    run.apply()
    assert run.host.mutations() == [delete("br0")]


def test_member_moves_between_retained_bridges_without_recreating_them(
    tmp_path, monkeypatch
):
    third = NetworkDevice("third", "eth2", PhysicalSettings())
    other = NetworkDevice("other", "br1", BridgeSettings(("nic",)))
    old = NetworkModel(
        (
            NIC,
            PORT,
            third,
            replace(BRIDGE, settings=BridgeSettings(("port", "third"))),
            other,
        ),
        (),
    )
    new = with_devices(
        old, BRIDGE, replace(other, settings=BridgeSettings(("nic", "third")))
    )
    run = Transaction(tmp_path, monkeypatch, old, new)
    assert run.host.links["eth2"]["master"] == "br0"
    run.apply()
    # The only mutation releases the member; the reload attaches it elsewhere.
    assert run.host.mutations() == [detach("eth2")]
    assert run.host.calls[:3] == [inspect("eth2"), detach("eth2"), RELOAD]
    assert run.host.links["eth2"]["master"] == "br1"
    assert run.host.links["eth1"]["master"] == "br0"
    assert run.host.links["eth0"]["master"] == "br1"
    for name in ("br0", "br1"):
        assert run.host.links[name]["ifindex"] == run.applied[name]["ifindex"]


def test_no_later_operation_runs_after_an_identity_check_failure(tmp_path, monkeypatch):
    bridge = replace(BRIDGE, settings=BridgeSettings(("port", "vlan")))
    run = Transaction(
        tmp_path, monkeypatch, with_devices(PHYSICAL, VLAN, bridge), PHYSICAL
    )
    assert [(op.kind.value, op.device_name) for op in run.plan.operations[:5]] == [
        ("detach", "eth1"),
        ("detach", "vlan30"),
        ("delete", "br0"),
        ("delete", "vlan30"),
        ("reload", "networkd"),
    ]
    retag(run.host.links["vlan30"])
    with pytest.raises(NetworkdApplyError, match="refusing to detach vlan30") as error:
        run.apply()
    notes = " ".join(error.value.__notes__)
    # The first, verified detach ran; nothing ran after the failed check.
    assert run.host.mutations() == [detach("eth1")]
    assert "br0" in run.host.links and "vlan30" in run.host.links
    assert "apply failed during native device lifecycle" in notes
    assert "scoped virtual cleanup" not in notes  # nothing was created yet
    assert run.host.calls[-1] == RELOAD
    assert run.host.links["eth1"]["master"] == "br0"  # restored by the reload


def test_delete_that_would_release_an_unexpected_port_is_refused(tmp_path, monkeypatch):
    run = Transaction(tmp_path, monkeypatch, with_devices(PHYSICAL, BRIDGE), PHYSICAL)
    run.host.add("foreign0", master="br0")  # enslaved after planning
    with pytest.raises(
        NetworkdApplyError,
        match="deleting br0 would affect other links: unexpected ports foreign0",
    ):
        run.apply()
    assert DELETE not in [call[:4] for call in run.host.calls]
    assert run.host.links["foreign0"]["master"] == "br0"


def test_bridge_delete_may_release_a_port_the_plan_itself_detaches(
    tmp_path, monkeypatch
):
    run = Transaction(tmp_path, monkeypatch, with_devices(PHYSICAL, BRIDGE), PHYSICAL)

    def reattach(arguments, kwargs):
        # The still-loaded previous definition puts the planned port back.
        if arguments == DUMP and "br0" in run.host.links:
            run.host.links["eth1"]["master"] = "br0"

    run.host.hooks.append(reattach)
    run.apply()
    assert run.host.mutations() == [detach("eth1"), delete("br0")]
    assert "master" not in run.host.links["eth1"]


def test_delete_that_would_destroy_a_stacked_link_is_refused(tmp_path, monkeypatch):
    run = Transaction(tmp_path, monkeypatch, with_devices(PHYSICAL, VLAN), PHYSICAL)
    run.host.add_vlan("foreign.7", "vlan30", 7)
    with pytest.raises(
        NetworkdApplyError,
        match="deleting vlan30 would affect other links: links stacked on it foreign.7",
    ):
        run.apply()
    assert not run.host.mutations()
    assert {"vlan30", "foreign.7"} <= set(run.host.links)


@pytest.mark.parametrize(
    "identity,message",
    [
        (None, "the plan records no link identity"),
        (LinkIdentity(DeviceKind.PHYSICAL), "refusing to delete physical device eth1"),
    ],
)
def test_delete_outside_the_authorized_scope_is_refused(
    tmp_path, monkeypatch, identity, message
):
    run = Transaction(tmp_path, monkeypatch, PHYSICAL, PHYSICAL)
    run.plan = replace(
        run.plan,
        operations=(
            TransitionOperation(
                TransitionOperationKind.DELETE,
                "port",
                "eth1",
                "hand-built",
                identity=identity,
            ),
        ),
    )
    with pytest.raises(NetworkdApplyError, match=message):
        run.apply()
    assert not run.host.mutations()
    assert "eth1" in run.host.links


def test_detach_without_a_recorded_identity_is_refused(tmp_path, monkeypatch):
    run = Transaction(tmp_path, monkeypatch, with_devices(PHYSICAL, BRIDGE), PHYSICAL)
    run.plan = replace(
        run.plan,
        operations=tuple(replace(op, identity=None) for op in run.plan.operations),
    )
    with pytest.raises(NetworkdApplyError, match="refusing to detach eth1"):
        run.apply()
    assert not run.host.mutations()


# --- F-1: recovery removes links created by the failed transaction ----------


def test_new_vlan_is_removed_before_the_previous_configuration_is_reloaded(
    tmp_path, monkeypatch
):
    run = Transaction(tmp_path, monkeypatch, PHYSICAL, with_devices(PHYSICAL, VLAN))
    notes = run.fail()
    created = run.host.calls.index(RELOAD)
    assert run.host.calls[created - 2 : created] == [inspect("vlan30"), DUMP]
    assert run.host.calls[created + 1 :] == [
        inspect("vlan30"),  # registration binds the created kernel object
        inspect("vlan30"),  # recovery re-reads it immediately before deleting
        DUMP,
        delete("vlan30"),
        inspect("vlan30"),
        ["networkctl", "--json=short", "status", "--all"],
        RELOAD,
        inspect("vlan30"),  # nothing with a candidate name survives
    ]
    assert "removed links created by this transaction: vlan30" in notes
    assert "scoped virtual cleanup completed" in notes
    assert "required static runtime restoration verified" in notes
    assert run.restored() and run.recovery_verified
    assert run.files() == run.previous_files


@pytest.mark.parametrize(
    "target",
    [
        replace(VLAN, name="lan30"),
        replace(VLAN, name="lan30", settings=VLANSettings("nic", 40)),
        replace(VLAN, name="lan30", settings=VLANSettings("port", 30)),
        replace(VLAN, settings=VLANSettings("nic", 40)),
        replace(VLAN, settings=VLANSettings("port", 30)),
    ],
    ids=["rename", "rename-and-tag", "rename-and-parent", "tag", "parent"],
)
def test_failed_vlan_replacement_returns_the_previous_identity(
    tmp_path, monkeypatch, target
):
    old = with_devices(PHYSICAL, VLAN)
    run = Transaction(tmp_path, monkeypatch, old, with_devices(PHYSICAL, target))
    notes = run.fail()
    assert run.host.deletions() == ["vlan30", target.name]
    # The candidate is gone before the reload that must recreate vlan30.
    reloads = [i for i, call in enumerate(run.host.calls) if call == RELOAD]
    assert reloads[0] < run.host.calls.index(delete(target.name), reloads[0])
    assert run.host.calls.index(delete(target.name), reloads[0]) < reloads[1]
    assert f"removed links created by this transaction: {target.name}" in notes
    assert "links with candidate names remain" not in notes
    assert "required static runtime restoration verified" in notes
    assert run.restored()
    assert run.host.links["vlan30"]["ifindex"] != run.applied["vlan30"]["ifindex"]


def test_failed_new_bridge_is_removed_and_its_declared_member_survives(
    tmp_path, monkeypatch
):
    run = Transaction(tmp_path, monkeypatch, PHYSICAL, with_devices(PHYSICAL, BRIDGE))
    notes = run.fail(lambda: run.host.links["eth1"]["master"] == "br0" or 1 / 0)
    assert run.host.deletions() == ["br0"]
    assert "removed links created by this transaction: br0" in notes
    assert "required static runtime restoration verified" in notes
    assert run.restored()
    assert run.host.links["eth1"]["ifindex"] == run.applied["eth1"]["ifindex"]


def test_failed_bridge_rename_restores_the_previous_bridge_and_membership(
    tmp_path, monkeypatch
):
    old = with_devices(PHYSICAL, BRIDGE)
    run = Transaction(
        tmp_path, monkeypatch, old, with_devices(PHYSICAL, replace(BRIDGE, name="br1"))
    )
    notes = run.fail()
    assert run.host.mutations() == [detach("eth1"), delete("br0"), delete("br1")]
    assert "removed links created by this transaction: br1" in notes
    assert "required static runtime restoration verified" in notes
    assert run.restored()
    assert run.host.links["eth1"]["master"] == "br0"


def test_candidate_vlan_port_is_removed_before_its_candidate_bridge(
    tmp_path, monkeypatch
):
    bridge = replace(BRIDGE, settings=BridgeSettings(("vlan",)))
    run = Transaction(
        tmp_path, monkeypatch, PHYSICAL, with_devices(PHYSICAL, VLAN, bridge)
    )
    notes = run.fail(lambda: run.host.links["vlan30"]["master"] == "br0" or 1 / 0)
    assert run.host.deletions() == ["vlan30", "br0"]
    assert "removed links created by this transaction: vlan30, br0" in notes
    assert run.restored()


def unrelated_link(host):
    host.add("vlan30")


def other_parent(host):
    host.add_vlan("vlan30", "eth1", 30)


def other_tag(host):
    host.add_vlan("vlan30", "eth0", 31)


def same_identity(host):
    host.add_vlan("vlan30", "eth0", 30)


@pytest.mark.parametrize(
    "replacement,reason",
    [
        (unrelated_link, "kind None instead of vlan"),
        (other_parent, "parent eth1 instead of eth0"),
        (other_tag, "VLAN ID 31 instead of 30"),
        (same_identity, "interface index"),
    ],
)
def test_foreign_link_that_replaced_the_candidate_is_preserved(
    tmp_path, monkeypatch, replacement, reason
):
    run = Transaction(tmp_path, monkeypatch, PHYSICAL, with_devices(PHYSICAL, VLAN))

    def replace_candidate():
        run.host.remove("vlan30")
        replacement(run.host)

    notes = run.fail(replace_candidate)
    foreign = dict(run.host.links["vlan30"])
    assert not run.host.mutations()
    assert run.host.links["vlan30"] == foreign
    assert "scoped virtual cleanup failed: vlan30: left in place" in notes
    assert "not proven to be created by this transaction" in notes
    assert reason in notes
    assert "previous configuration reloaded" in notes
    assert "links with candidate names remain after recovery: vlan30" in notes
    assert "runtime recovery incomplete" in notes
    assert "restoration verified" not in notes
    assert run.files() == run.previous_files


@pytest.mark.parametrize("stage", ["before-check", "before-baseline", "altname"])
def test_name_occupied_before_the_candidate_reload_is_never_claimed(
    tmp_path, monkeypatch, stage
):
    run = Transaction(tmp_path, monkeypatch, PHYSICAL, with_devices(PHYSICAL, VLAN))
    if stage == "before-check":
        run.host.add_vlan("vlan30", "eth0", 30)  # absent when planned
    elif stage == "altname":
        run.host.links["eth1"]["altnames"] = ["vlan30"]
    else:

        def appear(arguments, kwargs):
            if arguments == DUMP and "vlan30" not in run.host.links:
                run.host.add_vlan("vlan30", "eth0", 30)
            return None

        run.host.hooks.append(appear)
    with pytest.raises(NetworkdApplyError) as error:
        run.apply(verify=lambda: pytest.fail("collision reached verification"))
    assert "appeared before reload" in str(error.value) or (
        "alternative name of eth1" in str(error.value)
    )
    assert not run.host.mutations()
    assert run.host.calls.count(RELOAD) == 1  # only the recovery reload
    assert "scoped virtual cleanup" not in " ".join(error.value.__notes__)
    assert run.files() == run.previous_files


def test_foreign_link_created_during_the_candidate_reload_is_preserved(
    tmp_path, monkeypatch
):
    run = Transaction(tmp_path, monkeypatch, PHYSICAL, with_devices(PHYSICAL, VLAN))

    def race(arguments, kwargs):
        if arguments == RELOAD and kwargs["check"]:
            run.host.add_vlan("vlan30", "eth1", 30)  # networkd finds the name taken
        return None

    run.host.hooks.append(race)
    with pytest.raises(
        NetworkdApplyError, match="not the device this transaction requested"
    ) as error:
        run.apply(verify=lambda: pytest.fail("foreign link reached verification"))
    notes = " ".join(error.value.__notes__)
    assert "apply failed during candidate link registration" in notes
    assert "left in place, not proven to be created by this transaction" in notes
    assert not run.host.mutations()
    assert run.host.links["vlan30"]["link"] == "eth1"


def test_preexisting_link_renamed_onto_the_candidate_name_is_preserved(
    tmp_path, monkeypatch
):
    run = Transaction(tmp_path, monkeypatch, PHYSICAL, with_devices(PHYSICAL, VLAN))
    foreign = run.host.add_vlan("foreign30", "eth0", 30)

    def rename_and_fail(arguments, kwargs):
        if arguments == RELOAD and kwargs["check"]:
            # The requested identity under the requested name, but an old object.
            del run.host.links["foreign30"]
            foreign["ifname"] = "vlan30"
            run.host.links["vlan30"] = foreign
            return refuse(arguments, "reload failed")
        return None

    run.host.hooks.append(rename_and_fail)
    with pytest.raises(NetworkdApplyError, match="native reload") as error:
        run.apply()
    assert f"interface index {foreign['ifindex']} predates the reload" in str(
        error.value
    )
    assert not run.host.mutations()
    assert run.host.links["vlan30"] is foreign


def test_candidate_that_disappeared_needs_no_cleanup(tmp_path, monkeypatch):
    run = Transaction(tmp_path, monkeypatch, PHYSICAL, with_devices(PHYSICAL, VLAN))
    notes = run.fail(lambda: run.host.remove("vlan30"))
    assert not run.host.mutations()
    assert "removed links created by this transaction" not in notes
    assert "scoped virtual cleanup completed" in notes
    assert "required static runtime restoration verified" in notes
    assert run.restored()


def test_cleanup_command_failure_still_restores_and_reports_incomplete(
    tmp_path, monkeypatch
):
    second = NetworkDevice("vlan-two", "vlan40", VLANSettings("nic", 40))
    run = Transaction(
        tmp_path, monkeypatch, PHYSICAL, with_devices(PHYSICAL, VLAN, second)
    )
    run.host.hooks.append(
        lambda arguments, kwargs: (
            refuse(arguments) if arguments == delete("vlan30") else None
        )
    )
    notes = run.fail()
    # The failure for vlan30 does not stop the cleanup of vlan40 or the reload.
    assert run.host.calls.count(delete("vlan30")) == 1
    assert "vlan40" not in run.host.links
    assert "removed links created by this transaction: vlan40" in notes
    assert "scoped virtual cleanup failed: vlan30" in notes
    assert "Operation not permitted" in notes
    assert "previous configuration reloaded" in notes
    assert "links with candidate names remain after recovery: vlan30" in notes
    assert "runtime recovery incomplete" in notes
    assert "restoration verified" not in notes
    assert run.files() == run.previous_files
    assert run.recovery_verified  # verification ran; its success is not enough


@pytest.mark.parametrize("raises", [False, True])
def test_recovery_reload_failure_is_reported_after_cleanup(
    tmp_path, monkeypatch, raises
):
    old = with_devices(PHYSICAL, VLAN)
    run = Transaction(
        tmp_path, monkeypatch, old, with_devices(PHYSICAL, replace(VLAN, name="lan30"))
    )

    def fail_recovery_reload(arguments, kwargs):
        if arguments == RELOAD and not kwargs["check"]:
            if raises:
                raise subprocess.TimeoutExpired(arguments, kwargs["timeout"])
            return refuse(arguments, "networkd is not running")
        return None

    run.host.hooks.append(fail_recovery_reload)
    notes = run.fail()
    assert "removed links created by this transaction: lan30" in notes
    assert "recovery reload failed" in notes
    assert "previous configuration reloaded" not in notes
    assert "verified" not in notes and not run.recovery_verified
    assert "lan30" not in run.host.links
    assert run.files() == run.previous_files


def test_late_creation_after_cleanup_is_reported_not_deleted(tmp_path, monkeypatch):
    run = Transaction(tmp_path, monkeypatch, PHYSICAL, with_devices(PHYSICAL, VLAN))

    def slow_networkd(arguments, kwargs):
        if arguments != RELOAD:
            return None
        if not kwargs["check"]:
            # The candidate request completes only while the previous files load.
            run.host.add_vlan("vlan30", "eth0", 30)
        return subprocess.CompletedProcess(arguments, 0, "", "")

    run.host.hooks.append(slow_networkd)
    with pytest.raises(
        NetworkdApplyError, match="timed out waiting for networkd to create vlan30"
    ) as error:
        run.apply(reload_timeout=0.2)
    notes = " ".join(error.value.__notes__)
    assert not run.host.mutations()
    assert "scoped virtual cleanup completed" in notes
    assert (
        "links with candidate names remain after recovery: vlan30; "
        "inspect them before retrying" in notes
    )
    assert "runtime recovery incomplete" in notes
    assert "restoration verified" not in notes
    assert "vlan30" in run.host.links


@pytest.mark.parametrize(
    "candidate,observed_stp,removed",
    [
        (VLAN, None, True),
        (replace(BRIDGE, settings=BridgeSettings(("port",), False)), False, True),
        (replace(BRIDGE, settings=BridgeSettings(("port",), False)), True, False),
    ],
    ids=["vlan", "bridge", "bridge-with-other-stp"],
)
def test_unregistered_candidate_needs_a_new_kernel_object_and_requested_properties(
    tmp_path, monkeypatch, candidate, observed_stp, removed
):
    run = Transaction(
        tmp_path, monkeypatch, PHYSICAL, with_devices(PHYSICAL, candidate)
    )

    def created_then_timed_out(arguments, kwargs):
        if arguments == RELOAD and kwargs["check"]:
            run.host.reload()
            if observed_stp is not None:
                data = run.host.links[candidate.name]["linkinfo"]["info_data"]
                data["stp_state"] = int(observed_stp)
            raise subprocess.TimeoutExpired(arguments, kwargs["timeout"])
        return None

    run.host.hooks.append(created_then_timed_out)
    with pytest.raises(NetworkdApplyError, match="native reload") as error:
        run.apply()
    assert (candidate.name not in run.host.links) == removed
    assert run.host.deletions() == ([candidate.name] if removed else [])
    if removed:
        assert f"removed links created by this transaction: {candidate.name}" in str(
            error.value
        )
        assert run.restored()
    else:
        assert "STP state 1 instead of 0" in str(error.value)


def test_cleanup_never_releases_ports_the_candidate_did_not_declare(
    tmp_path, monkeypatch
):
    run = Transaction(tmp_path, monkeypatch, PHYSICAL, with_devices(PHYSICAL, BRIDGE))
    notes = run.fail(lambda: run.host.add("foreign0", master="br0"))
    assert not run.host.mutations()
    assert "deleting br0 would affect other links: unexpected ports foreign0" in notes
    assert run.host.links["foreign0"]["master"] == "br0"
    assert "runtime recovery incomplete" in notes


def test_cleanup_never_destroys_links_stacked_on_the_candidate(tmp_path, monkeypatch):
    run = Transaction(tmp_path, monkeypatch, PHYSICAL, with_devices(PHYSICAL, VLAN))
    notes = run.fail(lambda: run.host.add_vlan("foreign.7", "vlan30", 7))
    assert not run.host.mutations()
    assert "links stacked on it foreign.7" in notes
    assert {"vlan30", "foreign.7"} <= set(run.host.links)


def test_unreadable_candidate_is_left_in_place_and_restoration_continues(
    tmp_path, monkeypatch
):
    run = Transaction(tmp_path, monkeypatch, PHYSICAL, with_devices(PHYSICAL, VLAN))
    registered = []

    def garbled_after_registration(arguments, kwargs):
        if arguments == inspect("vlan30") and RELOAD in run.host.calls:
            registered.append(arguments)
            if len(registered) > 1:
                return subprocess.CompletedProcess(arguments, 0, "not json", "")
        return None

    run.host.hooks.append(garbled_after_registration)
    notes = run.fail()
    assert not run.host.mutations()
    assert "scoped virtual cleanup failed: vlan30: cannot read link identity" in notes
    assert "previous configuration reloaded" in notes
    assert "cannot inspect candidate links after recovery" in notes
    assert "runtime recovery incomplete" in notes


def test_interrupted_verification_still_removes_the_candidate(tmp_path, monkeypatch):
    run = Transaction(tmp_path, monkeypatch, PHYSICAL, with_devices(PHYSICAL, VLAN))
    interruption = KeyboardInterrupt()

    def verify():
        raise interruption

    with pytest.raises(KeyboardInterrupt) as caught:
        run.apply(verify)
    assert caught.value is interruption
    assert "removed links created by this transaction: vlan30" in " ".join(
        interruption.__notes__
    )
    assert run.restored()


def test_recovery_cleanup_is_skipped_when_nothing_was_requested(tmp_path, monkeypatch):
    old = with_devices(PHYSICAL, VLAN)
    run = Transaction(tmp_path, monkeypatch, old, PHYSICAL)
    notes = run.fail()
    # A removal has no candidate: recovery only reloads the previous files.
    assert run.host.deletions() == ["vlan30"]
    assert "scoped virtual cleanup" not in notes
    assert "required static runtime restoration verified" in notes
    assert run.restored()
