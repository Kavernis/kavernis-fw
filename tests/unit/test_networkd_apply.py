import json
import os
import stat
import subprocess
from pathlib import Path

import pytest
from kavernis.backends.networkd import (
    NetworkdApplyError,
    NetworkdConfiguration,
    NetworkdValidationError,
    validate,
)
from kavernis.core.network_transition import (
    NetworkTransitionPlan,
    TransitionOperation,
    TransitionOperationKind,
)
from kavernis.models.device import (
    BridgeSettings,
    NetworkDevice,
    PhysicalSettings,
    VLANSettings,
)
from kavernis.models.network import NetworkModel


def test_reject_unsafe_generated_candidate() -> None:
    candidate = NetworkdConfiguration(
        files={"../outside.network": "[Match]\n[Network]\n"}
    )

    with pytest.raises(NetworkdValidationError, match="unsafe"):
        validate(candidate)


def test_apply_restores_managed_files_when_networkctl_reload_fails(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from kavernis.backends import networkd

    managed = tmp_path / "10-kavernis-old.network"
    managed.write_text("old\n", encoding="utf-8")
    managed.chmod(0o600)
    unmanaged = tmp_path / "20-unmanaged.network"
    unmanaged.write_text("keep\n", encoding="utf-8")

    calls = []

    def reload_fails(*args, **kwargs):
        calls.append((args, kwargs))
        if kwargs["check"]:
            raise subprocess.CalledProcessError(1, args[0], stderr="invalid config")
        return subprocess.CompletedProcess(args[0], 0)

    monkeypatch.setattr(networkd.subprocess, "run", reload_fails)
    candidate = NetworkdConfiguration(
        files={"10-kavernis-new.network": "[Match]\nName=eth1\n\n[Network]\n"}
    )

    with pytest.raises(NetworkdApplyError, match="invalid config"):
        networkd.apply(candidate, tmp_path)

    assert managed.read_text(encoding="utf-8") == "old\n"
    assert stat.S_IMODE(managed.stat().st_mode) == 0o644
    assert not (tmp_path / "10-kavernis-new.network").exists()
    assert unmanaged.read_text(encoding="utf-8") == "keep\n"
    assert [args[0] for args, _ in calls] == [["networkctl", "reload"]] * 2


def test_apply_installs_networkd_artifacts_with_explicit_readable_mode(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from kavernis.backends import networkd

    monkeypatch.setattr(
        networkd.subprocess,
        "run",
        lambda *args, **kwargs: subprocess.CompletedProcess(args[0], 0),
    )
    candidate = NetworkdConfiguration(
        files={
            "10-kavernis-lan.network": "[Match]\nName=eth1\n\n[Network]\n",
            "10-kavernis-guests.netdev": (
                "[NetDev]\nName=eth1.20\nKind=vlan\n\n[VLAN]\nId=20\n"
            ),
        }
    )

    networkd.apply(candidate, tmp_path)

    for filename in candidate.files:
        assert stat.S_IMODE((tmp_path / filename).stat().st_mode) == 0o644


def test_apply_networkd_mode_is_independent_of_umask(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from kavernis.backends import networkd

    monkeypatch.setattr(
        networkd.subprocess,
        "run",
        lambda *args, **kwargs: subprocess.CompletedProcess(args[0], 0),
    )
    candidate = NetworkdConfiguration(
        files={"10-kavernis-lan.network": "[Match]\nName=eth1\n\n[Network]\n"}
    )
    old_umask = os.umask(0o077)
    try:
        networkd.apply(candidate, tmp_path)
    finally:
        os.umask(old_umask)

    assert stat.S_IMODE((tmp_path / "10-kavernis-lan.network").stat().st_mode) == 0o644


def test_apply_corrects_existing_artifact_permissions_with_atomic_replace(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from kavernis.backends import networkd

    monkeypatch.setattr(
        networkd.subprocess,
        "run",
        lambda *args, **kwargs: subprocess.CompletedProcess(args[0], 0),
    )
    artifact = tmp_path / "10-kavernis-lan.network"
    artifact.write_text("old\n", encoding="utf-8")
    artifact.chmod(0o600)
    previous_inode = artifact.stat().st_ino
    candidate = NetworkdConfiguration(
        files={"10-kavernis-lan.network": "[Match]\nName=eth1\n\n[Network]\n"}
    )

    networkd.apply(candidate, tmp_path)

    assert artifact.stat().st_ino != previous_inode
    assert stat.S_IMODE(artifact.stat().st_mode) == 0o644


def test_drift_reports_missing_modified_and_unexpected_owned_files(tmp_path):
    from kavernis.backends.networkd import inspect_artifact_drift
    from kavernis.state.models import ArtifactDriftKind

    (tmp_path / "10-kavernis-modified.network").write_bytes(b"modified\xff\n")
    (tmp_path / "10-kavernis-unexpected.netdev").write_bytes(b"unexpected\n")
    (tmp_path / "20-unrelated.network").write_bytes(b"unrelated\n")
    observed = inspect_artifact_drift(
        {
            "10-kavernis-missing.network": "a" * 64,
            "10-kavernis-modified.network": "b" * 64,
        },
        tmp_path,
    )
    assert {item.filename: item.kind for item in observed} == {
        "10-kavernis-missing.network": ArtifactDriftKind.MISSING,
        "10-kavernis-modified.network": ArtifactDriftKind.MODIFIED,
        "10-kavernis-unexpected.netdev": ArtifactDriftKind.UNEXPECTED,
    }


@pytest.mark.parametrize(
    "content",
    [
        "[Match]\nName=*\n\n[Network]\n",
        "[Match]\nName=eth0\n\n[Network]\nAddress=999.0.0.1/24\n",
        "[Match]\nName=eth0\n\n[Network]\nUnknown=yes\n",
        "[Match]\nName=eth0\n\n[Network]\nDHCP=maybe\n",
    ],
)
def test_native_validation_rejects_unsafe_or_invalid_network_syntax(content):
    with pytest.raises(NetworkdValidationError):
        validate(NetworkdConfiguration({"10-kavernis-nic.network": content}))


def test_owned_symlink_is_rejected_without_touching_target(tmp_path, monkeypatch):
    from kavernis.backends import networkd

    outside = tmp_path / "unrelated.network"
    outside.write_text("keep\n")
    link = tmp_path / "10-kavernis-nic.network"
    link.symlink_to(outside)
    monkeypatch.setattr(
        networkd.subprocess, "run", lambda *_args, **_kwargs: pytest.fail()
    )
    with pytest.raises(NetworkdApplyError, match="not a regular file"):
        networkd.apply(
            NetworkdConfiguration(
                {
                    "10-kavernis-nic.network": "[Match]\nName=eth0\n\n[Network]\n",
                }
            ),
            tmp_path,
        )
    assert outside.read_text() == "keep\n"
    assert link.is_symlink()


def test_failed_artifact_recovery_is_reported(tmp_path, monkeypatch):
    from kavernis.backends import networkd

    (tmp_path / "10-kavernis-old.network").write_text("previous\n")

    def fail(path, _content):
        path.write_bytes(b"partial update")
        raise OSError("disk failed")

    monkeypatch.setattr(networkd, "_write_atomically", fail)
    with pytest.raises(NetworkdApplyError, match="artifact recovery failed"):
        networkd.apply(
            NetworkdConfiguration(
                {
                    "10-kavernis-old.network": "[Match]\nName=eth0\n\n[Network]\n",
                }
            ),
            tmp_path,
        )


def test_failed_recovery_reload_is_reported(tmp_path, monkeypatch):
    from kavernis.backends import networkd

    def reload_fails(arguments, **kwargs):
        if kwargs["check"]:
            raise subprocess.CalledProcessError(
                1, arguments, stderr="activation failed"
            )
        return subprocess.CompletedProcess(arguments, 1, stderr="recovery failed")

    monkeypatch.setattr(networkd.subprocess, "run", reload_fails)
    with pytest.raises(
        NetworkdApplyError, match="recovery reload failed: recovery failed"
    ):
        networkd.apply(
            NetworkdConfiguration(
                {
                    "10-kavernis-nic.network": "[Match]\nName=eth0\n\n[Network]\n",
                }
            ),
            tmp_path,
        )


def test_reload_timeout_restores_artifacts_and_is_bounded(tmp_path, monkeypatch):
    from kavernis.backends import networkd

    candidate = NetworkdConfiguration(
        {
            "10-kavernis-nic.network": "[Match]\nName=eth0\n\n[Network]\n",
        }
    )
    calls = []

    def run(args, **kwargs):
        calls.append(kwargs)
        if kwargs["check"]:
            raise subprocess.TimeoutExpired(args, kwargs["timeout"])
        return subprocess.CompletedProcess(args, 0)

    monkeypatch.setattr(subprocess, "run", run)
    with pytest.raises(NetworkdApplyError, match="native reload"):
        networkd.apply(candidate, tmp_path, reload_timeout=0.1)
    assert not list(tmp_path.iterdir())
    assert [call["timeout"] for call in calls] == [0.1, 0.1]


def test_interrupt_reading_artifact_baseline_does_not_start_recovery(
    tmp_path, monkeypatch
):
    from kavernis.backends import networkd

    interruption = KeyboardInterrupt()

    def cancel(*args):
        raise interruption

    monkeypatch.setattr(networkd, "_managed_files_bytes", cancel)
    monkeypatch.setattr(
        networkd, "_restore", lambda *a: pytest.fail("recovery before mutation")
    )
    with pytest.raises(KeyboardInterrupt) as caught:
        networkd.apply(
            NetworkdConfiguration(
                {
                    "10-kavernis-nic.network": "[Match]\nName=eth0\n\n[Network]\n",
                }
            ),
            tmp_path,
        )
    assert caught.value is interruption
    assert "before native mutation" in " ".join(interruption.__notes__)


def test_debian_13_structural_lifecycle_uses_only_systemd_257_commands(
    tmp_path, monkeypatch
):
    from kavernis.backends import networkd

    calls = []
    links = {"eth0", "vlan100"}
    descriptions = iter([{"Interfaces": [{"Name": "vlan100"}]}, {"Interfaces": []}])

    def run(arguments, **kwargs):
        calls.append(arguments)
        if arguments == ["networkctl", "--json=short", "status", "--all"]:
            return subprocess.CompletedProcess(
                arguments, 0, json.dumps(next(descriptions)), ""
            )
        if arguments[:5] == ["ip", "-j", "-d", "link", "show"]:
            name = arguments[-1]
            return subprocess.CompletedProcess(
                arguments, 0 if name in links else 1, "", "Cannot find device"
            )
        if arguments[:3] == ["ip", "link", "delete"]:
            links.remove(arguments[-1])
        return subprocess.CompletedProcess(arguments, 0, "", "")

    monkeypatch.setattr(networkd.subprocess, "run", run)
    plan = NetworkTransitionPlan(
        (),
        (
            TransitionOperation(
                TransitionOperationKind.DETACH,
                "vlan",
                "vlan100",
                "detach from bridge",
            ),
            TransitionOperation(
                TransitionOperationKind.DELETE,
                "vlan",
                "vlan100",
                "delete old VLAN",
            ),
            TransitionOperation(
                TransitionOperationKind.RELOAD,
                "networkd",
                "networkd",
                "reload target artifacts",
            ),
            TransitionOperation(
                TransitionOperationKind.CREATE,
                "vlan",
                "vlan100",
                "recreate VLAN",
            ),
        ),
        ("vlan100",),
        ("vlan100",),
        ("vlan100",),
    )
    networkd.apply(
        NetworkdConfiguration(
            {"10-kavernis-vlan.network": "[Match]\nName=vlan100\n\n[Network]\n"}
        ),
        tmp_path,
        transition_plan=plan,
        model=NetworkModel(
            (
                NetworkDevice("parent", "eth0", PhysicalSettings()),
                NetworkDevice("vlan", "vlan100", VLANSettings("parent", 100)),
            ),
            (),
        ),
    )
    assert calls == [
        ["ip", "link", "set", "dev", "vlan100", "nomaster"],
        ["ip", "link", "delete", "dev", "vlan100"],
        ["ip", "-j", "-d", "link", "show", "dev", "vlan100"],
        ["networkctl", "--json=short", "status", "--all"],
        ["ip", "-j", "-d", "link", "show", "dev", "vlan100"],
        ["networkctl", "--json=short", "status", "--all"],
        ["ip", "-j", "-d", "link", "show", "dev", "vlan100"],
        ["networkctl", "reload"],
    ]


def test_structural_recovery_removes_only_plan_owned_virtual_identities(
    tmp_path, monkeypatch
):
    from kavernis.backends import networkd

    calls = []
    links = {"old0"}

    def run(arguments, **kwargs):
        calls.append(arguments)
        if arguments == ["networkctl", "--json=short", "status", "--all"]:
            return subprocess.CompletedProcess(arguments, 0, '{"Interfaces": []}', "")
        if arguments[:5] == ["ip", "-j", "-d", "link", "show"]:
            name = arguments[-1]
            return subprocess.CompletedProcess(
                arguments, 0 if name in links else 1, "", "Cannot find device"
            )
        if arguments[:3] == ["ip", "link", "delete"]:
            links.discard(arguments[-1])
        return subprocess.CompletedProcess(arguments, 0, "", "")

    monkeypatch.setattr(networkd.subprocess, "run", run)
    (tmp_path / "10-kavernis-old.network").write_text(
        "[Match]\nName=old0\n\n[Network]\n"
    )
    plan = NetworkTransitionPlan(
        (),
        (
            TransitionOperation(
                TransitionOperationKind.DELETE,
                "old",
                "old0",
                "replace old virtual",
            ),
        ),
        ("old0",),
        ("new0",),
        ("old0", "new0"),
    )
    with pytest.raises(RuntimeError, match="verification failed"):
        networkd.apply(
            NetworkdConfiguration(
                {"10-kavernis-new.network": "[Match]\nName=new0\n\n[Network]\n"}
            ),
            tmp_path,
            transition_plan=plan,
            model=NetworkModel(
                (NetworkDevice("parent", "eth0", PhysicalSettings()),), ()
            ),
            verify=lambda: (_ for _ in ()).throw(RuntimeError("verification failed")),
        )
    assert ["ip", "link", "delete", "dev", "old0"] in calls
    assert ["ip", "link", "delete", "dev", "new0"] not in calls
    assert (tmp_path / "10-kavernis-old.network").exists()
    assert not (tmp_path / "10-kavernis-new.network").exists()


@pytest.mark.parametrize(
    "observed_tag,deny_delete,message",
    [
        (10, False, "scoped virtual cleanup completed"),
        (10, True, "scoped virtual cleanup failed"),
        (20, False, "replacement identity does not match"),
    ],
)
def test_recovery_validates_replacement_and_reloads_previous_files(
    tmp_path, monkeypatch, observed_tag, deny_delete, message
):
    from kavernis.backends import networkd

    calls = []
    links = {"new0"}
    reloaded = False

    def run(arguments, **kwargs):
        nonlocal reloaded
        calls.append(arguments)
        if arguments == ["networkctl", "--json=short", "status", "--all"]:
            return subprocess.CompletedProcess(arguments, 0, '{"Interfaces": []}', "")
        if arguments[:5] == ["ip", "-j", "-d", "link", "show"]:
            name = arguments[-1]
            return subprocess.CompletedProcess(
                arguments,
                0 if name in links else 1,
                json.dumps(
                    [
                        {
                            "ifname": "new0",
                            "link": "eth0",
                            "linkinfo": {
                                "info_kind": "vlan",
                                "info_data": {"id": observed_tag},
                            },
                        }
                    ]
                ),
                "Cannot find device",
            )
        if arguments[:3] == ["ip", "link", "delete"]:
            if reloaded and deny_delete:
                raise subprocess.CalledProcessError(
                    1, arguments, stderr="permission denied"
                )
            links.remove("new0")
        if arguments == ["networkctl", "reload"] and kwargs["check"]:
            reloaded = True
            links.add("new0")
        return subprocess.CompletedProcess(arguments, 0, "", "")

    monkeypatch.setattr(networkd.subprocess, "run", run)
    plan = NetworkTransitionPlan(
        (),
        (
            TransitionOperation(
                TransitionOperationKind.DELETE, "new", "new0", "retire old VLAN"
            ),
            TransitionOperation(
                TransitionOperationKind.CREATE,
                "new",
                "new0",
                "create new VLAN",
            ),
        ),
        ("new0",),
        ("new0",),
        ("new0",),
    )
    with pytest.raises(RuntimeError, match="candidate verification failed") as caught:
        networkd.apply(
            NetworkdConfiguration(
                {"10-kavernis-new.network": "[Match]\nName=eth0\n\n[Network]\n"}
            ),
            tmp_path,
            transition_plan=plan,
            model=NetworkModel(
                (
                    NetworkDevice("parent", "eth0", PhysicalSettings()),
                    NetworkDevice("new", "new0", VLANSettings("parent", 10)),
                ),
                (),
            ),
            verify=lambda: (_ for _ in ()).throw(
                RuntimeError("candidate verification failed")
            ),
        )
    notes = " ".join(caught.value.__notes__)
    assert message in notes
    assert calls.count(["ip", "link", "delete", "dev", "new0"]) == (
        2 if observed_tag == 10 else 1
    )
    assert "previous configuration reloaded" in notes
    assert calls[-1] == ["networkctl", "reload"]


def test_attachment_failure_does_not_delete_previously_applied_devices(
    tmp_path, monkeypatch
):
    from kavernis.backends import networkd

    calls = []

    def run(arguments, **kwargs):
        calls.append(arguments)
        if arguments[:5] == ["ip", "-j", "-d", "link", "show"]:
            return subprocess.CompletedProcess(arguments, 0, "", "")
        return subprocess.CompletedProcess(arguments, 0, "", "")

    monkeypatch.setattr(networkd.subprocess, "run", run)
    plan = NetworkTransitionPlan(
        (),
        (
            TransitionOperation(
                TransitionOperationKind.ATTACH,
                "member",
                "eth1",
                "attach to existing bridge",
            ),
        ),
        ("br0",),
        ("br0",),
        (),
    )
    model = NetworkModel(
        (
            NetworkDevice("parent", "eth0", PhysicalSettings()),
            NetworkDevice("member", "eth1", PhysicalSettings()),
            NetworkDevice("bridge", "br0", BridgeSettings(("member",))),
        ),
        (),
    )
    with pytest.raises(RuntimeError, match="verification failed"):
        networkd.apply(
            NetworkdConfiguration(
                {"10-kavernis-bridge.network": "[Match]\nName=br0\n\n[Network]\n"}
            ),
            tmp_path,
            transition_plan=plan,
            model=model,
            verify=lambda: (_ for _ in ()).throw(RuntimeError("verification failed")),
        )
    assert not any(command[:3] == ["ip", "link", "delete"] for command in calls)


def test_recovery_never_deletes_a_candidate_that_appeared_without_our_creation(
    tmp_path, monkeypatch
):
    from kavernis.backends import networkd

    calls = []

    def run(arguments, **kwargs):
        calls.append(arguments)
        if arguments[0] == "ip":
            # Simulate an identity that appeared between planning and explicit
            # creation. Recovery must treat it as unproven ownership.
            return subprocess.CompletedProcess(arguments, 0, "", "")
        return subprocess.CompletedProcess(arguments, 0, "", "")

    monkeypatch.setattr(networkd.subprocess, "run", run)
    plan = NetworkTransitionPlan(
        (),
        (
            TransitionOperation(
                TransitionOperationKind.CREATE,
                "candidate",
                "candidate0",
                "create candidate VLAN",
            ),
        ),
        (),
        ("candidate0",),
        ("candidate0",),
    )
    with pytest.raises(NetworkdApplyError, match="appeared before reload"):
        networkd.apply(
            NetworkdConfiguration(
                {
                    "10-kavernis-candidate.network": (
                        "[Match]\nName=candidate0\n\n[Network]\n"
                    )
                }
            ),
            tmp_path,
            transition_plan=plan,
            model=NetworkModel(
                (
                    NetworkDevice("parent", "eth0", PhysicalSettings()),
                    NetworkDevice(
                        "candidate", "candidate0", VLANSettings("parent", 10)
                    ),
                ),
                (),
            ),
            verify=lambda: pytest.fail("collision reached verification"),
        )
    assert ["ip", "link", "delete", "dev", "candidate0"] not in calls


def test_debian_13_initial_bridge_and_vlan_are_created_by_reload(tmp_path, monkeypatch):
    from kavernis.backends import networkd
    from kavernis.core.network_transition import draft_transition

    model = NetworkModel(
        (
            NetworkDevice("nic", "eth0", PhysicalSettings()),
            NetworkDevice("mgmt", "eth1", PhysicalSettings()),
            NetworkDevice("vlan", "vlan100", VLANSettings("nic", 100)),
            NetworkDevice("bridge", "br0", BridgeSettings(("vlan",))),
        ),
        (),
    )
    candidate = networkd.generate(model)
    mgmt = tmp_path / "10-kavernis-mgmt.network"
    mgmt.write_text(candidate.files[mgmt.name])
    mgmt.chmod(0o644)
    before = mgmt.stat()
    calls = []

    def run(args, **kwargs):
        calls.append(args)
        if args[0] == "ip":
            return subprocess.CompletedProcess(args, 1, "", "Cannot find device")
        assert args == ["networkctl", "reload"]
        assert "VLAN=vlan100" in (tmp_path / "10-kavernis-nic.network").read_text()
        assert "Bridge=br0" in (tmp_path / "10-kavernis-vlan.network").read_text()
        return subprocess.CompletedProcess(args, 0)

    monkeypatch.setattr(subprocess, "run", run)
    networkd.apply(
        candidate,
        tmp_path,
        model=model,
        transition_plan=draft_transition(NetworkModel((model.devices[1],), ()), model),
    )
    assert mgmt.stat().st_ino == before.st_ino
    assert mgmt.stat().st_mtime_ns == before.st_mtime_ns
    assert calls == [
        ["ip", "-j", "-d", "link", "show", "dev", "br0"],
        ["ip", "-j", "-d", "link", "show", "dev", "vlan100"],
        ["networkctl", "reload"],
    ]


def test_recovery_before_reload_refreshes_deleted_vlan_definition_only(
    tmp_path, monkeypatch
):
    from kavernis.backends import networkd
    from kavernis.core.network_transition import draft_transition

    nics = (
        NetworkDevice("nic", "eth0", PhysicalSettings()),
        NetworkDevice("other", "eth1", PhysicalSettings()),
    )
    old = NetworkModel(
        (*nics, NetworkDevice("vlan", "vlan100", VLANSettings("nic", 100))), ()
    )
    new = NetworkModel(
        (*nics, NetworkDevice("vlan", "vlan100", VLANSettings("other", 100))), ()
    )
    baseline = networkd.generate(old)
    for name, content in baseline.files.items():
        (tmp_path / name).write_text(content)
        (tmp_path / name).chmod(0o644)
    unchanged = tmp_path / "10-kavernis-vlan.network"
    original_stat = unchanged.stat()
    netdev = tmp_path / "10-kavernis-vlan.netdev"
    original_netdev = netdev.stat()
    calls = []

    def interrupted(args, **kwargs):
        calls.append(args)
        if args[:3] == ["ip", "link", "delete"]:
            return subprocess.CompletedProcess(args, 0)
        if args[0] == "ip":
            raise KeyboardInterrupt()
        assert not kwargs["check"]
        assert unchanged.stat().st_ino == original_stat.st_ino
        assert unchanged.stat().st_mtime_ns == original_stat.st_mtime_ns
        assert netdev.stat().st_ino != original_netdev.st_ino
        assert {
            name: (tmp_path / name).read_text() for name in baseline.files
        } == baseline.files
        return subprocess.CompletedProcess(args, 0)

    monkeypatch.setattr(subprocess, "run", interrupted)
    with pytest.raises(KeyboardInterrupt) as error:
        networkd.apply(
            networkd.generate(new),
            tmp_path,
            model=new,
            transition_plan=draft_transition(old, new),
        )
    assert "previous configuration reloaded" in " ".join(error.value.__notes__)
    assert calls == [
        ["ip", "link", "delete", "dev", "vlan100"],
        ["ip", "-j", "-d", "link", "show", "dev", "vlan100"],
        ["networkctl", "reload"],
    ]


def test_stp_and_new_port_recover_through_reload_on_the_existing_bridge(
    tmp_path, monkeypatch
):
    from kavernis.backends import networkd
    from kavernis.core.network_transition import draft_transition

    ports = tuple(
        NetworkDevice(id, name, PhysicalSettings())
        for id, name in (("old-port", "eth0"), ("new-port", "eth1"), ("mgmt", "eth2"))
    )
    old = NetworkModel(
        (*ports, NetworkDevice("bridge", "br0", BridgeSettings(("old-port",), False))),
        (),
    )
    new = NetworkModel(
        (
            *ports,
            NetworkDevice(
                "bridge", "br0", BridgeSettings(("old-port", "new-port"), True)
            ),
        ),
        (),
    )
    baseline = networkd.generate(old)
    target = networkd.generate(new)
    for name, content in baseline.files.items():
        path = tmp_path / name
        path.write_text(content)
        path.chmod(0o644)
    stable = {
        name: (tmp_path / name).stat().st_ino
        for name in baseline.files
        if baseline.files[name] == target.files[name]
    }
    assert set(baseline.files) - stable.keys() == {
        "10-kavernis-bridge.netdev",
        "10-kavernis-new-port.network",
    }
    reloads = []

    def run(args, **kwargs):
        assert args == ["networkctl", "reload"]
        loaded = {name: (tmp_path / name).read_text() for name in baseline.files}
        reloads.append(loaded)
        assert all(
            (tmp_path / name).stat().st_ino == inode for name, inode in stable.items()
        )
        return subprocess.CompletedProcess(args, 0)

    def fail_verification():
        raise RuntimeError("injected verification failure")

    monkeypatch.setattr(subprocess, "run", run)
    with pytest.raises(RuntimeError, match="injected verification failure"):
        networkd.apply(
            target,
            tmp_path,
            model=new,
            transition_plan=draft_transition(old, new),
            verify=fail_verification,
            record=lambda: pytest.fail("unverified apply recorded"),
        )
    assert reloads == [target.files, baseline.files]


@pytest.mark.parametrize(
    "master_after_reload,fail_verification",
    [("kv-test-br", False), (None, False), ("foreign-br", False), ("kv-test-br", True)],
    ids=["explicit-detach", "already-detached", "unexpected-master", "recover"],
)
def test_removed_bridge_member_detaches_only_after_reload(
    tmp_path, monkeypatch, master_after_reload, fail_verification
):
    from kavernis.backends import networkd
    from kavernis.backends.network_runtime import NetworkRuntimeSnapshot, RuntimeLink
    from kavernis.core.network_transition import plan_transition

    ports = (
        NetworkDevice("test-nic", "kv-test-a", PhysicalSettings()),
        NetworkDevice("test-nic-three", "kv-test-d", PhysicalSettings()),
        NetworkDevice("test-vlan", "kv-test-vlan", VLANSettings("test-nic", 30)),
    )
    old = NetworkModel(
        (
            *ports,
            NetworkDevice(
                "test-bridge",
                "kv-test-br",
                BridgeSettings(("test-vlan", "test-nic-three"), False),
            ),
        ),
        (),
    )
    new = NetworkModel(
        (
            *ports,
            NetworkDevice(
                "test-bridge", "kv-test-br", BridgeSettings(("test-vlan",), False)
            ),
        ),
        (),
    )
    observed = NetworkRuntimeSnapshot(
        (
            RuntimeLink("kv-test-a"),
            RuntimeLink("kv-test-d", master="kv-test-br"),
            RuntimeLink("kv-test-vlan", "vlan", "kv-test-a", 30, master="kv-test-br"),
            RuntimeLink("kv-test-br", "bridge", stp=False),
        )
    )
    plan = plan_transition(old, new, observed)
    assert [(operation.kind, operation.device_id) for operation in plan.operations] == [
        (TransitionOperationKind.RELOAD, "networkd"),
        (TransitionOperationKind.DETACH, "test-nic-three"),
        (TransitionOperationKind.VERIFY, "test-bridge"),
        (TransitionOperationKind.VERIFY, "test-vlan"),
    ]
    assert plan.recovery_delete_names == ()

    baseline = networkd.generate(old)
    candidate = networkd.generate(new)
    for name, content in baseline.files.items():
        path = tmp_path / name
        path.write_text(content)
        path.chmod(0o644)
    member_artifact = tmp_path / "10-kavernis-test-nic-three.network"
    bridge_artifact = tmp_path / "10-kavernis-test-bridge.netdev"
    vlan_artifact = tmp_path / "10-kavernis-test-vlan.network"
    retained_inodes = [path.stat().st_ino for path in (bridge_artifact, vlan_artifact)]

    reload = ["networkctl", "reload"]
    inspect = ["ip", "-j", "-d", "link", "show", "dev", "kv-test-d"]
    detach = ["ip", "link", "set", "dev", "kv-test-d", "nomaster"]
    calls = []

    def run(args, *, check, **kwargs):
        calls.append(args)
        if args == reload and check:
            assert "Bridge=" not in member_artifact.read_text()
        elif args == reload:
            assert "Bridge=kv-test-br\n" in member_artifact.read_text()
        elif args == inspect:
            link = {"ifname": "kv-test-d"}
            if master_after_reload is not None:
                link["master"] = master_after_reload
            return subprocess.CompletedProcess(args, 0, json.dumps([link]))
        elif args != detach:
            pytest.fail(f"unexpected command: {args}")
        return subprocess.CompletedProcess(args, 0)

    def verify():
        calls.append("verify")
        if fail_verification:
            raise RuntimeError("candidate failed verification")

    def activate():
        networkd.apply(
            candidate,
            tmp_path,
            model=new,
            transition_plan=plan,
            verify=verify,
            verify_recovery=lambda: calls.append("verify recovery"),
            record=lambda: calls.append("record"),
        )

    monkeypatch.setattr(subprocess, "run", run)
    if master_after_reload == "foreign-br":
        with pytest.raises(NetworkdApplyError, match="unexpected master foreign-br"):
            activate()
        assert calls == [reload, inspect, reload, "verify recovery"]
    elif fail_verification:
        with pytest.raises(RuntimeError, match="candidate failed verification"):
            activate()
        assert calls == [reload, inspect, detach, "verify", reload, "verify recovery"]
    else:
        activate()
        mutations = [detach] if master_after_reload else []
        assert calls == [reload, inspect, *mutations, "verify", "record"]
    assert [
        path.stat().st_ino for path in (bridge_artifact, vlan_artifact)
    ] == retained_inodes
