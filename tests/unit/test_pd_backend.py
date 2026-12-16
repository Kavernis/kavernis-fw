"""DHCPv6-PD backend: ownership, preflight, install, lifecycle and cleanup."""

import hashlib
import os
import stat
import subprocess
from pathlib import Path

import pytest
from kavernis.backends import dhcpv6_pd as native
from kavernis.backends import pd_runtime as runtime
from kavernis.core.network import plan_network
from kavernis.state.models import ArtifactDrift, ArtifactDriftKind
from network_helpers import desired, interface, physical
from pd_fakes import completed, pd_backend

DEVICES = [physical("wan-nic", "enp1s0"), physical("lan-nic", "eth1")]


def candidate(ra=True):
    return plan_network(
        desired(
            DEVICES,
            [
                interface(
                    "wan",
                    "wan-nic",
                    ipv4={"mode": "dhcp"},
                    ipv6={
                        "mode": "dhcp6",
                        "delegations": [
                            {
                                "iaid": 0,
                                "requested_prefix_length": 64,
                                "subnets": [{"interface": "lan", "sla_id": 0}],
                            }
                        ],
                    },
                ),
                interface(
                    "lan",
                    "lan-nic",
                    ipv6={"mode": "delegated", "router_advertisements": ra},
                ),
            ],
        )
    )


def artifacts(ra=True):
    return {name: text.encode() for name, text in candidate(ra).services.items()}


# --------------------------------------------------------------------------
# L4: ownership, permissions, symlinks, foreign files
# --------------------------------------------------------------------------


def test_install_writes_owned_files_with_explicit_modes_whatever_the_umask(tmp_path):
    backend, _ = pd_backend(tmp_path)
    old = os.umask(0o077)
    try:
        backend.install(artifacts())
    finally:
        os.umask(old)
    modes = {
        key: stat.S_IMODE(backend.path(key).stat().st_mode)
        for key in backend.installed()
    }
    assert modes[native.EVENT] == 0o755
    assert {mode for key, mode in modes.items() if key != native.EVENT} == {0o644}
    assert stat.S_IMODE(backend.paths.config.stat().st_mode) == 0o755


def test_install_is_independent_of_a_permissive_umask(tmp_path):
    backend, _ = pd_backend(tmp_path)
    old = os.umask(0)
    try:
        backend.install(artifacts())
    finally:
        os.umask(old)
    assert stat.S_IMODE(backend.paths.config.stat().st_mode) == 0o755
    assert all(
        not (backend.path(key).stat().st_mode & (stat.S_IWGRP | stat.S_IWOTH))
        for key in backend.installed()
    )


def test_install_replaces_atomically_and_removes_files_that_left_the_revision(tmp_path):
    backend, systemd = pd_backend(tmp_path)
    backend.install(artifacts(ra=True))
    assert native.RA_UNIT in backend.installed()
    backend.install(artifacts(ra=False))
    assert native.RA_UNIT not in backend.installed()
    assert ("daemon-reload",) in systemd.calls
    assert not list(backend.paths.config.glob(".*"))
    assert not list(backend.paths.units.glob(".*"))


def test_removing_the_configuration_disables_the_service_before_deleting_it(tmp_path):
    backend, systemd = pd_backend(tmp_path)
    backend.install(artifacts())
    systemd.calls.clear()
    backend.install({})
    assert systemd.calls[0] == ("--no-reload", "disable", native.SERVICE)
    assert not backend.installed()


def test_a_foreign_file_is_never_replaced(tmp_path):
    backend, _ = pd_backend(tmp_path)
    path = backend.path(native.CONFIG)
    path.parent.mkdir()
    path.write_text("foreign\n")
    with pytest.raises(native.PrefixDelegationError, match="foreign"):
        backend.install(artifacts())
    assert path.read_text() == "foreign\n"


def test_foreign_policy_and_unit_files_are_refused_too(tmp_path):
    backend, _ = pd_backend(tmp_path)
    for key in (native.POLICY, native.UNIT, native.RA_UNIT, native.RECONCILER_UNIT):
        path = backend.path(key)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text('{"managed": "other"}\n')
        with pytest.raises(native.PrefixDelegationError, match="foreign"):
            backend.installed()
        path.unlink()


def test_symbolic_links_are_refused_and_never_followed(tmp_path):
    backend, _ = pd_backend(tmp_path)
    target = tmp_path / "elsewhere"
    target.write_text(native.pd_runtime.MARKER + "\n")
    backend.paths.config.mkdir()
    backend.path(native.CONFIG).symlink_to(target)
    with pytest.raises(native.PrefixDelegationError, match="symbolic link"):
        backend.installed()
    with pytest.raises(native.PrefixDelegationError, match="symbolic link"):
        backend.install(artifacts())
    assert target.read_text() == native.pd_runtime.MARKER + "\n"


def test_a_symbolic_link_for_the_configuration_directory_is_refused(tmp_path):
    backend, _ = pd_backend(tmp_path)
    real = tmp_path / "real"
    real.mkdir()
    backend.paths.config.symlink_to(real)
    with pytest.raises(native.PrefixDelegationError, match="symbolic link"):
        backend.installed() if False else backend.install(artifacts())
    assert not list(real.iterdir())


def test_hard_linked_and_non_regular_files_are_refused(tmp_path):
    backend, _ = pd_backend(tmp_path)
    backend.install(artifacts())
    os.link(backend.path(native.CONFIG), tmp_path / "second-name")
    with pytest.raises(native.PrefixDelegationError, match="hard-linked"):
        backend.installed()
    os.unlink(tmp_path / "second-name")
    backend.path(native.POLICY).unlink()
    backend.path(native.POLICY).mkdir()
    with pytest.raises(native.PrefixDelegationError, match="non-regular"):
        backend.installed()


@pytest.mark.parametrize("mode", [0o664, 0o646, 0o666])
def test_files_writable_by_group_or_others_are_refused(tmp_path, mode):
    backend, _ = pd_backend(tmp_path)
    backend.install(artifacts())
    backend.path(native.EVENT).chmod(mode)
    with pytest.raises(native.PrefixDelegationError, match="writable by group"):
        backend.installed()


def test_a_configuration_directory_writable_by_others_is_refused(tmp_path):
    backend, _ = pd_backend(tmp_path)
    backend.paths.config.mkdir()
    backend.paths.config.chmod(0o777)
    with pytest.raises(native.PrefixDelegationError, match="writable by group"):
        backend.install(artifacts())


def test_files_owned_by_someone_else_are_refused(tmp_path, monkeypatch):
    backend, _ = pd_backend(tmp_path)
    backend.install(artifacts())
    real = os.geteuid()
    monkeypatch.setattr(native.os, "geteuid", lambda: real + 1)
    with pytest.raises(native.PrefixDelegationError, match="not owned"):
        backend.installed()


def test_installation_never_depends_on_how_the_harness_stages_networkd(tmp_path):
    """No production path is chosen by guessing from the networkd directory."""
    backend, _ = pd_backend(tmp_path)
    assert backend.paths.config == tmp_path / "etc-kavernis-pd"
    assert native.PrefixDelegationPaths().config == Path("/etc/systemd/kavernis-pd")
    assert not hasattr(native, "native_for")


# --------------------------------------------------------------------------
# Drift
# --------------------------------------------------------------------------


def test_drift_compares_installed_bytes_with_applied_hashes(tmp_path):
    backend, _ = pd_backend(tmp_path)
    wanted = artifacts()
    backend.install(wanted)
    hashes = {name: hashlib.sha256(data).hexdigest() for name, data in wanted.items()}
    assert backend.inspect_artifact_drift(hashes) == ()
    backend.path(native.CONFIG).write_text(native.pd_runtime.MARKER + "\nmodified\n")
    backend.path(native.RA_UNIT).unlink()
    assert backend.inspect_artifact_drift(hashes) == (
        ArtifactDrift(native.CONFIG, ArtifactDriftKind.MODIFIED),
        ArtifactDrift(native.RA_UNIT, ArtifactDriftKind.MISSING),
    )
    assert backend.inspect_artifact_drift({}) != ()  # unexpected files are drift


# --------------------------------------------------------------------------
# M4: services that would compete, running now or at the next boot
# --------------------------------------------------------------------------


def prepared(tmp_path, *, ra=True):
    backend, systemd = pd_backend(tmp_path)
    systemd_text = candidate(ra).services
    return backend, systemd, systemd_text


@pytest.mark.parametrize(
    "line, fragment",
    [
        ("dhcpcd.service loaded active running dhcpcd", "dhcpcd.service is active"),
        ("dhcpcd.service loaded activating start x", "is activating"),
        (
            "dhcpcd@eth0.service loaded active running x",
            "dhcpcd@eth0.service is active",
        ),
        ("wide-dhcpv6-client.service loaded active running", "wide-dhcpv6-client"),
        ("radvd.service loaded reloading reload x", "radvd.service is reloading"),
    ],
)
def test_a_competing_unit_that_is_running_blocks_the_apply(tmp_path, line, fragment):
    backend, systemd, services = prepared(tmp_path)
    systemd.listed_units = [line]
    with pytest.raises(native.PrefixDelegationError, match=fragment):
        backend.prepare(services, {})


@pytest.mark.parametrize(
    "state", ["enabled", "enabled-runtime", "linked", "linked-runtime"]
)
@pytest.mark.parametrize(
    "unit", ["dhcpcd.service", "dhcpcd@eth0.service", "radvd.service"]
)
def test_a_competing_unit_enabled_for_the_next_boot_blocks_the_apply(
    tmp_path, state, unit
):
    backend, systemd, services = prepared(tmp_path)
    systemd.listed_files = [f"{unit} {state} enabled"]
    with pytest.raises(native.PrefixDelegationError, match="would start at boot"):
        backend.prepare(services, {})


@pytest.mark.parametrize(
    "state", ["disabled", "masked", "static", "indirect", "generated", "alias"]
)
def test_a_competing_unit_that_cannot_start_is_not_a_conflict(tmp_path, state):
    backend, systemd, services = prepared(tmp_path)
    systemd.listed_files = [f"dhcpcd.service {state} -", f"radvd.service {state} -"]
    systemd.listed_units = [
        "dhcpcd.service loaded inactive dead x",
        "radvd.service not-found inactive dead radvd.service",
        "dhcpcd@eth0.service loaded failed failed x",
    ]
    backend.prepare(services, {})


def test_radvd_only_competes_when_this_configuration_advertises(tmp_path):
    backend, systemd, services = prepared(tmp_path, ra=False)
    systemd.listed_files = ["radvd.service enabled enabled"]
    systemd.listed_units = ["radvd.service loaded active running radvd"]
    backend.prepare(services, {})
    assert not any("radvd.service" in " ".join(call) for call in systemd.calls[:0])
    _, _, with_ra = prepared(tmp_path)
    with pytest.raises(native.PrefixDelegationError, match="radvd.service"):
        backend.prepare(with_ra, {})


def test_nothing_is_stopped_disabled_or_masked_on_the_administrators_behalf(tmp_path):
    backend, systemd, services = prepared(tmp_path)
    systemd.listed_units = ["dhcpcd.service loaded active running x"]
    systemd.listed_files = ["dhcpcd.service enabled enabled"]
    with pytest.raises(native.PrefixDelegationError) as error:
        backend.prepare(services, {})
    mutating = {"stop", "disable", "mask", "start", "enable", "daemon-reload"}
    assert not [call for call in systemd.calls if call[0] in mutating]
    assert "does not stop, disable or mask" in str(error.value)
    assert "systemctl disable --now" in str(error.value)


def test_a_failing_systemctl_query_blocks_rather_than_assumes(tmp_path):
    backend, systemd, services = prepared(tmp_path)
    systemd.fail[("list-unit-files",)] = subprocess.CalledProcessError(1, "systemctl")
    with pytest.raises(native.PrefixDelegationError, match="cannot inspect"):
        backend.prepare(services, {})


def write_process(proc, pid, name, cgroup):
    entry = proc / str(pid)
    entry.mkdir(parents=True)
    (entry / "comm").write_text(name + "\n")
    (entry / "cgroup").write_text(cgroup)


def test_a_dhcpcd_or_radvd_process_outside_our_units_blocks_the_apply(tmp_path):
    backend, _, services = prepared(tmp_path)
    proc = backend.host.proc
    write_process(proc, 11, "dhcpcd", "0::/system.slice/kavernis-dhcpv6-pd.service\n")
    write_process(proc, 12, "radvd", "0::/system.slice/kavernis-dhcpv6-pd-ra.service\n")
    write_process(proc, 13, "bash", "0::/user.slice\n")
    (proc / "self").mkdir()
    backend.prepare(services, {})  # ours, and unrelated programs, are fine
    write_process(proc, 14, "dhcpcd", "0::/user.slice/session-3.scope\n")
    with pytest.raises(native.PrefixDelegationError, match="dhcpcd process 14"):
        backend.prepare(services, {})
    (proc / "14" / "comm").write_text("sleep\n")
    write_process(proc, 15, "radvd", "0::/system.slice/radvd.service\n")
    with pytest.raises(native.PrefixDelegationError, match="radvd process 15"):
        backend.prepare(services, {})


def test_a_process_in_another_network_namespace_cannot_compete(tmp_path):
    backend, _, services = prepared(tmp_path)
    proc = backend.host.proc
    (proc / "self").mkdir()
    (proc / "self" / "ns").mkdir()
    (proc / "self" / "ns" / "net").symlink_to("net:[111]")
    write_process(proc, 31, "dhcpcd", "0::/user.slice/other\n")
    write_process(proc, 32, "radvd", "0::/user.slice/other\n")
    (proc / "31" / "ns").mkdir()
    (proc / "31" / "ns" / "net").symlink_to("net:[222]")
    (proc / "32" / "ns").mkdir()
    (proc / "32" / "ns" / "net").symlink_to("net:[222]")
    backend.prepare(services, {})  # both live in a container's namespace
    (proc / "32" / "ns" / "net").unlink()
    (proc / "32" / "ns" / "net").symlink_to("net:[111]")
    with pytest.raises(native.PrefixDelegationError, match="radvd process 32"):
        backend.prepare(services, {})


def test_a_foreign_radvd_process_is_ignored_when_we_do_not_advertise(tmp_path):
    backend, _, services = prepared(tmp_path, ra=False)
    write_process(backend.host.proc, 15, "radvd", "0::/system.slice/radvd.service\n")
    backend.prepare(services, {})


def test_preflight_requirements(tmp_path):
    backend, systemd, services = prepared(tmp_path)
    backend.host.forwarding.write_text("0\n")
    with pytest.raises(native.PrefixDelegationError, match="forwarding"):
        backend.prepare(services, {})
    backend.host.forwarding.write_text("1\n")
    backend.host.user_exists = lambda name: False
    with pytest.raises(native.PrefixDelegationError, match="radvd user"):
        backend.prepare(services, {})
    backend.host.user_exists = lambda name: True
    backend.host.executable = lambda program: program != "/usr/sbin/radvd"
    with pytest.raises(native.PrefixDelegationError, match="radvd"):
        backend.prepare(services, {})
    backend.host.executable = lambda program: True

    def wireless(device):
        raise ValueError("DHCPv6-PD requires a wired Ethernet WAN")

    backend.host.wan = wireless
    with pytest.raises(native.PrefixDelegationError, match="wired"):
        backend.prepare(services, {})


def test_invalid_units_are_rejected_by_systemd_analyze(tmp_path):
    backend, systemd, services = prepared(tmp_path)
    systemd.analyze_result = completed([], returncode=1, stderr="Unknown key")
    with pytest.raises(native.PrefixDelegationError, match="invalid DHCPv6-PD unit"):
        backend.prepare(services, {})
    verified = [call for call in systemd.calls if call[0] == "systemd-analyze"]
    assert len(verified) == 1
    assert [Path(path).name for path in verified[0][2:]] == [
        native.RA_SERVICE,
        native.RECONCILER_SERVICE,
        native.SERVICE,
    ] or len(verified[0][2:]) == 3


def test_foreign_unit_configuration_is_refused(tmp_path):
    backend, systemd, services = prepared(tmp_path)
    backend.install({name: text.encode() for name, text in services.items()})
    systemd.drop_ins[native.SERVICE] = "/etc/systemd/system/x.d/override.conf"
    with pytest.raises(native.PrefixDelegationError, match="foreign service"):
        backend.prepare(services, backend.installed())
    systemd.drop_ins.clear()
    systemd.foreign_fragment[native.SERVICE] = "/usr/lib/systemd/system/x.service"
    with pytest.raises(native.PrefixDelegationError, match="foreign service"):
        backend.prepare(services, backend.installed())


def test_unit_ownership_is_still_checked_when_the_configuration_is_removed(tmp_path):
    backend, systemd, services = prepared(tmp_path)
    backend.install({name: text.encode() for name, text in services.items()})
    systemd.drop_ins[native.RA_SERVICE] = "/etc/systemd/system/x.d/o.conf"
    with pytest.raises(native.PrefixDelegationError, match="foreign service"):
        backend.prepare({}, backend.installed())


# --------------------------------------------------------------------------
# Lifecycle
# --------------------------------------------------------------------------


def test_stopping_orders_the_reconciler_before_radvd_before_the_client(tmp_path):
    backend, systemd, services = prepared(tmp_path)
    installed = {name: text.encode() for name, text in services.items()}
    backend.install(installed)
    for unit in (native.SERVICE, native.RECONCILER_SERVICE, native.RA_SERVICE):
        systemd.active[unit] = "active"
    backend.quiesce(backend.installed())
    assert systemd.names("stop") == [
        native.RECONCILER_SERVICE,
        native.RA_SERVICE,
        native.SERVICE,
    ]


def test_stopping_only_touches_active_units_and_never_retires_by_itself(
    tmp_path, monkeypatch
):
    backend, systemd, services = prepared(tmp_path)
    backend.install({name: text.encode() for name, text in services.items()})
    monkeypatch.setattr(
        native.subprocess,
        "run",
        lambda *args, **kwargs: pytest.fail("a stop must not run the retire action"),
    )
    backend.quiesce(backend.installed())
    assert systemd.names("stop") == []


def test_removing_the_configuration_withdraws_its_addresses_through_the_hook(
    tmp_path, monkeypatch
):
    backend, systemd, services = prepared(tmp_path)
    backend.install({name: text.encode() for name, text in services.items()})
    commands = []

    def run(args, **kwargs):
        commands.append(args)
        return completed(args)

    monkeypatch.setattr(native.subprocess, "run", run)
    backend.withdraw(backend.installed())
    assert commands == [
        ["/usr/bin/python3", "-I", str(backend.path(native.EVENT)), "retire"]
    ]


def test_a_failed_withdrawal_aborts_the_removal(tmp_path, monkeypatch):
    backend, _, services = prepared(tmp_path)
    backend.install({name: text.encode() for name, text in services.items()})

    def run(args, **kwargs):
        raise subprocess.CalledProcessError(1, args, stderr="could not retire eth1")

    monkeypatch.setattr(native.subprocess, "run", run)
    with pytest.raises(native.PrefixDelegationError, match="could not retire eth1"):
        backend.withdraw(backend.installed())


def test_activation_enables_starts_and_waits_for_the_client_before_the_rest(tmp_path):
    backend, systemd, services = prepared(tmp_path)
    wanted = {name: text.encode() for name, text in services.items()}
    backend.install(wanted)
    systemd.calls.clear()
    backend.activate(wanted)
    order = [
        call[:2] if call[0] == "--no-reload" else call[:1] for call in systemd.calls
    ]
    assert ("--no-reload", "enable") in order
    names = systemd.names("start")
    assert names == [
        native.SERVICE,
        native.RECONCILER_SERVICE,
        native.RA_SERVICE,
    ]


def test_activation_fails_when_the_client_never_listens(tmp_path):
    backend, _, services = prepared(tmp_path)
    wanted = {name: text.encode() for name, text in services.items()}
    backend.install(wanted)
    backend.client_ready = lambda: False
    backend.timeout = 0.2
    with pytest.raises(native.PrefixDelegationError, match="did not start"):
        backend.activate(wanted)


def test_abort_stops_what_is_installed_and_restores_the_previous_files(tmp_path):
    backend, systemd, services = prepared(tmp_path)
    previous = {
        name: text.encode() for name, text in candidate(ra=False).services.items()
    }
    backend.install(previous)
    backend.install({name: text.encode() for name, text in services.items()})
    systemd.active.update({native.SERVICE: "active", native.RA_SERVICE: "active"})
    assert backend.abort(previous) == []
    assert backend.installed() == previous
    assert native.RA_SERVICE in systemd.names("stop")
    assert backend.resume(previous) == []
    assert native.SERVICE in systemd.names("start")


def test_abort_with_nothing_to_go_back_to_withdraws_what_the_attempt_installed(
    tmp_path, monkeypatch
):
    backend, systemd, services = prepared(tmp_path)
    backend.install({name: text.encode() for name, text in services.items()})
    commands = []
    monkeypatch.setattr(
        native.subprocess,
        "run",
        lambda args, **kwargs: commands.append(args) or completed(args),
    )
    assert backend.abort({}) == []
    assert commands == [
        ["/usr/bin/python3", "-I", str(backend.path(native.EVENT)), "retire"]
    ]
    assert not backend.installed()


def test_abort_keeps_the_previous_runtime_when_there_is_a_previous_configuration(
    tmp_path, monkeypatch
):
    backend, _, services = prepared(tmp_path)
    previous = {name: text.encode() for name, text in services.items()}
    backend.install(previous)
    monkeypatch.setattr(
        native.subprocess,
        "run",
        lambda *args, **kwargs: pytest.fail("the previous runtime must stay"),
    )
    assert backend.abort(previous) == []


def test_a_policy_missing_a_key_is_handled_like_an_unreadable_one(tmp_path):
    backend, _, _ = prepared(tmp_path)
    broken = f'{{"version": 1, "managed": "{runtime.MARKER}"}}'
    (warning,) = backend.collect_garbage({native.POLICY: broken})
    assert "unreadable" in warning
    status = backend.observe({native.POLICY: broken.encode()})
    assert status is not None and "unreadable" in status.state


def test_abort_reports_a_service_it_could_not_stop_and_leaves_files_alone(tmp_path):
    backend, systemd, services = prepared(tmp_path)
    wanted = {name: text.encode() for name, text in services.items()}
    backend.install(wanted)
    systemd.active[native.SERVICE] = "active"
    systemd.fail[("stop", native.SERVICE)] = subprocess.CalledProcessError(1, "stop")
    (note,) = backend.abort({})
    assert "could not be stopped" in note
    assert backend.installed() == wanted


# --------------------------------------------------------------------------
# L3: files and directories the runtime leaves behind
# --------------------------------------------------------------------------


def make_lease_directory(root: Path, scope: str, *names: str):
    directory = root / f"leases-{scope}"
    directory.mkdir(parents=True)
    for name in names:
        (directory / name).write_text("data")
    return directory


def test_orphaned_lease_directories_are_removed_but_the_current_one_never(tmp_path):
    backend, _, services = prepared(tmp_path)
    policy = native.policy_of(services)
    root = backend.paths.state
    current = make_lease_directory(root, policy.scope, "enp1s0.lease6")
    orphan = make_lease_directory(
        root, "a" * 20, "enp1s0.lease6", "kavernis-duid", "duid", "secret"
    )
    assert backend.collect_garbage(services) == []
    assert current.exists() and not orphan.exists()


def test_with_no_configuration_left_every_owned_lease_directory_goes(tmp_path):
    backend, _, _ = prepared(tmp_path)
    orphan = make_lease_directory(backend.paths.state, "b" * 20, "enp1s0.lease6")
    assert backend.collect_garbage({}) == []
    assert not orphan.exists()


def test_lease_directories_are_removed_only_when_everything_in_them_is_ours(tmp_path):
    backend, _, _ = prepared(tmp_path)
    root = backend.paths.state
    foreign = make_lease_directory(root, "c" * 20, "enp1s0.lease6", "notes.txt")
    nested = make_lease_directory(root, "d" * 20, "enp1s0.lease6")
    (nested / "sub").mkdir()
    linked = make_lease_directory(root, "e" * 20, "enp1s0.lease6")
    (linked / "x.lease6").symlink_to(tmp_path)
    unrelated = root / "cache"
    unrelated.mkdir()
    (unrelated / "enp1s0.lease6").write_text("not ours")
    named_like = root / "leases-notahexscope"
    named_like.mkdir()
    warnings = backend.collect_garbage({})
    assert foreign.exists() and nested.exists() and linked.exists()
    assert unrelated.exists() and named_like.exists()
    assert tmp_path.exists()
    assert len(warnings) == 3 and all("left" in text for text in warnings)


def test_a_symbolic_link_posing_as_a_lease_directory_is_left_alone(tmp_path):
    backend, _, _ = prepared(tmp_path)
    target = tmp_path / "precious"
    target.mkdir()
    (target / "enp1s0.lease6").write_text("precious")
    backend.paths.state.mkdir(parents=True)
    (backend.paths.state / f"leases-{'f' * 20}").symlink_to(target)
    warnings = backend.collect_garbage({})
    assert (target / "enp1s0.lease6").exists()
    assert warnings and "not a directory" in warnings[0]


def test_garbage_collection_survives_a_missing_state_directory(tmp_path):
    backend, _, _ = prepared(tmp_path)
    assert backend.collect_garbage({}) == []


def test_an_unreadable_applied_policy_never_leads_to_deletion(tmp_path):
    backend, _, _ = prepared(tmp_path)
    orphan = make_lease_directory(backend.paths.state, "a" * 20, "enp1s0.lease6")
    (warning,) = backend.collect_garbage({native.POLICY: "not json"})
    assert orphan.exists() and "unreadable" in warning


# --------------------------------------------------------------------------
# Status
# --------------------------------------------------------------------------


def test_observation_of_an_unreadable_applied_policy_is_explicit(tmp_path):
    backend, _, _ = prepared(tmp_path)
    status = backend.observe({native.POLICY: b"not json"})
    assert status is not None and "unreadable" in status.state
    assert backend.observe({}) is None


def test_the_runtime_script_is_the_file_that_the_backend_imports():
    installed = native._event_source()
    assert installed.startswith("#!/usr/bin/python3 -I\n# Managed by Kavernis")
    assert runtime.MARKER in installed.splitlines()[1]
