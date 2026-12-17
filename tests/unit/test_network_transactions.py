"""Whole network transactions with real temporary history/SQLite/artifacts.

Networkctl is mocked and runtime is simulated from test artifacts.
No test invokes native networking on the host.
"""

import subprocess
from dataclasses import replace
from io import StringIO

import pytest
from kavernis import cli
from kavernis.backends import networkd
from kavernis.core import network as core
from kavernis.core.network_candidate import NetworkCandidate
from kavernis.state.history import HistoryError
from kavernis.state.sqlite import StateStoreError
from network_helpers import service, write_desired


@pytest.fixture
def reload_control(monkeypatch):
    original = subprocess.run
    control = {"fail": False, "calls": 0}

    def run(arguments, **kwargs):
        if arguments[0] == "networkctl":
            assert arguments == ["networkctl", "reload"]
            control["calls"] += 1
            if control["fail"] and kwargs.get("check"):
                raise subprocess.CalledProcessError(
                    1, arguments, stderr="reload failed"
                )
            return subprocess.CompletedProcess(arguments, 0)
        return original(arguments, **kwargs)

    monkeypatch.setattr(subprocess, "run", run)
    return control


def test_initial_apply_refusal_creates_no_state(
    tmp_path, monkeypatch, capsys, reload_control
):
    state = service(tmp_path)
    write_desired(state.paths.interfaces_path.parent)
    monkeypatch.setattr(cli, "_state_service", lambda: state)

    assert cli.main(["apply", "network"]) == 1
    result = capsys.readouterr()
    assert not result.out
    assert "Add 10-kavernis-lan-nic.network" in result.err
    assert "No changes applied" in result.err
    assert not state.paths.database_path.exists()
    assert not state.paths.history_path.exists()
    assert not state.paths.networkd_path.exists()
    assert reload_control["calls"] == 0


@pytest.mark.parametrize("confirm", [False, True])
def test_display_metadata_apply_is_safe(
    tmp_path, monkeypatch, capsys, reload_control, confirm
):
    state = service(tmp_path)
    write_desired(state.paths.interfaces_path.parent)
    state.apply(confirmed=True)
    previous = state.store.get_domain_state("network")
    path = state.paths.interfaces_path
    path.write_text(path.read_text() + "# Description: appliance management network\n")
    monkeypatch.setattr(cli, "_state_service", lambda: state)

    assert cli.main(["plan", "network"]) == 0
    assert not capsys.readouterr().err
    assert cli.main(["apply", "network", *(["--confirm"] if confirm else [])]) == 0
    result = capsys.readouterr()
    assert "Applied 1 systemd-networkd file(s)." in result.out
    assert not result.err
    applied = state.store.get_domain_state("network")
    assert applied.revision != previous.revision
    assert applied.artifact_hashes == previous.artifact_hashes
    assert reload_control["calls"] == 2


def test_noninteractive_risky_apply_requires_confirmation(
    tmp_path, monkeypatch, capsys, reload_control
):
    state = service(tmp_path)
    config_dir = state.paths.interfaces_path.parent
    write_desired(config_dir)
    state.apply(confirmed=True)
    before = state.store.get_domain_state("network")
    history = state.history_revisions()
    database = state.paths.database_path.read_bytes()
    native = state.paths.networkd_path / "10-kavernis-lan-nic.network"
    previous_artifact = native.read_bytes()
    write_desired(config_dir, "192.168.10.254/24")
    monkeypatch.setattr(cli, "_state_service", lambda: state)
    monkeypatch.setattr("sys.stdin", StringIO())

    assert cli.main(["plan", "network"]) == 0
    result = capsys.readouterr()
    assert "--- 10-kavernis-lan-nic.network" in result.out
    assert "kavernis apply network --confirm" in result.err
    assert cli.main(["apply", "network"]) == 1
    result = capsys.readouterr()
    assert not result.out
    assert "Potentially disruptive network changes detected" in result.err
    assert "10-kavernis-lan-nic.network" in result.err
    assert "-Address=192.168.10.1/24" in result.err
    assert "+Address=192.168.10.254/24" in result.err
    assert "loss of remote access" in result.err
    assert "kavernis apply network --confirm" in result.err
    assert "No changes applied." in result.err
    assert reload_control["calls"] == 1
    assert native.read_bytes() == previous_artifact
    assert state.paths.database_path.read_bytes() == database
    assert state.history_revisions() == history

    assert cli.main(["apply", "network", "--confirm"]) == 0
    assert "Applied 1 systemd-networkd file(s)." in capsys.readouterr().out
    assert reload_control["calls"] == 2
    assert "Address=192.168.10.254/24" in native.read_text()
    assert state.store.get_domain_state("network").revision != before.revision


def test_noop_intent_with_managed_artifact_drift_requires_confirmation(
    tmp_path, monkeypatch, capsys, reload_control
):
    state = service(tmp_path)
    write_desired(state.paths.interfaces_path.parent)
    state.apply(confirmed=True)
    native = state.paths.networkd_path / "10-kavernis-lan-nic.network"
    native.unlink()
    monkeypatch.setattr(cli, "_state_service", lambda: state)

    assert cli.main(["plan", "network"]) == 0
    assert "Artifact drift: missing 10-kavernis-lan-nic.network" in (
        capsys.readouterr().err
    )
    assert cli.main(["apply", "network"]) == 1
    assert not native.exists()
    assert reload_control["calls"] == 1
    assert cli.main(["apply", "network", "--confirm"]) == 0
    assert native.exists()
    assert reload_control["calls"] == 2


@pytest.mark.parametrize("confirm", [False, True])
def test_cli_preserves_desired_validation_errors(
    tmp_path, monkeypatch, capsys, reload_control, confirm
):
    state = service(tmp_path)
    write_desired(state.paths.interfaces_path.parent, "not-an-address")
    monkeypatch.setattr(cli, "_state_service", lambda: state)

    assert cli.main(["apply", "network", *(["--confirm"] if confirm else [])]) == 1
    result = capsys.readouterr()
    assert not result.out
    assert "Error:" in result.err
    assert "not-an-address" in result.err
    assert "kavernis apply network --confirm" not in result.err
    assert reload_control["calls"] == 0
    assert not state.paths.database_path.exists()


def test_confirmed_apply_still_validates_native_candidate(
    tmp_path, monkeypatch, capsys, reload_control
):
    state = service(tmp_path)
    write_desired(state.paths.interfaces_path.parent)
    state.apply(confirmed=True)
    before = state.store.get_domain_state("network")
    native = state.paths.networkd_path / "10-kavernis-lan-nic.network"
    previous_artifact = native.read_bytes()
    monkeypatch.setattr(cli, "_state_service", lambda: state)
    monkeypatch.setattr(
        core,
        "build_candidate",
        lambda *_: NetworkCandidate(
            networkd.NetworkdConfiguration({"unsafe.network": "[Network]\n"})
        ),
    )

    assert cli.main(["apply", "network", "--confirm"]) == 1
    assert "unsafe networkd filename: unsafe.network" in capsys.readouterr().err
    assert reload_control["calls"] == 1
    assert native.read_bytes() == previous_artifact
    assert state.store.get_domain_state("network") == before


def test_risky_rollback_requires_confirmation_before_replacing_desired(
    tmp_path, monkeypatch, capsys, reload_control
):
    state = service(tmp_path)
    directory = state.paths.interfaces_path.parent
    write_desired(directory)
    state.apply(confirmed=True)
    first = state.history.current_revision()
    write_desired(directory, "192.168.20.1/24")
    state.apply(confirmed=True)
    write_desired(directory, "192.168.30.1/24")
    outgoing = core.load_network(state.paths).files
    native = state.paths.networkd_path / "10-kavernis-lan-nic.network"
    previous_artifact = native.read_bytes()
    database = state.paths.database_path.read_bytes()
    history = state.history_revisions()
    monkeypatch.setattr(cli, "_state_service", lambda: state)

    command = ["rollback", "network", first]
    assert cli.main(command) == 1
    warning = capsys.readouterr().err
    assert f"kavernis rollback network {first} --confirm" in warning
    assert "-Address=192.168.20.1/24" in warning
    assert "+Address=192.168.10.1/24" in warning
    assert core.load_network(state.paths).files == outgoing
    assert native.read_bytes() == previous_artifact
    assert state.paths.database_path.read_bytes() == database
    assert state.history_revisions() == history
    assert reload_control["calls"] == 2

    assert cli.main([*command, "--confirm"]) == 0
    assert "Rolled back and applied" in capsys.readouterr().out
    assert "Address=192.168.10.1/24" in native.read_text()
    assert len(state.history_revisions()) == len(history) + 2
    assert reload_control["calls"] == 3


def test_apply_cleans_obsolete_owned_artifacts_and_preserves_unrelated(
    tmp_path,
    reload_control,
):
    state = service(tmp_path)
    write_desired(state.paths.interfaces_path.parent)
    native = state.paths.networkd_path
    state.apply(confirmed=True)
    (native / "10-kavernis-obsolete.network").write_bytes(b"old\r\n")
    unrelated = {
        "20-other.network": b"unrelated\n",
        "10-kavernis-not-owned.link": b"unrelated link\n",
        "10-kavernis-example.network.bak": b"backup\n",
    }
    for filename, contents in unrelated.items():
        (native / filename).write_bytes(contents)
    candidate = state.apply(confirmed=True)
    assert set(path.name for path in native.iterdir()) == set(candidate.files) | set(
        unrelated
    )
    for filename, contents in unrelated.items():
        assert (native / filename).read_bytes() == contents
    assert (
        state.status(core.load_network(state.paths).files).kind
        is core.NetworkStatusKind.IN_SYNC
    )
    assert reload_control["calls"] == 2


def test_failed_apply_restores_exact_artifacts_and_successful_metadata(
    tmp_path,
    reload_control,
):
    state = service(tmp_path)
    write_desired(state.paths.interfaces_path.parent)
    state.apply(confirmed=True)
    first = state.store.get_domain_state("network")
    extra = state.paths.networkd_path / "10-kavernis-obsolete.network"
    extra.write_bytes(b"previous bytes\r\n\xff\n")
    previous = {
        path.name: path.read_bytes() for path in state.paths.networkd_path.iterdir()
    }
    write_desired(state.paths.interfaces_path.parent, "192.168.20.1/24")
    reload_control["fail"] = True
    with pytest.raises(networkd.NetworkdApplyError, match="reload failed"):
        state.apply(confirmed=True)
    assert state.store.get_domain_state("network") == first
    assert {
        path.name: path.read_bytes() for path in state.paths.networkd_path.iterdir()
    } == previous
    assert len(state.history_revisions()) == 2
    assert reload_control["calls"] == 3
    assert (
        state.status(core.load_network(state.paths).files).kind
        is core.NetworkStatusKind.PENDING_CHANGES
    )


def test_rollback_rebuilds_desired_state_and_preserves_history(
    tmp_path, reload_control
):
    state = service(tmp_path)
    directory = state.paths.interfaces_path.parent
    write_desired(directory)
    first_candidate = state.apply(confirmed=True)
    first = state.history.current_revision()
    write_desired(directory, "192.168.20.1/24")
    state.apply(confirmed=True)
    second = state.history.current_revision()
    restored = state.rollback(first, confirmed=True)
    assert restored == first_candidate
    revisions = state.history_revisions()
    assert len(revisions) == 3
    assert revisions[0].identifier not in (first, second)
    assert [revision.identifier for revision in revisions[1:]] == [second, first]
    assert "id: lan\n" in state.paths.interfaces_path.read_text()
    assert "id: lan-nic" in state.paths.devices_path.read_text()
    assert (
        state.status(core.load_network(state.paths).files).kind
        is core.NetworkStatusKind.IN_SYNC
    )


def test_rollback_preserves_unapplied_desired_state_before_replacing_it(
    tmp_path, reload_control
):
    state = service(tmp_path)
    directory = state.paths.interfaces_path.parent
    write_desired(directory)
    state.apply(confirmed=True)
    first = state.history.current_revision()
    assert first is not None
    write_desired(directory, "192.168.20.1/24")
    state.apply(confirmed=True)
    write_desired(directory, "192.168.30.1/24")
    outgoing = core.load_network(state.paths).files

    state.rollback(first, confirmed=True)

    revisions = state.history_revisions()
    preserved = next(
        item
        for item in revisions
        if item.message == "preserve network desired state before rollback"
    )
    assert state.history.contents_match(preserved.identifier, outgoing)
    assert "192.168.10.1/24" in state.paths.interfaces_path.read_text()


@pytest.mark.parametrize("routing_exists", [True, False])
def test_rollback_preserves_optional_routing_file_presence(
    tmp_path, reload_control, routing_exists
):
    state = service(tmp_path)
    directory = state.paths.interfaces_path.parent
    write_desired(directory)
    if routing_exists:
        state.paths.routing_path.unlink()
    state.apply(confirmed=True)
    first = state.history.current_revision()
    assert first is not None
    write_desired(directory, "192.168.20.1/24")
    state.apply(confirmed=True)
    if routing_exists:
        state.paths.routing_path.write_text(
            "version: 2\ngateways: []\nroutes: []\n# new\n"
        )
    else:
        state.paths.routing_path.unlink()
    outgoing = core.load_network(state.paths).files

    state.rollback(first, confirmed=True)

    preserved = next(
        item
        for item in state.history_revisions()
        if item.message == "preserve network desired state before rollback"
    )
    assert state.history.contents_match(preserved.identifier, outgoing)


def test_invalid_outgoing_desired_state_aborts_rollback_before_replacement(
    tmp_path, reload_control
):
    state = service(tmp_path)
    directory = state.paths.interfaces_path.parent
    write_desired(directory)
    state.apply(confirmed=True)
    first = state.history.current_revision()
    assert first is not None
    state.paths.interfaces_path.write_text(
        state.paths.interfaces_path.read_text().replace("lan-nic", "absent")
    )
    outgoing = state.paths.interfaces_path.read_bytes()
    calls = reload_control["calls"]

    with pytest.raises(ValueError, match="does not exist"):
        state.rollback(first, confirmed=True)
    assert state.paths.interfaces_path.read_bytes() == outgoing
    assert reload_control["calls"] == calls


def test_rollback_does_not_snapshot_outgoing_state_already_at_history_head(
    tmp_path, reload_control
):
    state = service(tmp_path)
    directory = state.paths.interfaces_path.parent
    write_desired(directory)
    state.apply(confirmed=True)
    first = state.history.current_revision()
    assert first is not None
    write_desired(directory, "192.168.20.1/24")
    state.apply(confirmed=True)

    state.rollback(first, confirmed=True)

    assert all(
        item.message != "preserve network desired state before rollback"
        for item in state.history_revisions()
    )


def test_failed_outgoing_snapshot_aborts_rollback_before_desired_replacement(
    tmp_path, monkeypatch, reload_control
):
    state = service(tmp_path)
    directory = state.paths.interfaces_path.parent
    write_desired(directory)
    state.apply(confirmed=True)
    first = state.history.current_revision()
    assert first is not None
    write_desired(directory, "192.168.20.1/24")
    state.apply(confirmed=True)
    write_desired(directory, "192.168.30.1/24")
    outgoing = core.load_network(state.paths).files
    calls = reload_control["calls"]

    def fail_snapshot(*_):
        raise HistoryError("cannot preserve outgoing desired state")

    monkeypatch.setattr(state.history, "snapshot", fail_snapshot)
    with pytest.raises(HistoryError, match="cannot preserve"):
        state.rollback(first, confirmed=True)
    assert core.load_network(state.paths).files == outgoing
    assert reload_control["calls"] == calls


def test_failed_native_rollback_keeps_attempted_desired_and_previous_applied(
    tmp_path,
    reload_control,
):
    state = service(tmp_path)
    directory = state.paths.interfaces_path.parent
    write_desired(directory)
    state.apply(confirmed=True)
    first = state.history.current_revision()
    write_desired(directory, "192.168.20.1/24")
    state.apply(confirmed=True)
    previous = state.store.get_domain_state("network")
    artifacts = {p.name: p.read_bytes() for p in state.paths.networkd_path.iterdir()}
    reload_control["fail"] = True
    with pytest.raises(networkd.NetworkdApplyError):
        state.rollback(first, confirmed=True)
    assert "192.168.10.1/24" in state.paths.interfaces_path.read_text()
    assert state.store.get_domain_state("network") == previous
    assert len(state.history_revisions()) == 3
    assert {
        p.name: p.read_bytes() for p in state.paths.networkd_path.iterdir()
    } == artifacts


def test_invalid_historical_topology_never_replaces_current_files(
    tmp_path,
    reload_control,
):
    state = service(tmp_path)
    write_desired(state.paths.interfaces_path.parent)
    current = core.load_network(state.paths)
    bad = dict(current.files)
    bad["network/interfaces.yaml"] = bad["network/interfaces.yaml"].replace(
        b"device: lan-nic", b"device: absent"
    )
    revision = state.history.snapshot(bad, "invalid topology")
    with pytest.raises(ValueError, match="does not exist"):
        state.rollback(revision, confirmed=True)
    assert core.load_network(state.paths).files == current.files
    assert reload_control["calls"] == 0


@pytest.mark.parametrize("failure", ["write", "history"])
def test_pre_activation_rollback_failure_restores_desired_snapshot(
    tmp_path,
    monkeypatch,
    reload_control,
    failure,
):
    state = service(tmp_path)
    write_desired(state.paths.interfaces_path.parent)
    state.apply(confirmed=True)
    first = state.history.current_revision()
    write_desired(state.paths.interfaces_path.parent, "192.168.20.1/24")
    state.apply(confirmed=True)
    previous = core.load_network(state.paths).files
    applied = state.store.get_domain_state("network")
    calls = reload_control["calls"]
    if failure == "write":
        original = core._write_desired_atomically
        failed = False

        def write(path, contents):
            nonlocal failed
            if path == state.paths.interfaces_path and not failed:
                failed = True
                raise OSError("replacement failed")
            original(path, contents)

        monkeypatch.setattr(core, "_write_desired_atomically", write)
        error_type = OSError
    else:

        def snapshot(*_):
            raise HistoryError("history failed")

        monkeypatch.setattr(state.history, "snapshot", snapshot)
        error_type = HistoryError
    with pytest.raises(error_type):
        state.rollback(first, confirmed=True)
    assert core.load_network(state.paths).files == previous
    assert state.store.get_domain_state("network") == applied
    assert reload_control["calls"] == calls


def test_applied_metadata_failure_is_reported_after_native_success(
    tmp_path,
    monkeypatch,
    reload_control,
):
    state = service(tmp_path)
    write_desired(state.paths.interfaces_path.parent)
    state.apply(confirmed=True)
    previous = state.store.get_domain_state("network")
    write_desired(state.paths.interfaces_path.parent, "192.168.20.1/24")

    def fail(*_, **kwargs):
        raise StateStoreError("metadata write failed")

    monkeypatch.setattr(state.store, "record_successful_apply", fail)
    with pytest.raises(StateStoreError, match="metadata write failed"):
        state.apply(confirmed=True)
    assert state.store.get_domain_state("network") == previous
    assert (
        "192.168.10.1/24"
        in (state.paths.networkd_path / "10-kavernis-lan-nic.network").read_text()
    )


def test_external_change_during_planning_aborts_before_snapshot_or_apply(
    tmp_path,
    monkeypatch,
    reload_control,
):
    state = service(tmp_path)
    write_desired(state.paths.interfaces_path.parent)
    original = core.build_candidate

    def plan(*arguments):
        candidate = original(*arguments)
        state.paths.routing_path.unlink()
        return candidate

    monkeypatch.setattr(core, "build_candidate", plan)
    with pytest.raises(core.DesiredStateChangedError):
        state.apply(confirmed=True)
    assert not state.paths.history_path.exists()
    assert not state.paths.database_path.exists()
    assert reload_control["calls"] == 0


@pytest.mark.parametrize(
    "first, next_addresses, diff_line",
    [
        (
            "192.168.10.1/24",
            "192.168.10.1/24, 192.168.10.2/24",
            "+Address=192.168.10.2/24",
        ),
        (
            "192.168.10.1/24, 192.168.10.2/24",
            "192.168.10.1/24",
            "-Address=192.168.10.2/24",
        ),
    ],
)
def test_secondary_address_requires_confirmation(
    tmp_path, monkeypatch, capsys, reload_control, first, next_addresses, diff_line
):
    state = service(tmp_path)
    directory = state.paths.interfaces_path.parent
    write_desired(directory, first)
    state.apply(confirmed=True)
    before = state.store.get_domain_state("network")
    native = state.paths.networkd_path / "10-kavernis-lan-nic.network"
    previous_artifact = native.read_bytes()
    write_desired(directory, next_addresses)
    monkeypatch.setattr(cli, "_state_service", lambda: state)

    assert cli.main(["apply", "network"]) == 1
    assert diff_line in capsys.readouterr().err
    assert native.read_bytes() == previous_artifact
    assert state.store.get_domain_state("network") == before
    assert reload_control["calls"] == 1

    assert cli.main(["apply", "network", "--confirm"]) == 0
    assert [
        line for line in native.read_text().splitlines() if line.startswith("Address=")
    ] == [f"Address={address}" for address in next_addresses.split(", ")]


def set_mtu(state, mtu):
    path = state.paths.devices_path
    write_desired(path.parent)
    if mtu is not None:
        text = path.read_text().replace("name: eth1}", f"name: eth1, mtu: {mtu}}}")
        path.write_text(text)


@pytest.mark.parametrize("mtu", [9000, None], ids=["change", "release"])
def test_mtu_transition_requires_acknowledgement(
    tmp_path, monkeypatch, capsys, reload_control, mtu
):
    state = service(tmp_path)
    set_mtu(state, 1500)
    state.apply(confirmed=True)
    before = state.store.get_domain_state("network")
    native = state.paths.networkd_path / "10-kavernis-lan-nic.network"
    previous_artifact = native.read_bytes()
    set_mtu(state, mtu)
    monkeypatch.setattr(cli, "_state_service", lambda: state)
    delta = f"1500 -> {mtu if mtu is not None else 'unspecified'}"
    warning = "until reinitialization or reboot"

    assert cli.main(["plan", "network"]) == 0
    plan = capsys.readouterr()
    assert delta in plan.err
    assert (warning in plan.err) == (mtu is None)
    assert cli.main(["apply", "network"]) == 1
    refusal = capsys.readouterr()
    assert delta in refusal.err
    assert (warning in refusal.err) == (mtu is None)
    assert state.store.get_domain_state("network") == before
    assert native.read_bytes() == previous_artifact
    assert reload_control["calls"] == 1

    assert cli.main(["apply", "network", "--confirm"]) == 0
    applied = capsys.readouterr()
    assert (warning in applied.err) == (mtu is None)
    assert ("MTUBytes=" in native.read_text()) == (mtu is not None)
    assert reload_control["calls"] == 2

    assert cli.main(["rollback", "network", before.revision]) == 1
    assert "kavernis rollback network" in capsys.readouterr().err
    assert cli.main(["rollback", "network", before.revision, "--confirm"]) == 0
    assert native.read_bytes() == previous_artifact


def test_confirmed_mtu_mismatch_recovers_previous_explicit_setting(
    tmp_path, monkeypatch, capsys, reload_control
):
    state = service(tmp_path)
    set_mtu(state, 1500)
    state.apply(confirmed=True)
    before = state.store.get_domain_state("network")
    native = state.paths.networkd_path / "10-kavernis-lan-nic.network"
    previous_artifact = native.read_bytes()
    set_mtu(state, 9000)
    inspect = state.inspector.inspect

    def reject_target(timeout, ethernet=()):
        snapshot = inspect(timeout, ethernet)
        return replace(
            snapshot,
            links=tuple(replace(link, mtu=1500) for link in snapshot.links),
        )

    monkeypatch.setattr(state.inspector, "inspect", reject_target)
    monkeypatch.setattr(cli, "_state_service", lambda: state)
    assert cli.main(["apply", "network", "--confirm"]) == 1
    result = capsys.readouterr()
    assert "expected MTU 9000, observed 1500" in result.err
    assert "runtime restoration verified" in result.err
    assert native.read_bytes() == previous_artifact
    assert state.store.get_domain_state("network") == before
    assert reload_control["calls"] == 3
