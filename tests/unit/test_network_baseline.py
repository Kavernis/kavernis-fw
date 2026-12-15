"""The applied baseline survives an update of Kavernis itself.

The baseline is the bytes recorded when an operation succeeded, not whatever the
current generators would render for the same YAML. These tests change the
generator between operations and check status, plan, apply, rollback and
recovery each time.
"""

import hashlib
import sqlite3
import subprocess

import pytest
import yaml
from kavernis.backends import dhcpv6_pd as native
from kavernis.backends import networkd
from kavernis.core import network as core
from kavernis.core.network import NETWORK_DOMAIN, NetworkStatusKind, load_network
from kavernis.core.network_risk import NetworkRiskAcknowledgementRequired
from kavernis.state.sqlite import SQLiteStateStore
from network_helpers import physical, service
from pd_fakes import FakeKernel, install_kernel, pd_backend


def install_files(candidate, directory, **callbacks):
    directory.mkdir(parents=True, exist_ok=True)
    for filename, content in candidate.files.items():
        (directory / filename).write_text(content)
    callbacks["verify"]()
    callbacks["record"]()


def write_pd(state, *, sla_id=0, ra=True):
    directory = state.paths.interfaces_path.parent
    directory.mkdir(parents=True, exist_ok=True)
    state.paths.devices_path.write_text(
        yaml.safe_dump(
            {
                "version": 2,
                "devices": [physical("wan-nic", "enp1s0"), physical("lan-nic", "eth1")],
            }
        )
    )
    state.paths.interfaces_path.write_text(
        yaml.safe_dump(
            {
                "version": 2,
                "interfaces": [
                    {
                        "id": "wan",
                        "name": "WAN",
                        "device": "wan-nic",
                        "ipv4": {"mode": "dhcp"},
                        "ipv6": {
                            "mode": "dhcp6",
                            "delegations": [
                                {
                                    "iaid": 0,
                                    "requested_prefix_length": 56,
                                    "subnets": [{"interface": "lan", "sla_id": sla_id}],
                                }
                            ],
                        },
                    },
                    {
                        "id": "lan",
                        "name": "LAN",
                        "device": "lan-nic",
                        "ipv6": {
                            "mode": "delegated",
                            "router_advertisements": ra,
                        },
                    },
                ],
            }
        )
    )
    state.paths.routing_path.write_text("version: 2\ngateways: []\nroutes: []\n")


@pytest.fixture
def pd(tmp_path, monkeypatch):
    backend, systemd = pd_backend(tmp_path)
    kernel = FakeKernel()
    for name in ("enp1s0", "eth1"):
        kernel.add_link(name)
    install_kernel(monkeypatch, kernel, tmp_path / "run", tmp_path / "var-lib-pd")
    monkeypatch.setattr(core, "apply", install_files)
    state = service(tmp_path, services=backend)
    write_pd(state)
    state.systemd = systemd  # type: ignore[attr-defined]
    return state


def event_script(state) -> bytes:
    return state.services.installed()[native.EVENT]


def update_generator(monkeypatch, suffix="# runtime v2\n"):
    """Simulate installing a newer Kavernis whose hook code differs."""
    current = native._event_source()
    monkeypatch.setattr(native, "_event_source", lambda: current + suffix)


def files_of(state):
    return load_network(state.paths).files


def test_applied_bytes_are_recorded_exactly(pd):
    candidate = pd.apply(confirmed=True)
    applied = pd.store.get_domain_state(NETWORK_DOMAIN)
    assert dict(applied.artifact_contents) == {
        name: text.encode() for name, text in candidate.artifacts.items()
    }
    assert all(
        hashlib.sha256(applied.artifact_contents[name]).hexdigest() == digest
        for name, digest in applied.artifact_hashes.items()
    )
    assert native.EVENT in applied.artifact_contents


def test_the_baseline_never_asks_the_generators_for_the_old_artifacts(pd, monkeypatch):
    pd.apply(confirmed=True)
    applied = pd.store.get_domain_state(NETWORK_DOMAIN)

    def forbidden(*args, **kwargs):
        raise AssertionError("the baseline must not be regenerated")

    monkeypatch.setattr(networkd, "generate", forbidden)
    monkeypatch.setattr(native, "generate", forbidden)
    monkeypatch.setattr(native, "render", forbidden)
    baseline = pd._applied_baseline(applied)
    assert baseline.artifacts == applied.artifact_contents
    assert baseline.hashes == applied.artifact_hashes


def test_a_generator_update_without_yaml_change_is_a_plan_not_an_error(pd, monkeypatch):
    pd.apply(confirmed=True)
    revisions = pd.history_revisions()
    old_script = event_script(pd)
    assert pd.status(files_of(pd)).kind is NetworkStatusKind.IN_SYNC

    update_generator(monkeypatch)

    status = pd.status(files_of(pd))
    assert status.kind is NetworkStatusKind.RECONCILIATION_PENDING
    assert status.drift == ()
    assert status.delegation is not None  # still observable
    candidate, _, risk = pd.preview(load_network(pd.paths))
    (change,) = [c for c in risk.artifacts if c.filename == native.EVENT]
    assert change.service and change.before and change.after
    assert change.after.endswith("# runtime v2\n")
    assert [c.filename for c in risk.artifacts] == [native.EVENT]
    assert risk.requires_confirmation and risk.drift == ()
    with pytest.raises(NetworkRiskAcknowledgementRequired):
        pd.apply()
    assert event_script(pd) == old_script  # nothing changed yet

    pd.apply(confirmed=True)

    assert event_script(pd).endswith(b"# runtime v2\n")
    assert pd.status(files_of(pd)).kind is NetworkStatusKind.IN_SYNC
    assert pd.history_revisions() == revisions  # the YAML never changed
    applied = pd.store.get_domain_state(NETWORK_DOMAIN)
    assert applied.artifact_contents[native.EVENT] == event_script(pd)
    # The change restarted the services; their runtime state was never reset.
    assert ("stop", native.SERVICE) in [call[:2] for call in pd.systemd.calls]


def test_a_generator_update_together_with_a_yaml_change(pd, monkeypatch):
    pd.apply(confirmed=True)
    update_generator(monkeypatch)
    write_pd(pd, sla_id=0, ra=False)
    status = pd.status(files_of(pd))
    assert status.kind is NetworkStatusKind.PENDING_CHANGES
    _, _, risk = pd.preview(load_network(pd.paths))
    changed = {change.filename for change in risk.artifacts}
    assert {native.EVENT, native.RA_UNIT} <= changed
    pd.apply(confirmed=True)
    assert native.RA_UNIT not in pd.services.installed()
    assert event_script(pd).endswith(b"# runtime v2\n")
    assert pd.status(files_of(pd)).kind is NetworkStatusKind.IN_SYNC


def test_real_drift_after_a_generator_update_is_reported_and_repaired(pd, monkeypatch):
    pd.apply(confirmed=True)
    config = pd.services.path(native.CONFIG)
    config.write_text(config.read_text() + "tampered\n")
    update_generator(monkeypatch)

    status = pd.status(files_of(pd))
    assert status.kind is NetworkStatusKind.DRIFT_DETECTED
    assert [(item.filename, item.kind.value) for item in status.drift] == [
        (native.CONFIG, "modified")
    ]
    with pytest.raises(NetworkRiskAcknowledgementRequired) as refused:
        pd.apply()
    assert refused.value.risk.drift
    pd.apply(confirmed=True)
    assert "tampered" not in config.read_text()
    assert pd.status(files_of(pd)).kind is NetworkStatusKind.IN_SYNC


def test_rollback_after_a_generator_update_regenerates_from_the_desired_revision(
    pd, monkeypatch
):
    pd.apply(confirmed=True)
    first = pd.history_revisions()[0].identifier
    write_pd(pd, ra=False)
    pd.apply(confirmed=True)
    update_generator(monkeypatch, "# runtime v3\n")

    pd.rollback(first, confirmed=True)

    # Rollback restores the desired state and runs the normal pipeline: the
    # artifacts are the current generator's, never historical native files.
    assert event_script(pd).endswith(b"# runtime v3\n")
    assert native.RA_UNIT in pd.services.installed()
    assert pd.status(files_of(pd)).kind is NetworkStatusKind.IN_SYNC


def test_recovery_after_a_generator_update_restores_the_exact_old_bytes(
    pd, monkeypatch
):
    pd.apply(confirmed=True)
    before = pd.services.installed()
    applied = pd.store.get_domain_state(NETWORK_DOMAIN)
    update_generator(monkeypatch)
    pd.systemd.fail[("start", native.SERVICE)] = subprocess.CalledProcessError(
        1, "systemctl start", stderr="failed"
    )

    with pytest.raises(subprocess.CalledProcessError):
        pd.apply(confirmed=True)

    pd.systemd.fail.clear()
    assert pd.services.installed() == before  # not rebuilt: restored
    assert pd.store.get_domain_state(NETWORK_DOMAIN) == applied
    # The failed attempt leaves a usable baseline: status, plan and a retry work.
    assert pd.status(files_of(pd)).kind is NetworkStatusKind.RECONCILIATION_PENDING
    pd.apply(confirmed=True)
    assert pd.status(files_of(pd)).kind is NetworkStatusKind.IN_SYNC


def test_a_generator_update_never_blocks_status_even_with_other_pending_changes(
    pd, monkeypatch
):
    pd.apply(confirmed=True)
    update_generator(monkeypatch)
    write_pd(pd, sla_id=0, ra=False)
    for _ in range(2):  # repeatable, read-only
        assert pd.status(files_of(pd)).kind is NetworkStatusKind.PENDING_CHANGES


def test_an_invalid_desired_state_does_not_break_status(pd):
    pd.apply(confirmed=True)
    broken = dict(files_of(pd))
    broken["network/interfaces.yaml"] = b"version: 2\ninterfaces: [nonsense]\n"
    assert pd.status(broken).kind is NetworkStatusKind.PENDING_CHANGES


# --------------------------------------------------------------------------
# Rows recorded before the bytes were stored
# --------------------------------------------------------------------------


def make_legacy(state):
    """Rewrite the state as schema 2 recorded it: hashes only."""
    database = state.paths.database_path
    with sqlite3.connect(database) as connection:
        connection.execute("UPDATE artifact_hash SET content = NULL")
        connection.execute("UPDATE schema_version SET version = 3")


def test_legacy_rows_are_adopted_from_the_host_when_every_hash_matches(pd):
    pd.apply(confirmed=True)
    make_legacy(pd)
    applied = pd.store.get_domain_state(NETWORK_DOMAIN)
    assert applied.artifact_contents is None
    # Reading never writes: status adopts in memory only.
    assert pd.status(files_of(pd)).kind is NetworkStatusKind.IN_SYNC
    assert pd.store.get_domain_state(NETWORK_DOMAIN).artifact_contents is None
    pd.apply(confirmed=True)  # inside the lock the bytes are persisted
    assert pd.store.get_domain_state(NETWORK_DOMAIN).artifact_contents is not None


def test_a_legacy_baseline_that_no_longer_matches_the_host_is_refused(pd):
    pd.apply(confirmed=True)
    make_legacy(pd)
    config = pd.services.path(native.CONFIG)
    config.write_text(config.read_text() + "tampered\n")
    with pytest.raises(networkd.NetworkdApplyError, match="no longer match the host"):
        pd.apply(confirmed=True)
    with pytest.raises(networkd.NetworkdApplyError, match="no longer match the host"):
        pd.preview(load_network(pd.paths))


def test_the_schema_2_database_is_migrated_without_losing_its_hashes(tmp_path):
    database = tmp_path / "state.db"
    with sqlite3.connect(database) as connection:
        connection.executescript(
            """
            CREATE TABLE schema_version (version INTEGER NOT NULL);
            INSERT INTO schema_version VALUES (2);
            CREATE TABLE domain_state (domain TEXT PRIMARY KEY,
                revision TEXT NOT NULL, applied_at TEXT NOT NULL);
            CREATE TABLE artifact_hash (domain TEXT NOT NULL,
                filename TEXT NOT NULL, sha256 TEXT NOT NULL,
                PRIMARY KEY(domain, filename),
                FOREIGN KEY(domain) REFERENCES domain_state(domain));
            CREATE TABLE apply_failure (id INTEGER PRIMARY KEY,
                domain TEXT NOT NULL, revision TEXT NOT NULL,
                failed_at TEXT NOT NULL, message TEXT NOT NULL);
            CREATE TABLE apply_operation (id INTEGER PRIMARY KEY,
                domain TEXT NOT NULL, operation TEXT NOT NULL,
                outcome TEXT NOT NULL, revision TEXT, recorded_at TEXT NOT NULL,
                message TEXT);
            INSERT INTO domain_state VALUES
                ('network', 'abc', '2026-01-01T00:00:00+00:00');
            INSERT INTO artifact_hash VALUES ('network', 'a.network', 'h1');
            """
        )
    store = SQLiteStateStore(database)
    state = store.get_domain_state("network")
    assert state is not None
    assert dict(state.artifact_hashes) == {"a.network": "h1"}
    assert state.artifact_contents is None
    with sqlite3.connect(database) as connection:
        assert connection.execute("SELECT version FROM schema_version").fetchall() == [
            (3,)
        ]


def test_artifact_bytes_must_match_the_recorded_hashes(tmp_path):
    store = SQLiteStateStore(tmp_path / "state.db")
    good = b"[Match]\n"
    store.record_successful_apply(
        "network",
        "a" * 40,
        {"a.network": hashlib.sha256(good).hexdigest()},
        artifact_contents={"a.network": good},
    )
    assert store.get_domain_state("network").artifact_contents == {"a.network": good}
    from kavernis.state.sqlite import StateStoreError

    with pytest.raises(StateStoreError, match="differ from recorded hash"):
        store.record_successful_apply(
            "network",
            "b" * 40,
            {"a.network": "0" * 64},
            artifact_contents={"a.network": good},
        )
    with pytest.raises(StateStoreError, match="do not match the recorded"):
        store.adopt_artifact_contents("network", {"other": b"x"})
    # The failed attempts changed nothing.
    assert store.get_domain_state("network").revision == "a" * 40
