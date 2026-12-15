"""CLI presentation of DHCPv6 prefix delegation: plan, apply, status, notices."""

import pytest
from kavernis import cli
from kavernis.core import network as core
from kavernis.models.prefix_delegation import AssociationStatus, DelegationStatus
from network_helpers import service
from pd_fakes import FakeKernel, install_kernel, pd_backend
from test_network_baseline import install_files, write_pd

NOTICE = "DHCPv6 prefix delegation gives the delegated LANs globally routable"


@pytest.fixture
def pd_cli(tmp_path, monkeypatch):
    backend, systemd = pd_backend(tmp_path)
    kernel = FakeKernel()
    for name in ("enp1s0", "eth1"):
        kernel.add_link(name)
    install_kernel(monkeypatch, kernel, tmp_path / "run", tmp_path / "var-lib-pd")
    monkeypatch.setattr(core, "apply", install_files)
    state = service(tmp_path, services=backend)
    write_pd(state)
    monkeypatch.setattr(cli, "_state_service", lambda: state)
    return state, systemd


def test_plan_describes_the_delegation_and_warns_about_exposure(pd_cli, capsys):
    assert cli.main(["plan", "network"]) == 0
    result = capsys.readouterr()
    assert "DHCPv6 Prefix Delegation" in result.out
    assert "WAN wan (enp1s0), DUID policy auto" in result.out
    assert "WAN address request: prefix only" in result.out
    assert "IA_PD 0, prefix hint /56" in result.out
    assert "lan (eth1), SLA ID 0, /64, suffix 1, RA on" in result.out
    assert "--- dhcpv6-pd/dhcpcd.conf" in result.out
    assert "--- dhcpv6-pd/kavernis-dhcpv6-pd.service" in result.out
    # Program text and the machine-readable policy are not part of the review.
    assert "--- dhcpv6-pd/event" not in result.out
    assert "--- dhcpv6-pd/policy.json" not in result.out
    assert NOTICE in result.err
    assert result.err.count(NOTICE) == 1


def test_the_notice_explains_exposure_without_calling_missing_nat_a_flaw(
    pd_cli, capsys
):
    cli.main(["plan", "network"])
    text = capsys.readouterr().err
    assert "reachable from external networks" in text
    assert "filtering policy" in text
    assert "NAT" not in text
    assert "not blocked" in text


def test_the_notice_never_blocks_and_never_requires_an_acknowledgement(pd_cli, capsys):
    state, _ = pd_cli
    assert cli.main(["apply", "network", "--confirm"]) == 0
    first = capsys.readouterr()
    assert NOTICE in first.err and first.err.count(NOTICE) == 1
    # An unchanged configuration needs no acknowledgement and still says so.
    assert cli.main(["apply", "network"]) == 0
    second = capsys.readouterr()
    assert NOTICE in second.err and "--confirm" not in second.err


def test_plan_of_an_applied_unchanged_configuration_still_warns(pd_cli, capsys):
    state, _ = pd_cli
    assert cli.main(["apply", "network", "--confirm"]) == 0
    capsys.readouterr()
    assert cli.main(["plan", "network"]) == 0
    result = capsys.readouterr()
    assert result.err.count(NOTICE) == 1
    assert "WARNING: These changes may interrupt" not in result.err


def test_a_refused_apply_prints_the_notice_once_with_the_risk(pd_cli, capsys):
    assert cli.main(["apply", "network"]) == 1
    error = capsys.readouterr().err
    assert error.count(NOTICE) == 1
    assert "No changes applied." in error
    assert "Service identity, allocation or unit changes can interrupt IPv6" in error
    assert "Add dhcpv6-pd/dhcpcd.conf" in error


def test_rollback_warns_about_the_configuration_it_restores(pd_cli, capsys):
    state, _ = pd_cli
    assert cli.main(["apply", "network", "--confirm"]) == 0
    revision = state.history_revisions()[0].identifier
    capsys.readouterr()
    write_pd(state, ra=False)
    assert cli.main(["apply", "network", "--confirm"]) == 0
    capsys.readouterr()
    assert cli.main(["rollback", "network", revision, "--confirm"]) == 0
    assert capsys.readouterr().err.count(NOTICE) == 1


def test_a_configuration_without_delegation_prints_no_notice(
    tmp_path, monkeypatch, capsys
):
    from network_helpers import write_desired

    state = service(tmp_path)
    write_desired(state.paths.interfaces_path.parent)
    monkeypatch.setattr(cli, "_state_service", lambda: state)
    monkeypatch.setattr(core, "apply", install_files)
    assert cli.main(["plan", "network"]) == 0
    assert NOTICE not in capsys.readouterr().err
    assert cli.main(["apply", "network", "--confirm"]) == 0
    result = capsys.readouterr()
    assert NOTICE not in result.err and "DHCPv6-PD client activated" not in result.out


def test_apply_reports_activation_and_cleanup_warnings(pd_cli, capsys, monkeypatch):
    state, _ = pd_cli
    monkeypatch.setattr(
        state.services, "collect_garbage", lambda applied: ["left X in place"]
    )
    assert cli.main(["apply", "network", "--confirm"]) == 0
    result = capsys.readouterr()
    assert "DHCPv6-PD client activated. Use status network" in result.out
    assert "Warning: left X in place" in result.err


def test_a_dhcpv6_pd_error_is_reported_without_a_traceback(pd_cli, capsys):
    _, systemd = pd_cli
    systemd.listed_units = ["dhcpcd.service loaded active running dhcpcd"]
    assert cli.main(["apply", "network", "--confirm"]) == 1
    error = capsys.readouterr().err
    assert "Error: another DHCPv6 client or RA daemon would compete" in error
    assert "dhcpcd.service is active" in error
    assert "Traceback" not in error


def test_status_prints_components_associations_and_what_was_not_verified(capsys):
    status = type("S", (), {})()
    from kavernis.core.network import NetworkStatus, NetworkStatusKind

    delegation = DelegationStatus(
        "wan",
        "enp1s0",
        "ll",
        "degraded",
        "stopped (radvd is not running)",
        (
            AssociationStatus(
                10,
                "advertisement pending",
                ("2001:db8:1200::/56 (preferred 5s, valid 9s)",),
                ("lan 2001:db8:1200:1::/64 (2001:db8:1200:1::1/64)",),
                ("eth1: waiting: not yet announced by radvd",),
            ),
        ),
        ("dhcpcd client: active", "reconciler: active", "radvd: inactive"),
        ("runtime state unreadable (x); the reconciler rebuilds it",),
        ("unit states (systemd)",),
        ("router advertisements are emitted on the LAN (not observable here)",),
    )
    cli._print_status(
        NetworkStatus(
            NetworkStatusKind.RECONCILIATION_PENDING,
            "a" * 40,
            "a" * 40,
            (),
            None,
            delegation,
        )
    )
    del status
    output = capsys.readouterr().out
    assert "Network configuration: reconciliation pending" in output
    assert "WAN wan (enp1s0), DUID policy ll: degraded" in output
    assert "  dhcpcd client: active" in output and "  radvd: inactive" in output
    assert "Router advertisements: stopped (radvd is not running)" in output
    assert "IA_PD 10: advertisement pending" in output
    assert "eth1: waiting: not yet announced by radvd" in output
    assert "Note: runtime state unreadable" in output
    assert "Verified by this report: unit states (systemd)" in output
    assert "Not verified (presumed): router advertisements are emitted" in output


def test_status_of_an_unconfigured_delegation(capsys):
    from kavernis.core.network import NetworkStatus, NetworkStatusKind

    cli._print_status(
        NetworkStatus(NetworkStatusKind.IN_SYNC, "a" * 40, "a" * 40, (), None)
    )
    assert "Unconfigured in the applied revision" in capsys.readouterr().out
