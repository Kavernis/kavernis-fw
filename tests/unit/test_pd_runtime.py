"""The DHCPv6-PD runtime: lifecycle, convergence, RA coherence and concurrency.

Every scenario runs against ``FakeKernel``: no address, route, unit or process of
the developer's host is touched.
"""

import errno
import fcntl
import json
import os
import signal
import socket
import subprocess
import threading
import time
from dataclasses import dataclass
from pathlib import Path

import pytest
from kavernis.backends import dhcpv6_pd as native
from kavernis.backends import pd_runtime as runtime
from pd_fakes import (
    FakeKernel,
    ia_prefix,
    install_kernel,
    make_policy,
    pd_assignment,
    reply,
)

LL = {
    "local": "fe80::201",
    "prefixlen": 64,
    "scope": "link",
    "valid_life_time": 4294967295,
    "preferred_life_time": 4294967295,
}
SYSTEMCTL = "/usr/bin/systemctl"


@dataclass
class Host:
    kernel: FakeKernel
    policy: runtime.Policy
    run: Path

    def lease(self, *associations, mtime=None):
        self.policy.lease_dir.mkdir(parents=True, exist_ok=True)
        self.policy.lease_file.write_bytes(reply(*associations))
        if mtime is not None:
            os.utime(self.policy.lease_file, (mtime, mtime))

    def default_lease(self, first="2001:db8:1200::", second="2001:db8:1400::"):
        self.lease(
            pd_assignment(10, ia_prefix(first, 56, 3600, 7200)),
            pd_assignment(20, ia_prefix(second, 60, 3600, 7200)),
        )

    def event(self, reason="BOUND6"):
        return runtime.reconcile_once(self.policy, reason)

    def audit(self):
        return runtime.reconcile_once(self.policy)

    def supervise(self):
        """A pass of the reconciler daemon, the only one that starts radvd."""
        return runtime.reconcile_once(self.policy, supervise=True)

    def state(self) -> runtime.State:
        return runtime.State.from_json((self.run / "state.json").read_text())

    def radvd(self) -> str:
        return (self.run / "radvd.conf").read_text()

    def block(self, device):
        text = self.radvd()
        start = text.index(f"interface {device} {{")
        return text[start : text.index("\n};", start)]

    def hups(self):
        return self.kernel.calls_of(SYSTEMCTL, "--no-block", "kill")

    def starts(self):
        return self.kernel.calls_of(SYSTEMCTL, "--no-block", "start")


@pytest.fixture
def host(monkeypatch, tmp_path):
    kernel = FakeKernel()
    for name in ("enp1s0", "eth1", "eth2", "eth3"):
        kernel.add_link(name)
    kernel.radvd_pid = 4242
    run = tmp_path / "run"
    install_kernel(monkeypatch, kernel, run, tmp_path / "var")
    policy = make_policy()
    return Host(kernel, policy, run)


def wired(host, **kwargs):
    """A host with the default delegation already acquired."""
    host.default_lease()
    host.event()
    return host


# --------------------------------------------------------------------------
# Acquisition and addressing
# --------------------------------------------------------------------------


def test_acquisition_installs_addresses_and_announces_every_prefix(host):
    host.default_lease()
    outcome = host.event()
    assert host.kernel.installed("eth1") == ["2001:db8:1200:1::1/64"]
    assert host.kernel.installed("eth2") == ["2001:db8:1200:2::1/64"]
    assert host.kernel.installed("eth3") == ["2001:db8:1400:4::1/64"]
    assert outcome.converged
    config = host.radvd()
    for network in (
        "2001:db8:1200:1::/64",
        "2001:db8:1200:2::/64",
        "2001:db8:1400:4::/64",
    ):
        assert f"prefix {network} {{" in config
    assert "AdvValidLifetime 7200;" in config and "AdvPreferredLifetime 3600;" in config
    assert "AdvDefaultLifetime 1800;" in config
    assert "MinRtrAdvInterval 200;" in config and "MaxRtrAdvInterval 600;" in config
    assert host.hups()[-1][-1] == runtime.RA_UNIT


def test_addresses_carry_the_kavernis_protocol_and_the_granted_lifetimes(host):
    wired(host)
    (command,) = host.kernel.calls_of("/usr/sbin/ip", "-6", "address", "add")[:1]
    assert "proto" in command and runtime.PROTOCOL in command
    assert command[command.index("valid_lft") + 1] == "7200"
    assert command[command.index("preferred_lft") + 1] == "3600"


def test_a_second_pass_changes_nothing(host):
    """Idempotence: no command, no radvd write, no signal."""
    wired(host)
    commands = len(host.kernel.commands)
    written = (host.run / "radvd.conf").stat().st_mtime_ns
    hups = len(host.hups())
    host.audit()
    host.audit()
    assert len(host.kernel.commands) == commands
    assert (host.run / "radvd.conf").stat().st_mtime_ns == written
    assert len(host.hups()) == hups


def test_lifetimes_count_down_without_churn_and_are_never_extended(host):
    wired(host)
    host.kernel.advance(600)
    hups = len(host.hups())
    adds = len(host.kernel.calls_of("/usr/sbin/ip", "-6", "address"))
    host.audit()
    # The kernel counted down by itself; neither the addresses nor radvd are
    # touched again.
    assert len(host.kernel.calls_of("/usr/sbin/ip", "-6", "address")) == adds
    assert len(host.hups()) == hups
    host.kernel.advance(7200)
    host.audit()
    # The lease ran out: nothing is installed again, however long we look.
    assert host.kernel.installed("eth1") == []
    assert len(host.kernel.calls_of("/usr/sbin/ip", "-6", "address", "add")) == 3
    assert "prefix 2001" not in host.radvd()
    assert "AdvDefaultLifetime 0;" in host.block("eth1")


def test_a_renewal_with_longer_lifetimes_refreshes_the_kernel_address(host):
    wired(host)
    host.kernel.advance(1000)
    host.lease(
        pd_assignment(10, ia_prefix("2001:db8:1200::", 56, 3600, 7200)),
        pd_assignment(20, ia_prefix("2001:db8:1400::", 60, 3600, 7200)),
    )
    host.event("RENEW6")
    changes = host.kernel.calls_of("/usr/sbin/ip", "-6", "address", "change")
    assert len(changes) == 3
    assert changes[0][changes[0].index("valid_lft") + 1] == "7200"
    assert not host.kernel.calls_of("/usr/sbin/ip", "-6", "address", "del")


# --------------------------------------------------------------------------
# M1: interruptions are not a loss of delegation
# --------------------------------------------------------------------------


@pytest.mark.parametrize("reason", ["NOCARRIER", "EXPIRE6", "STOP6", "STOPPED"])
def test_carrier_loss_and_client_stops_keep_a_valid_delegation(host, reason):
    wired(host)
    before = host.radvd()
    hups = len(host.hups())
    host.event(reason)
    assert host.kernel.installed("eth1") == ["2001:db8:1200:1::1/64"]
    assert not host.kernel.calls_of("/usr/sbin/ip", "-6", "address", "del")
    assert host.radvd() == before
    assert len(host.hups()) == hups
    assert host.state().lease is not None
    assert not host.kernel.calls_of(SYSTEMCTL, "stop")


def test_a_dhcpcd_crash_and_restart_cycle_keeps_addresses_and_radvd(host):
    wired(host)
    # SIGKILL: no hook runs at all. The reconciler keeps auditing meanwhile.
    for _ in range(3):
        host.kernel.advance(5)
        host.audit()
    assert host.kernel.installed("eth1") == ["2001:db8:1200:1::1/64"]
    # dhcpcd comes back, rebinds and confirms the very same lease.
    host.event("REBIND6")
    assert not host.kernel.calls_of("/usr/sbin/ip", "-6", "address", "del")
    assert not any(
        "stop" in call or "restart" in call for call in host.kernel.calls_of(SYSTEMCTL)
    )


def test_the_lease_ends_when_dhcpcd_abandons_its_file(host):
    wired(host)
    host.policy.lease_file.unlink()
    host.audit()
    assert host.state().lease is None
    assert host.kernel.installed("eth1") == []
    # Every announced prefix is withdrawn with zero lifetimes (RFC 7084 L-13).
    for device in ("eth1", "eth2", "eth3"):
        assert "AdvValidLifetime 0;" in host.block(device)
        assert "AdvPreferredLifetime 0;" in host.block(device)
        assert "AdvDefaultLifetime 0;" in host.block(device)


def test_lan_flap_does_not_disturb_other_lans(host):
    wired(host)
    eth2, eth3 = host.block("eth2"), host.block("eth3")
    hups = len(host.hups())
    removed = host.kernel.links.pop("eth1")  # VLAN trunk flap: link disappears
    host.audit()
    assert host.kernel.installed("eth2") == ["2001:db8:1200:2::1/64"]
    assert host.kernel.installed("eth3") == ["2001:db8:1400:4::1/64"]
    assert host.block("eth2") == eth2 and host.block("eth3") == eth3
    assert "AdvValidLifetime 0" not in host.radvd()  # nothing deprecated
    assert len(host.hups()) == hups + 1  # one reload, never a stop or restart
    assert not host.kernel.calls_of(SYSTEMCTL, "stop")
    assert not host.kernel.calls_of(SYSTEMCTL, "restart")
    # The link returns with a new index: the same network is installed again
    # and is not deprecated on the way.
    host.kernel.add_link("eth1")
    host.audit()
    host.audit()
    assert host.kernel.installed("eth1") == ["2001:db8:1200:1::1/64"]
    assert "AdvValidLifetime 0" not in host.radvd()
    assert removed["ifindex"] != host.kernel.links["eth1"]["ifindex"]


def test_losing_carrier_on_a_lan_changes_nothing_at_all(host):
    wired(host)
    commands = len(host.kernel.commands)
    host.kernel.links["eth1"]["flags"] = ["NO-CARRIER", "UP"]
    host.audit()
    assert host.kernel.installed("eth1") == ["2001:db8:1200:1::1/64"]
    assert all(call[0] == SYSTEMCTL for call in host.kernel.commands[commands:])


def test_a_replaced_prefix_is_deprecated_only_where_it_was_announced(host):
    wired(host)
    eth3 = host.block("eth3")
    hups = len(host.hups())
    host.kernel.advance(10)
    host.lease(
        pd_assignment(10, ia_prefix("2001:db8:1300::", 56, 3600, 7200)),
        pd_assignment(20, ia_prefix("2001:db8:1400::", 60, 3600, 7200)),
    )
    host.event("REBIND6")
    assert host.kernel.installed("eth1") == ["2001:db8:1300:1::1/64"]
    assert host.kernel.installed("eth2") == ["2001:db8:1300:2::1/64"]
    assert host.kernel.installed("eth3") == ["2001:db8:1400:4::1/64"]
    for device, old in (("eth1", "1200:1"), ("eth2", "1200:2")):
        block = host.block(device)
        assert f"prefix 2001:db8:{old}::/64 {{" in block
        withdrawn = block[block.index(f"prefix 2001:db8:{old}::/64") :]
        assert "AdvValidLifetime 0;" in withdrawn
        assert "AdvPreferredLifetime 0;" in withdrawn
        assert "DecrementLifetimes off;" in withdrawn
    assert host.block("eth3") == eth3
    assert len(host.hups()) == hups + 1
    assert not host.kernel.calls_of(SYSTEMCTL, "stop")
    # The deprecation window is bounded: after it the old prefix is gone.
    host.kernel.advance(runtime.DEPRECATION_WINDOW + 1)
    host.audit()
    assert "2001:db8:1200" not in host.radvd()
    assert host.state().deprecated == []


def test_an_old_prefix_is_never_announced_beyond_its_remaining_validity(host):
    wired(host)
    host.kernel.advance(7000)  # 200 s of validity left
    host.lease(
        pd_assignment(10, ia_prefix("2001:db8:1300::", 56, 3600, 7200)),
        pd_assignment(20, ia_prefix("2001:db8:1400::", 60, 3600, 7200)),
    )
    host.event("BOUND6")
    (old,) = [item for item in host.state().deprecated if item.device == "eth1"]
    assert old.until == host.kernel.now + 200
    host.kernel.advance(201)
    host.audit()
    assert "2001:db8:1200:1::/64" not in host.radvd()


def test_a_newer_reply_whose_hook_was_missed_is_picked_up_by_the_audit(host):
    wired(host)
    host.kernel.advance(5)
    host.lease(
        pd_assignment(10, ia_prefix("2001:db8:1300::", 56, 3600, 7200)),
        pd_assignment(20, ia_prefix("2001:db8:1400::", 60, 3600, 7200)),
        mtime=time.time() + 10,
    )
    host.audit()
    assert host.kernel.installed("eth1") == ["2001:db8:1300:1::1/64"]


def test_an_unfinished_lease_write_keeps_the_previous_lease_and_retries(host):
    wired(host)
    packet = host.policy.lease_file.read_bytes()
    host.policy.lease_file.write_bytes(packet[:30])
    outcome = host.event("RENEW6")
    assert host.kernel.installed("eth1") == ["2001:db8:1200:1::1/64"]
    assert not outcome.converged and outcome.wake <= 2
    assert any("unreadable" in note for note in host.state().notes)
    host.policy.lease_file.write_bytes(packet)
    host.event("RENEW6")
    assert host.audit().converged


# --------------------------------------------------------------------------
# M2: convergence without waiting for the next renewal
# --------------------------------------------------------------------------


def test_late_link_local_address_completes_the_allocation(host):
    host.policy = make_policy(suffix=0)
    host.kernel.links["eth1"]["addr_info"].clear()
    host.default_lease()
    outcome = host.event()
    assert host.kernel.installed("eth1") == []
    assert host.kernel.installed("eth2") == ["2001:db8:1200:2::201/64"]
    assert not outcome.converged
    assert any(
        issue.transient and "link-local" in issue.message
        for issue in host.state().issues[10]
    )
    host.kernel.links["eth1"]["addr_info"].append(dict(LL))
    host.audit()
    assert host.kernel.installed("eth1") == ["2001:db8:1200:1::201/64"]
    assert host.audit().converged


def test_a_lan_that_appears_late_is_addressed_when_it_does(host):
    del host.kernel.links["eth3"]
    host.default_lease()
    outcome = host.event()
    assert not outcome.converged
    host.kernel.add_link("eth3")
    host.audit()
    assert host.kernel.installed("eth3") == ["2001:db8:1400:4::1/64"]


def test_an_installed_address_survives_a_transient_loss_of_its_link_local(host):
    host.policy = make_policy(suffix=0)
    host.default_lease()
    host.event()
    host.kernel.links["eth1"]["addr_info"] = []  # LL vanishes during a flap
    host.audit()
    assert host.kernel.installed("eth1") == []  # kernel took it with the link
    assert not host.kernel.calls_of("/usr/sbin/ip", "-6", "address", "del")


def test_failed_removal_is_retried_and_reported(host):
    wired(host)
    host.policy.lease_file.unlink()
    host.kernel.fail_commands.add(
        (
            "/usr/sbin/ip",
            "-6",
            "address",
            "del",
            "2001:db8:1200:1::1/64",
            "dev",
            "eth1",
        )
    )
    outcome = host.audit()
    assert not outcome.converged
    assert any("removal failed" in issue.message for issue in host.state().issues[10])
    host.kernel.fail_commands.clear()
    assert host.audit().converged
    assert host.kernel.installed("eth1") == []


def test_failed_installation_is_retried(host):
    host.default_lease()
    host.kernel.fail_commands.add(
        (
            "/usr/sbin/ip",
            "-6",
            "address",
            "add",
            "2001:db8:1200:1::1/64",
            "dev",
            "eth1",
            "proto",
            runtime.PROTOCOL,
            "valid_lft",
            "7200",
            "preferred_lft",
            "3600",
        )
    )
    assert not host.event().converged
    host.kernel.fail_commands.clear()
    assert host.audit().converged
    assert host.kernel.installed("eth1") == ["2001:db8:1200:1::1/64"]


# --------------------------------------------------------------------------
# M3: coherence of RA configuration, DAD and status inputs
# --------------------------------------------------------------------------


def test_prefix_waits_for_dad_then_is_announced_automatically(host):
    host.kernel.tentative = {"2001:db8:1200:1::1"}
    host.default_lease()
    outcome = host.event()
    assert "2001:db8:1200:1::/64" not in host.radvd()
    assert not outcome.converged
    assert any(
        issue.transient and "not yet announced" in issue.message
        for issue in host.state().issues[10]
    )
    hups = len(host.hups())
    host.kernel.finish_dad("2001:db8:1200:1::1")
    outcome = host.audit()
    assert "prefix 2001:db8:1200:1::/64 {" in host.radvd()
    assert len(host.hups()) == hups + 1
    assert outcome.converged


def test_a_duplicate_address_is_never_announced(host):
    host.default_lease()
    host.event()
    for item in host.kernel.links["eth1"]["addr_info"]:
        if item["scope"] == "global":
            item["dadfailed"] = True
    host.audit()
    assert "prefix 2001:db8:1200:1::/64" not in host.radvd()


def test_the_default_router_is_advertised_only_with_an_upstream_default_route(host):
    """RFC 7084 G-4, G-5, L-4."""
    host.kernel.upstream_default = False
    wired(host)
    assert "AdvDefaultLifetime 0;" in host.block("eth1")
    assert "prefix 2001:db8:1200:1::/64" in host.block("eth1")  # still a router
    hups = len(host.hups())
    host.kernel.upstream_default = True
    host.audit()
    assert "AdvDefaultLifetime 1800;" in host.block("eth1")
    assert len(host.hups()) == hups + 1
    host.kernel.upstream_default = False  # the WAN lost its route: say so at once
    host.audit()
    assert "AdvDefaultLifetime 0;" in host.block("eth1")
    assert len(host.hups()) == hups + 2


def test_a_lan_without_prefix_is_never_a_default_router(host):
    host.kernel.upstream_default = True
    host.policy = make_policy()
    host.lease(pd_assignment(10, ia_prefix("2001:db8:1200::", 56, 3600, 7200)))
    host.event()
    assert "AdvDefaultLifetime 1800;" in host.block("eth1")
    assert "AdvDefaultLifetime 0;" in host.block("eth3")


def test_only_the_daemon_starts_radvd(host):
    host.kernel.radvd_pid = None
    wired(host)  # a dhcpcd hook
    assert not host.starts() and not host.hups()
    host.supervise()
    assert host.starts()[-1][-1] == runtime.RA_UNIT


@pytest.mark.parametrize("reason", ["STOP6", "STOPPED", "NOCARRIER", "EXPIRE6"])
def test_dhcpcd_stop_hooks_never_restart_a_radvd_that_was_stopped_on_purpose(
    host, reason
):
    """quiesce stops radvd, then dhcpcd; dhcpcd's own stop hooks run after that."""
    wired(host)
    host.kernel.radvd_pid = None  # stopped by Kavernis for an apply
    before = len(host.kernel.commands)
    host.event(reason)
    assert not host.starts()
    assert all(
        call[:3] != (SYSTEMCTL, "--no-block", "start")
        for call in host.kernel.commands[before:]
    )


def test_a_reload_waits_for_a_radvd_that_has_only_just_started(host):
    """radvd installs its SIGHUP handler late; an early HUP would kill it."""
    wired(host)
    hups = len(host.hups())
    host.kernel.radvd_age = 0.5
    host.kernel.advance(1)
    host.lease(
        pd_assignment(10, ia_prefix("2001:db8:1300::", 56, 3600, 7200)),
        pd_assignment(20, ia_prefix("2001:db8:1400::", 60, 3600, 7200)),
    )
    outcome = host.event("REBIND6")
    assert len(host.hups()) == hups and not outcome.converged
    host.kernel.radvd_age = 3.0
    assert host.audit().converged
    assert len(host.hups()) == hups + 1
    assert host.audit().converged and len(host.hups()) == hups + 1  # once


def test_a_radvd_started_after_the_configuration_was_written_needs_no_reload(host):
    wired(host)
    hups = len(host.hups())
    host.kernel.upstream_default = False
    host.kernel.radvd_age = 0.0  # it starts now and reads the new file
    outcome = host.audit()
    assert len(host.hups()) == hups and outcome.converged


def test_radvd_config_is_validated_before_it_replaces_the_working_one(host):
    wired(host)
    working = host.radvd()
    host.kernel.configtest_fails = True
    host.kernel.advance(1)
    host.lease(pd_assignment(10, ia_prefix("2001:db8:1300::", 56, 3600, 7200)))
    with pytest.raises(subprocess.CalledProcessError):
        host.event("BOUND6")
    assert host.radvd() == working
    assert not (host.run / "radvd.pending").exists()


def test_radvd_config_is_world_readable_because_radvd_rereads_it_unprivileged(host):
    wired(host)
    assert (host.run / "radvd.conf").stat().st_mode & 0o777 == 0o644
    assert (host.run / "state.json").stat().st_mode & 0o777 == 0o600


def test_rendered_radvd_depends_on_deadlines_not_on_the_countdown():
    policy = make_policy()
    announced = [("eth1", "2001:db8:1200:1::/64", 4600, 8200)]
    first = runtime.render_radvd(policy, announced, [], True, 1000)
    later = runtime.render_radvd(policy, announced, [], True, 1500)
    assert first != later  # radvd is given the time left...
    assert runtime.radvd_key(announced, [], policy, True) == runtime.radvd_key(
        announced, [], policy, True
    )  # ...but a reload is only due when a deadline changes
    assert runtime.radvd_key(announced, [], policy, True) != runtime.radvd_key(
        [("eth1", "2001:db8:1200:1::/64", 4600, 9000)], [], policy, True
    )
    assert runtime.radvd_key(announced, [], policy, True) != runtime.radvd_key(
        announced, [], policy, False
    )


def test_infinite_lifetimes_are_rendered_as_infinity():
    policy = make_policy()
    text = runtime.render_radvd(
        policy,
        [("eth1", "2001:db8:1200:1::/64", runtime.INFINITE, runtime.INFINITE)],
        [],
        True,
        10,
    )
    assert "AdvValidLifetime infinity;" in text
    assert "AdvPreferredLifetime infinity;" in text


def test_ra_config_for_the_unit_start_uses_the_same_state(host):
    wired(host)
    host.radvd()
    (host.run / "radvd.conf").unlink()
    runtime.ra_config(host.policy)
    assert "prefix 2001:db8:1200:1::/64 {" in host.radvd()
    state = host.state()
    # radvd is about to start and read the file: there is no earlier signal.
    assert state.ra is not None and state.ra.signalled_pid is None


# --------------------------------------------------------------------------
# L5: loss and corruption of the runtime state, ownership of addresses
# --------------------------------------------------------------------------


def test_lost_state_is_rebuilt_from_a_lease_written_during_this_boot(host):
    wired(host)
    (host.run / "state.json").unlink()
    host.audit()
    state = host.state()
    assert state.lease is not None
    assert any("recovered" in note for note in state.notes)
    # The owned addresses were adopted as they are: nothing was reinstalled.
    assert len(host.kernel.calls_of("/usr/sbin/ip", "-6", "address", "add")) == 3
    assert not host.kernel.calls_of("/usr/sbin/ip", "-6", "address", "del")
    assert state.stray == []
    assert "prefix 2001:db8:1200:1::/64" in host.radvd()


def test_a_lease_from_an_earlier_boot_is_not_trusted_after_state_loss(host):
    wired(host)
    (host.run / "state.json").unlink()
    old = time.time() - time.clock_gettime(time.CLOCK_BOOTTIME) - 60
    os.utime(host.policy.lease_file, (old, old))
    host.audit()
    assert host.state().lease is None
    # Addresses installed by us stay where they are, reported but not deleted.
    assert host.kernel.installed("eth1") == ["2001:db8:1200:1::1/64"]
    assert "eth1: 2001:db8:1200:1::1/64" in host.state().stray
    assert not host.kernel.calls_of("/usr/sbin/ip", "-6", "address", "del")
    # dhcpcd confirms the lease: the existing addresses are adopted.
    os.utime(host.policy.lease_file, None)
    host.event("REBIND6")
    assert host.state().stray == []
    assert len(host.kernel.calls_of("/usr/sbin/ip", "-6", "address", "add")) == 3


def test_corrupt_state_never_blocks_convergence(host):
    wired(host)
    good = (host.run / "state.json").read_text()
    (host.run / "state.json").write_text('{"version": 2, "gener')
    host.audit()
    assert (host.run / "state.json.corrupt").read_text().startswith('{"version"')
    assert any("discarded" in note for note in host.state().notes)
    assert host.state().lease is not None
    assert json.loads(good)["version"] == 2


def test_state_of_another_version_is_discarded_not_misread(host):
    wired(host)
    (host.run / "state.json").write_text(json.dumps({"version": 1, "prefixes": []}))
    host.audit()
    assert any("discarded" in note for note in host.state().notes)


def test_stray_addresses_with_our_protocol_are_reported_never_deleted(host):
    wired(host)
    host.kernel.links["eth1"]["addr_info"].append(
        {
            "local": "2001:db8:9::5",
            "prefixlen": 64,
            "scope": "global",
            "protocol": runtime.PROTOCOL,
            "valid_life_time": 100,
            "preferred_life_time": 100,
        }
    )
    host.audit()
    assert "eth1: 2001:db8:9::5/64" in host.state().stray
    assert not host.kernel.calls_of("/usr/sbin/ip", "-6", "address", "del")


def test_an_address_owned_by_another_agent_is_never_touched(host):
    host.kernel.links["eth1"]["addr_info"].append(
        {
            "local": "2001:db8:1200:1::1",
            "prefixlen": 64,
            "scope": "global",
            "protocol": "boot",
            # Not yet usable, so it does not count as overlapping addressing;
            # it still occupies the exact address we would install.
            "tentative": True,
            "valid_life_time": 100,
            "preferred_life_time": 100,
        }
    )
    host.default_lease()
    host.event()
    assert not host.kernel.calls_of(
        "/usr/sbin/ip", "-6", "address", "add", "2001:db8:1200:1::1/64"
    )
    assert any(
        "owned by another agent" in issue.message for issue in host.state().issues[10]
    )
    host.lease(pd_assignment(10, ia_prefix("2001:db8:1300::", 56, 3600, 7200)))
    host.event()
    assert all(
        call[-1] != "eth1"
        for call in host.kernel.calls_of("/usr/sbin/ip", "-6", "address", "del")
    )
    assert any(
        item["protocol"] == "boot"
        for item in host.kernel.links["eth1"]["addr_info"]
        if "protocol" in item
    )


def test_an_address_that_lost_our_protocol_is_left_in_place(host):
    wired(host)
    for item in host.kernel.links["eth1"]["addr_info"]:
        if item["scope"] == "global":
            item["protocol"] = "boot"
    host.policy.lease_file.unlink()
    host.audit()
    deleted = host.kernel.calls_of("/usr/sbin/ip", "-6", "address", "del")
    assert [call[-1] for call in deleted] == ["eth2", "eth3"]  # ours; not eth1's
    assert any("no longer ours" in note for note in host.state().notes)


def test_retire_removes_only_what_was_installed_and_forgets_the_runtime(host):
    wired(host)
    host.kernel.links["eth1"]["addr_info"].append(
        {
            "local": "2001:db8:9::5",
            "prefixlen": 64,
            "scope": "global",
            "protocol": runtime.PROTOCOL,
            "valid_life_time": 100,
            "preferred_life_time": 100,
        }
    )
    runtime.retire(host.policy)
    assert host.kernel.installed("eth1") == ["2001:db8:9::5/64"]
    assert host.kernel.installed("eth3") == []
    assert not (host.run / "state.json").exists()
    assert not (host.run / "radvd.conf").exists()
    # The lease file belongs to dhcpcd and the identity: it stays.
    assert host.policy.lease_file.exists()


def test_retire_reports_an_address_it_cannot_remove(host):
    wired(host)
    host.kernel.fail_commands.add(
        (
            "/usr/sbin/ip",
            "-6",
            "address",
            "del",
            "2001:db8:1200:1::1/64",
            "dev",
            "eth1",
        )
    )
    with pytest.raises(ValueError, match="could not retire"):
        runtime.retire(host.policy)
    assert (host.run / "state.json").exists()


# --------------------------------------------------------------------------
# The hook and the process boundary
# --------------------------------------------------------------------------


def test_the_hook_only_acts_for_the_wan_and_for_plain_event_names(host, monkeypatch):
    host.default_lease()
    for interface, reason in (
        ("eth1", "BOUND6"),
        ("enp1s0", "BOUND6; touch /tmp/pwned"),
        ("enp1s0", "../../etc"),
        ("enp1s0", ""),
        ("../enp1s0", "BOUND6"),
    ):
        monkeypatch.setenv("interface", interface)
        monkeypatch.setenv("reason", reason)
        runtime.handle_event(host.policy)
    assert not (host.run / "state.json").exists()
    monkeypatch.setenv("interface", "enp1s0")
    monkeypatch.setenv("reason", "BOUND6")
    runtime.handle_event(host.policy)
    assert host.state().reason == "BOUND6"


def test_malicious_lease_data_cannot_reach_a_command_or_a_path(host):
    """Only typed addresses, integers and policy device names reach ``ip``."""
    host.lease(
        pd_assignment(
            10,
            ia_prefix("2001:db8:1200::", 56, 3600, 7200),
            option_with_garbage(),
        )
    )
    host.event()
    for call in host.kernel.calls_of("/usr/sbin/ip"):
        assert call[0] == "/usr/sbin/ip"
        assert all(";" not in part and "$" not in part for part in call)
    assert set(host.kernel.links) >= {"eth1"}


def option_with_garbage():
    return b"\x00\x1a\x00\x03;rm"


def test_every_systemctl_call_made_under_the_lock_is_non_blocking(host):
    """A hook holds the lock; radvd's ExecStartPre waits for it. No deadlock."""
    host.kernel.radvd_pid = None
    wired(host)
    host.kernel.radvd_pid = 4242
    host.kernel.advance(1)
    host.lease(pd_assignment(10, ia_prefix("2001:db8:1300::", 56, 3600, 7200)))
    host.event("RENEW6")
    for call in host.kernel.calls_of(SYSTEMCTL):
        assert call[1] == "show" or call[1] == "--no-block"


def test_the_stopped_hook_retires_nothing(host, monkeypatch):
    wired(host)
    monkeypatch.setattr(runtime, "CONFIG", host.run / "config")
    (host.run / "config").mkdir()
    (host.run / "config" / "policy.json").write_text(host.policy.to_json())
    monkeypatch.setattr("sys.argv", ["event", "stopped"])
    runtime.main()
    assert host.kernel.installed("eth1") == ["2001:db8:1200:1::1/64"]
    assert host.state().reason == "STOPPED"
    assert host.state().lease is not None


# --------------------------------------------------------------------------
# Concurrency
# --------------------------------------------------------------------------


def test_the_lock_serializes_read_modify_write_across_hooks(host):
    """Atomic file writes alone would lose updates; the lock must not."""
    counter = host.run / "counter"
    counter.write_text("0")
    errors = []

    def bump():
        try:
            for _ in range(15):
                with runtime.locked(5):
                    value = int(counter.read_text())
                    time.sleep(0.001)
                    counter.write_text(str(value + 1))
        except BaseException as error:  # noqa: BLE001
            errors.append(error)

    threads = [threading.Thread(target=bump) for _ in range(6)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert not errors
    assert counter.read_text() == "90"


def test_waiting_for_the_lock_has_a_bound(host):
    release = threading.Event()
    held = threading.Event()

    def hold():
        with runtime.locked(5):
            held.set()
            release.wait(5)

    thread = threading.Thread(target=hold)
    thread.start()
    held.wait(5)
    try:
        with pytest.raises(TimeoutError):
            with runtime.locked(0.2):
                pass
    finally:
        release.set()
        thread.join()


def test_concurrent_wan_and_audit_events_leave_one_consistent_state(host):
    host.default_lease()
    errors = []

    def run(reason):
        try:
            for _ in range(4):
                runtime.reconcile_once(host.policy, reason)
        except BaseException as error:  # noqa: BLE001
            errors.append(error)

    threads = [
        threading.Thread(target=run, args=(reason,))
        for reason in ("BOUND6", None, "RENEW6", None)
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert not errors
    state = host.state()
    assert sorted(item.address for item in state.allocations) == [
        "2001:db8:1200:1::1/64",
        "2001:db8:1200:2::1/64",
        "2001:db8:1400:4::1/64",
    ]
    # Never installed twice, whichever interleaving won.
    assert len(host.kernel.calls_of("/usr/sbin/ip", "-6", "address", "add")) == 3


# --------------------------------------------------------------------------
# The reconciler daemon
# --------------------------------------------------------------------------


def test_the_daemon_reconciles_on_netlink_events_and_on_its_deadline(host, monkeypatch):
    passes = []
    monkeypatch.setattr(
        runtime,
        "reconcile_once",
        lambda policy, reason=None, **kwargs: (
            passes.append((time.monotonic(), kwargs)) or runtime.Outcome(True, 30)
        ),
    )
    wake, low_fd = socket.socketpair()
    monitor = socket.socket(fileno=fcntl.fcntl(low_fd, fcntl.F_DUPFD, 1024))
    low_fd.close()
    monitor.setblocking(False)
    timer = threading.Timer(0.1, lambda: wake.send(b"link change"))
    timer.start()
    started = time.monotonic()
    runtime.watch(host.policy, monitor=monitor, passes=2)
    timer.join()
    # The second pass ran because of the event, not the 30 s deadline.
    assert len(passes) == 2 and time.monotonic() - started < 5
    assert all(kwargs == {"supervise": True} for _, kwargs in passes)
    wake.close()
    monitor.close()


def test_the_daemon_stops_promptly_on_sigterm_even_when_idle(host, monkeypatch):
    """A flag-setting handler does not interrupt select(); a pipe must."""
    monkeypatch.setattr(
        runtime, "reconcile_once", lambda *a, **k: runtime.Outcome(True, 30)
    )
    wake, monitor = socket.socketpair()
    monitor.setblocking(False)
    handler = signal.getsignal(signal.SIGTERM)
    timer = threading.Timer(0.2, lambda: os.kill(os.getpid(), signal.SIGTERM))
    timer.start()
    started = time.monotonic()
    runtime.watch(host.policy, monitor=monitor)
    timer.join()
    assert time.monotonic() - started < 5  # not the 30 s audit interval
    assert signal.getsignal(signal.SIGTERM) == handler  # restored
    wake.close()
    monitor.close()


def test_the_daemon_without_netlink_also_stops_on_sigterm(host, monkeypatch):
    monkeypatch.setattr(
        runtime, "reconcile_once", lambda *a, **k: runtime.Outcome(True, 30)
    )
    monkeypatch.setattr(runtime, "_netlink", lambda: None)
    timer = threading.Timer(0.2, lambda: os.kill(os.getpid(), signal.SIGTERM))
    timer.start()
    started = time.monotonic()
    runtime.watch(host.policy)
    timer.join()
    assert time.monotonic() - started < 5


def test_the_daemon_backs_off_after_failures_and_unconverged_passes(host, monkeypatch):
    outcomes = iter(
        [
            OSError("a"),
            OSError("b"),
            runtime.Outcome(False, 30),
            runtime.Outcome(True, 30),
        ]
    )

    def reconcile(policy, reason=None, **kwargs):
        outcome = next(outcomes)
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    waits = []
    monkeypatch.setattr(runtime, "reconcile_once", reconcile)
    monkeypatch.setattr(
        runtime.selectors.DefaultSelector,
        "select",
        lambda self, timeout: waits.append(timeout) or [],
    )
    wake, monitor = socket.socketpair()
    runtime.watch(host.policy, monitor=monitor, passes=4)
    assert waits == [1.0, 2.0, 8]  # doubling while unconverged, bounded
    assert next(outcomes, None) is None
    wake.close()
    monitor.close()


def test_a_netlink_overflow_is_not_fatal():
    class Overflowing:
        def recv(self, size):
            raise OSError(errno.ENOBUFS, "No buffer space available")

    runtime._drain(Overflowing())


# --------------------------------------------------------------------------
# Further robustness found by independent review
# --------------------------------------------------------------------------


def test_a_stop_with_no_state_and_an_old_lease_does_not_poll_forever(host):
    wired(host)
    (host.run / "state.json").unlink()
    old = time.time() - time.clock_gettime(time.CLOCK_BOOTTIME) - 60
    os.utime(host.policy.lease_file, (old, old))  # the lease of an earlier boot
    host.event("STOPPED")
    for _ in range(2):
        outcome = host.audit()
    assert outcome.converged and not host.state().recheck_lease


def test_a_lease_file_dated_in_the_future_is_never_anchored_as_fresh(host):
    """A backwards clock step would otherwise extend the lease beyond the grant."""
    host.default_lease()
    future = time.time() + 5000
    os.utime(host.policy.lease_file, (future, future))
    host.event("BOUND6")
    state = host.state()
    assert state.lease is None
    assert any("dated in the future" in note for note in state.notes)
    assert host.kernel.installed("eth1") == []
    os.utime(host.policy.lease_file, None)  # the clock is sane again
    host.event("RENEW6")
    assert host.kernel.installed("eth1") == ["2001:db8:1200:1::1/64"]


def test_a_policy_missing_a_key_is_a_value_error_everywhere():
    text = json.dumps({"version": 1, "managed": runtime.MARKER})
    with pytest.raises(ValueError, match="malformed"):
        runtime.Policy.from_json(text)


# --------------------------------------------------------------------------
# L6: DHCPv6 identity
# --------------------------------------------------------------------------


@pytest.fixture
def identity(monkeypatch, tmp_path):
    address = "aa:bb:cc:dd:ee:ff"
    wan = tmp_path / "sys" / "enp1s0"
    wan.mkdir(parents=True)
    (wan / "address").write_text(address + "\n")
    (wan / "type").write_text("1")
    (wan / "uevent").write_text("INTERFACE=enp1s0\n")
    machine_id = tmp_path / "machine-id"
    machine_id.write_text("484f1a8bbeea4a01afb22d75df59366d\n")
    monkeypatch.setattr(runtime, "SYS_NET", tmp_path / "sys")
    monkeypatch.setattr(runtime, "MACHINE_ID", machine_id)
    monkeypatch.setattr(runtime, "STATE_ROOT", tmp_path / "var")
    (tmp_path / "var").mkdir()
    monkeypatch.setattr(runtime.time, "time", lambda: 946684900)
    return wan, address


def policy_with(duid, raw=None):
    return runtime.Policy("wan", "enp1s0", duid, raw, True, "0" * 20, (), ())


def test_duid_ll_follows_the_wan_mac_and_uuid_follows_the_machine_id(identity):
    wan, address = identity
    assert runtime.ethernet_wan("enp1s0") == wan
    assert runtime.client_duid(policy_with("ll")) == f"00:03:00:01:{address}"
    first = runtime.client_duid(policy_with("auto"))
    assert first.startswith("00:04:") and len(first.split(":")) == 18
    assert runtime.client_duid(policy_with("uuid")) == first
    (wan / "address").write_text("aa:bb:cc:dd:ee:00\n")  # a replaced NIC
    assert runtime.client_duid(policy_with("ll")) == "00:03:00:01:aa:bb:cc:dd:ee:00"
    assert runtime.client_duid(policy_with("uuid")) == first  # survives it


def test_duid_llt_keeps_its_timestamp_for_the_hardware_not_the_scope(
    identity, monkeypatch, tmp_path
):
    _, address = identity
    policy = policy_with("llt")
    assert runtime.client_duid(policy) == f"00:01:00:01:00:00:00:64:{address}"
    monkeypatch.setattr(runtime.time, "time", lambda: 946685000)
    assert runtime.client_duid(policy) == f"00:01:00:01:00:00:00:64:{address}"
    # A different configuration scope still yields the same identity.
    other = runtime.Policy("wan", "enp1s0", "llt", None, True, "1" * 20, (), ())
    assert runtime.client_duid(other) == runtime.client_duid(policy)
    assert (tmp_path / "var" / "duid-llt-aabbccddeeff").exists()


def test_duid_raw_is_used_verbatim(identity):
    raw = "00:03:00:01:11:22:33:44:55:66"
    assert runtime.client_duid(policy_with("raw", raw)) == raw


def test_a_machine_id_that_is_not_stable_is_refused(identity, tmp_path):
    (tmp_path / "machine-id").write_text("0" * 32 + "\n")
    with pytest.raises(ValueError, match="machine-id"):
        runtime.client_duid(policy_with("uuid"))


def test_wireless_wan_is_refused(identity):
    wan, _ = identity
    (wan / "uevent").write_text("DEVTYPE=wlan\n")
    with pytest.raises(ValueError, match="wired Ethernet"):
        runtime.ethernet_wan("enp1s0")


def test_stored_leases_follow_the_identity_that_obtained_them(identity):
    policy = policy_with("ll")
    policy.lease_dir.mkdir(parents=True)
    lease = policy.lease_dir / "enp1s0.lease6"
    lease.write_bytes(b"obtained under another DUID")
    runtime.bind_leases_to_identity(policy, "00:03:00:01:aa")
    assert not lease.exists()  # first start under this identity: nothing to trust
    lease.write_bytes(b"lease")
    runtime.bind_leases_to_identity(policy, "00:03:00:01:aa")
    assert lease.exists()  # same identity: dhcpcd rebinds it
    runtime.bind_leases_to_identity(policy, "00:03:00:01:bb")
    assert not lease.exists()  # replaced NIC: never rebind a foreign lease
    assert (policy.lease_dir / "kavernis-duid").read_text() == "00:03:00:01:bb\n"


def test_identity_change_only_removes_lease_files(identity):
    policy = policy_with("ll")
    policy.lease_dir.mkdir(parents=True)
    (policy.lease_dir / "enp1s0.lease6").write_bytes(b"x")
    keep = policy.lease_dir / "unrelated.conf"
    keep.write_text("keep")
    runtime.bind_leases_to_identity(policy, "00:03:00:01:aa")
    assert keep.exists()


def test_native_backend_names_match_the_runtime_contract():
    assert native.RA_SERVICE == runtime.RA_UNIT
    assert native.PREFIX == "dhcpv6-pd/"
