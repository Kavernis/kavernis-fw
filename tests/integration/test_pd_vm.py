"""Wire-level DHCPv6-PD on a gated Debian VM with isolated veth peers.

The router runs real systemd-networkd, dhcpcd 10.1.0, radvd and the Kavernis
units. A guest-local simulated ISP answers DHCPv6 and sends Router
Advertisements; a client namespace behind VLANs receives the delegated
networks. These tests only run in the project's disposable Debian 13 VM
(see docs/debian13-integration-testing.md) and are skipped everywhere else.
"""

import json
import os
import shutil
import time
from contextlib import ExitStack
from pathlib import Path

import pytest
import yaml
from kavernis.backends import dhcpv6_pd, networkd, pd_runtime
from kavernis.backends.dhcpv6_pd import (
    RA_SERVICE,
    RECONCILER_SERVICE,
    SERVICE,
    PrefixDelegationBackend,
    PrefixDelegationError,
)
from kavernis.core.network import (
    NetworkStatePaths,
    NetworkStateService,
    NetworkStatusKind,
    load_network,
)
from kavernis.core.network_risk import NetworkRiskAcknowledgementRequired
from pd_topology import (
    CLIENT,
    ISP,
    STATE_DIRECTORIES,
    THREE_LANS,
    TRUNK,
    UNITS,
    WAN,
    addresses,
    advertised,
    apply_three_lans,
    backend,
    bound,
    build_topology,
    collect,
    journal,
    lease,
    main_pid,
    ns,
    owned,
    run,
    start_capture,
    status,
    stays,
    subnet,
    tentative,
    unit_state,
    wait_for,
    wire,
    write_interfaces,
)


@pytest.fixture
def pd_vm(tmp_path, request):
    marker = Path("/run/kavernis-disposable-networkd-test-vm")
    if os.environ.get("KAVERNIS_DISPOSABLE_NETWORKD_VM") != "1" or not marker.is_file():
        pytest.skip("requires explicitly designated disposable systemd-networkd VM")
    assert os.geteuid() == 0
    run("systemd-detect-virt", "--vm")
    for package in ("dhcpcd", "dhcpcd-base", "radvd", "dnsmasq-base"):
        assert (
            run("dpkg-query", "-W", "-f=${db:Status-Status}", package).stdout
            == "installed"
        )

    native = Path(getattr(request, "param", "/run/systemd/network"))
    services = backend()
    assert not networkd.installed_artifacts(native)
    assert not services.installed()
    assert not any(path.exists() for path in STATE_DIRECTORIES)
    assert not ({ISP, CLIENT} & set(run("ip", "netns", "list").stdout.split()))
    links = {item["ifname"] for item in json.loads(run("ip", "-j", "link").stdout)}
    assert not (links & {WAN, TRUNK, "kv-pd-lan10", "kv-pd-lan20", "kv-pd-lan30"})
    state = NetworkStateService(
        NetworkStatePaths(
            devices_path=tmp_path / "devices.yaml",
            interfaces_path=tmp_path / "interfaces.yaml",
            routing_path=tmp_path / "routing.yaml",
            history_path=tmp_path / "history",
            database_path=tmp_path / "state.db",
            networkd_path=native,
            lock_path=tmp_path / "network.lock",
        )
    )

    def cleanup_native():
        installed = services.installed()
        if installed:
            services.quiesce(installed)
            services.withdraw(installed)
            services.install({})
        for unit in ("dhcpcd.service", "radvd.service"):
            run("systemctl", "disable", unit, check=False)
        for artifact in native.glob("10-kavernis-pd-*"):
            artifact.unlink()
        for path in STATE_DIRECTORIES:
            shutil.rmtree(path, ignore_errors=True)
        run("networkctl", "reload")

    with ExitStack() as cleanup:
        build_topology(cleanup, tmp_path)
        cleanup.callback(cleanup_native)

        devices = [
            {"id": "pd-wan", "name": WAN, "type": "physical"},
            {"id": "pd-trunk", "name": TRUNK, "type": "physical"},
        ]
        for tag in (10, 20, 30):
            devices.append(
                {
                    "id": f"pd-lan-{tag}",
                    "name": f"kv-pd-lan{tag}",
                    "type": "vlan",
                    "vlan": {"parent": "pd-trunk", "tag": tag},
                }
            )
        state.paths.devices_path.write_text(
            yaml.safe_dump({"version": 2, "devices": devices})
        )
        state.control = tmp_path  # type: ignore[attr-defined]
        yield state


def dynamic_events_leave_state_alone(state):
    """Renewals never touch the desired YAML, Git history or applied receipts."""
    applied = state.store.get_domain_state("network")
    outcome = state.store.get_last_apply_outcome("network")
    revisions = state.history_revisions()
    files = dict(load_network(state.paths).files)

    def check():
        assert state.store.get_domain_state("network") == applied
        assert state.store.get_last_apply_outcome("network") == outcome
        assert state.history_revisions() == revisions
        assert dict(load_network(state.paths).files) == files

    return check


# --------------------------------------------------------------------------
# Acquisition, renewal, renumbering, expiry
# --------------------------------------------------------------------------


def test_single_64_pd_renew_renumber_and_expire(pd_vm, tmp_path):
    state = pd_vm
    lease(state, {"0": ["2001:db8:20::/64"]})
    state.paths.interfaces_path.write_text("version: 2\ninterfaces: []\n")
    state.apply(confirmed=True)
    before_pd = state.history_revisions()[0].identifier
    write_interfaces(
        state,
        [
            {
                "iaid": 0,
                "requested_prefix_length": 64,
                "subnets": [subnet(10, 0, suffix=0)],
            }
        ],
    )
    with pytest.raises(NetworkRiskAcknowledgementRequired):
        state.apply()
    assert not backend().installed()
    state.apply(confirmed=True)
    check = dynamic_events_leave_state_alone(state)

    network = "2001:db8:20:"
    wait_for(lambda: status(state) and status(state).state == "bound")
    wait_for(lambda: any(ip.startswith(network) for ip in addresses("vlan10", CLIENT)))
    # Prefix readiness and a default-router advertisement converge separately.
    wait_for(lambda: status(state).ra.startswith("configured and loaded"))
    ipv4 = wait_for(
        lambda: next((ip for ip in addresses(WAN) if ip.startswith("192.0.2.")), None)
    )
    assert ipv4.startswith("192.0.2.")
    wan_ll = next(ip for ip in addresses(WAN) if ip.startswith("fe80:"))
    ns(
        ISP,
        "ip",
        "-6",
        "route",
        "replace",
        "2001:db8:20::/64",
        "via",
        wan_ll,
        "dev",
        "isp",
    )
    wait_for(
        lambda: (
            ns(
                CLIENT,
                "ping",
                "-6",
                "-c",
                "1",
                "-W",
                "1",
                "2001:db8:ffff::1",
                check=False,
            ).returncode
            == 0
        )
    )
    wait_for(lambda: any(item["message"] == 5 for item in wire(state)))
    messages = wire(state)
    assert any(
        item["hints"] == {"0": [64]} for item in messages if item["message"] == 1
    )
    assert all(not item.get("ia_na") for item in messages)
    assert len({item["duid"] for item in messages}) == 1
    assert messages[0]["duid"].startswith("00:03:00:01:")
    check()

    # Renumbering: the old prefix is announced once, deprecated (RFC 7084 L-13).
    observed = start_capture("vlan10", 20)
    time.sleep(1)
    lease(
        state,
        {
            "0": ["2001:db8:21::/64"],
            "lifetime": 14,
            "alternate": True,
            "ignore": [5],
        },
    )
    wait_for(
        lambda: any(ip.startswith("2001:db8:21:") for ip in addresses("vlan10", CLIENT))
    )
    wait_for(lambda: not any(ip.startswith(network) for ip in addresses("kv-pd-lan10")))
    assert any(item["message"] == 6 for item in wire(state))
    ras = collect(observed)
    assert (0, 0) in advertised(ras, "2001:db8:20::/64")
    assert any(
        valid > 0 and preferred > 0
        for valid, preferred in advertised(ras, "2001:db8:21::/64")
    )
    check()

    # The server stops answering. dhcpcd logs expiry and unlinks the lease,
    # after which Kavernis is awaiting a prefix again. The expired status is
    # only observable while the expired lease file is still present.
    policy = pd_runtime.Policy.from_json(backend().path(dhcpv6_pd.POLICY).read_text())
    wait_for(policy.lease_file.is_file)
    expiry_window = run("date", "--utc", "--iso-8601=seconds").stdout.strip()
    lease(state, {})
    wait_for(
        lambda: f"{WAN}: DHCPv6 lease expired" in journal(SERVICE, since=expiry_window)
    )
    wait_for(lambda: not policy.lease_file.exists())
    wait_for(
        lambda: (
            not any(ip.startswith("2001:db8:21:") for ip in addresses("kv-pd-lan10"))
        )
    )
    current = wait_for(
        lambda: (report := status(state)).state == "awaiting prefix" and report
    )
    assert current.associations
    assert all(not ia.prefixes and not ia.allocations for ia in current.associations)
    check()
    state.rollback(before_pd, confirmed=True)
    assert status(state) is None
    assert not backend().installed()
    assert not owned(WAN)
    assert not Path("/run/kavernis-pd/state.json").exists()


def test_multiple_associations_prefixes_and_restart(pd_vm, tmp_path, monkeypatch):
    state = pd_vm
    write_interfaces(
        state,
        [
            {
                "iaid": 10,
                "requested_prefix_length": 56,
                "subnets": [subnet(10, 1), subnet(20, 2)],
            },
            {"iaid": 20, "requested_prefix_length": 60, "subnets": [subnet(30, 4)]},
        ],
        tags=(10, 20, 30),
        prefix_only=False,
    )
    lease(
        state,
        {
            "10": ["2001:db8:1200::/56", "2001:db8:1300::/56"],
            "address": "2001:db8:ffff::2",
        },
    )
    state.apply(confirmed=True)
    wait_for(lambda: status(state).state == "partially delegated")
    wait_for(
        lambda: {"2001:db8:1200:1::1", "2001:db8:1300:1::1"} <= addresses("kv-pd-lan10")
    )
    wait_for(
        lambda: {"2001:db8:1200:2::1", "2001:db8:1300:2::1"} <= addresses("kv-pd-lan20")
    )
    wait_for(lambda: "2001:db8:ffff::2" in addresses(WAN))
    assert any(item.get("ia_na") for item in wire(state))
    lease(
        state,
        {
            "10": ["2001:db8:1200::/56", "2001:db8:1300::/56"],
            "20": ["2001:db8:1400::/60"],
            "address": "2001:db8:ffff::2",
        },
    )
    wait_for(lambda: "2001:db8:1400:4::1" in addresses("kv-pd-lan30"))
    bound(state)
    check = dynamic_events_leave_state_alone(state)
    revisions = state.history_revisions()

    run("systemctl", "stop", SERVICE)
    # The client is stopped; its delegation is not withdrawn.
    assert status(state).state == "bound"
    assert any("not running" in note for note in status(state).notes)
    assert "2001:db8:1400:4::1" in addresses("kv-pd-lan30")
    run("systemctl", "start", SERVICE)
    bound(state)

    # A short WAN outage (carrier lost on the ISP side) retires nothing.
    ns(ISP, "ip", "link", "set", "isp", "down")
    assert stays(lambda: "2001:db8:1400:4::1" in addresses("kv-pd-lan30"), 8)
    assert {"2001:db8:1200:1::1", "2001:db8:1300:1::1"} <= addresses("kv-pd-lan10")
    ns(ISP, "ip", "link", "set", "isp", "up")
    bound(state)

    run("systemctl", "restart", "systemd-networkd")
    bound(state)
    assert state.history_revisions() == revisions
    check()
    assert run("systemctl", "is-enabled", SERVICE).stdout.strip() == "enabled"

    applied = state.store.get_domain_state("network")
    services = backend()
    previous_files = services.installed()
    changed = yaml.safe_load(state.paths.interfaces_path.read_text())
    changed["interfaces"][0]["ipv6"]["delegations"][0]["requested_prefix_length"] = 55
    state.paths.interfaces_path.write_text(yaml.safe_dump(changed))

    def fail_recording(*args, **kwargs):
        assert services.installed() != previous_files
        run("systemctl", "is-active", SERVICE)
        raise RuntimeError("injected applied-state recording failure")

    with monkeypatch.context() as patch:
        patch.setattr(state.store, "record_successful_apply", fail_recording)
        with pytest.raises(
            RuntimeError, match="injected applied-state recording failure"
        ):
            state.apply(confirmed=True)
    assert services.installed() == previous_files
    assert state.store.get_domain_state("network") == applied
    wait_for(lambda: status(state).state == "bound")


# --------------------------------------------------------------------------
# Interruptions: the delegation is not withdrawn
# --------------------------------------------------------------------------


def test_dhcpcd_sigkill_keeps_addresses_radvd_and_the_lease(pd_vm):
    state = pd_vm
    lease(state, THREE_LANS)
    apply_three_lans(state)
    bound(state)
    check = dynamic_events_leave_state_alone(state)
    owned_before = {name: owned(name) for name in ("kv-pd-lan10", "kv-pd-lan30")}
    pids = {unit: main_pid(unit) for unit in (RECONCILER_SERVICE, RA_SERVICE)}
    since = time.strftime("%Y-%m-%d %H:%M:%S")
    marker = len(wire(state))

    run("systemctl", "kill", "--kill-whom=main", "--signal=KILL", SERVICE)

    # No hook runs for a SIGKILL. Nothing may be withdrawn while it is down.
    assert stays(
        lambda: all(owned(name) == owned_before[name] for name in owned_before), 2
    )
    wait_for(lambda: unit_state(SERVICE) == "active")
    bound(state)
    assert {unit: main_pid(unit) for unit in pids} == pids  # radvd was never restarted
    assert {name: owned(name) for name in owned_before} == owned_before
    # dhcpcd came back and rebound the stored lease under the same identity.
    wait_for(lambda: any(item["message"] == 6 for item in wire(state)[marker:]))
    assert len({item["duid"] for item in wire(state)}) == 1
    assert "Traceback" not in journal(*UNITS, since=since)
    check()


def test_radvd_restart_restores_its_configuration_and_leaves_addresses_alone(pd_vm):
    state = pd_vm
    lease(state, THREE_LANS)
    apply_three_lans(state)
    bound(state)
    owned_before = owned("kv-pd-lan10")
    observed = start_capture("vlan10", 25)
    time.sleep(1)
    run("systemctl", "restart", RA_SERVICE)
    wait_for(lambda: unit_state(RA_SERVICE) == "active")
    bound(state)
    assert owned("kv-pd-lan10") == owned_before
    ras = collect(observed)
    # radvd's own shutdown deprecates what it served (the documented price of a
    # restart); it then announces the prefixes again, with the time left.
    after = advertised(ras, "2001:db8:1200:1::/64")
    assert any(valid > 0 and preferred > 0 for valid, preferred in after)
    assert status(state).ra.startswith("configured and loaded")


def test_a_lan_flap_does_not_disturb_the_other_lans(pd_vm):
    state = pd_vm
    lease(state, {**THREE_LANS, "renew_after": 180})
    apply_three_lans(state)
    bound(state)
    pids = main_pid(RA_SERVICE)
    other = {name: owned(name) for name in ("kv-pd-lan20", "kv-pd-lan30")}
    observed = start_capture("vlan20", 25)
    time.sleep(1)

    run("ip", "link", "set", "kv-pd-lan10", "down")
    time.sleep(2)
    assert {name: owned(name) for name in other} == other
    run("ip", "link", "set", "kv-pd-lan10", "up")

    # The flapped LAN is addressed again without waiting for a renewal.
    wait_for(lambda: "2001:db8:1200:1::1" in addresses("kv-pd-lan10"), 30)
    bound(state)
    assert main_pid(RA_SERVICE) == pids
    assert {name: owned(name) for name in other} == other
    ras = collect(observed)
    # The other LAN never saw its prefix deprecated.
    observed_prefix = advertised(ras, "2001:db8:1200:2::/64")
    assert observed_prefix and all(preferred > 0 for _, preferred in observed_prefix)


def test_a_lan_link_that_appears_late_is_addressed_when_it_does(pd_vm):
    state = pd_vm
    lease(state, {**THREE_LANS, "renew_after": 180})
    apply_three_lans(state)
    bound(state)
    run("ip", "link", "delete", "kv-pd-lan30")
    time.sleep(3)
    assert status(state).state != "bound"  # reported, not hidden
    # networkd creates the stacked VLAN again when its parent is configured.
    run("networkctl", "reload")
    run("networkctl", "reconfigure", TRUNK)
    wait_for(lambda: "2001:db8:1400:4::1" in addresses("kv-pd-lan30"), 60)
    bound(state)


def test_duplicate_address_detection_delay_is_waited_out_automatically(pd_vm):
    state = pd_vm
    apply_three_lans(state)
    for name in ("kv-pd-lan10", "kv-pd-lan20", "kv-pd-lan30"):
        wait_for(lambda name=name: Path(f"/proc/sys/net/ipv6/conf/{name}").exists())
        Path(f"/proc/sys/net/ipv6/conf/{name}/dad_transmits").write_text("3")
        Path(f"/proc/sys/net/ipv6/neigh/{name}/retrans_time_ms").write_text("1500")
    observed = start_capture("vlan10", 30)
    time.sleep(1)
    lease(state, {**THREE_LANS, "renew_after": 180})
    wait_for(lambda: tentative("kv-pd-lan10"), 30)
    assert status(state).state != "bound"
    # No renewal is due for minutes: the reconciler finishes by itself.
    bound(state)
    assert "2001:db8:1200:1::1" in addresses("kv-pd-lan10")
    ras = collect(observed)
    assert advertised(ras, "2001:db8:1200:1::/64")  # announced once DAD was over


# --------------------------------------------------------------------------
# Runtime state and concurrency
# --------------------------------------------------------------------------


def test_loss_and_corruption_of_the_runtime_state_converge_by_themselves(pd_vm):
    state = pd_vm
    lease(state, {**THREE_LANS, "renew_after": 180})
    apply_three_lans(state)
    bound(state)
    owned_before = {name: owned(name) for name in ("kv-pd-lan10", "kv-pd-lan30")}
    pid = main_pid(RA_SERVICE)
    path = Path("/run/kavernis-pd/state.json")

    with pd_runtime.locked():
        path.unlink()
    wait_for(lambda: any("recovered" in note for note in status(state).notes), 45)
    bound(state)

    with pd_runtime.locked():
        path.write_text('{"version": 2, "gen')
    wait_for(lambda: Path("/run/kavernis-pd/state.json.corrupt").exists(), 45)
    wait_for(lambda: path.exists() and json.loads(path.read_text())["version"] == 2)
    bound(state)
    assert {name: owned(name) for name in owned_before} == owned_before
    assert main_pid(RA_SERVICE) == pid  # radvd never noticed


def test_concurrent_wan_lan_and_service_events_leave_one_consistent_state(pd_vm):
    state = pd_vm
    lease(state, THREE_LANS)
    apply_three_lans(state)
    bound(state)
    since = time.strftime("%Y-%m-%d %H:%M:%S")
    for round_number in range(3):
        lease(
            state,
            {
                **THREE_LANS,
                "10": [f"2001:db8:12{round_number}0::/56"],
                "lifetime": 600 + round_number,
            },
        )
        run("systemctl", "kill", "--kill-whom=main", "--signal=HUP", RA_SERVICE)
        run("ip", "link", "set", "kv-pd-lan20", "down")
        run("ip", "link", "set", "kv-pd-lan20", "up")
        run("systemctl", "reload", RA_SERVICE, check=False)
    bound(state)
    wait_for(lambda: "2001:db8:1220:1::1" in addresses("kv-pd-lan10"), 60)
    for name in ("kv-pd-lan10", "kv-pd-lan20", "kv-pd-lan30"):
        listed = json.loads(
            run("ip", "-j", "-6", "address", "show", "dev", name).stdout
        )
        globals_ = [
            item["local"]
            for item in listed[0]["addr_info"]
            if item.get("scope") == "global"
        ]
        assert len(globals_) == len(set(globals_))
    assert "Traceback" not in journal(*UNITS, since=since)


# --------------------------------------------------------------------------
# Server replies the client cannot fully use
# --------------------------------------------------------------------------


def test_an_invalid_prefix_does_not_disturb_the_valid_ones(pd_vm):
    state = pd_vm
    lease(
        state,
        {
            **THREE_LANS,
            "invalid": {"10": ["2001:db8:1700::/56"]},
            "garbage": {"10": "00ff0003414141"},
        },
    )
    apply_three_lans(state)
    bound(state)
    assert "2001:db8:1200:1::1" in addresses("kv-pd-lan10")
    assert not any(ip.startswith("2001:db8:1700") for ip in addresses("kv-pd-lan10"))
    association = next(item for item in status(state).associations if item.iaid == 10)
    assert association.state == "bound"
    assert any(issue.startswith("protocol:") for issue in association.issues)


def test_prefix_exclude_keeps_the_excluded_subnet_unused(pd_vm):
    state = pd_vm
    lease(
        state,
        {
            "10": ["2001:db8:1200::/56"],
            "20": ["2001:db8:1400::/60"],
            "lifetime": 600,
            "exclude": {"10": ["2001:db8:1200:1::/64"]},
        },
    )
    apply_three_lans(state)
    wait_for(lambda: "2001:db8:1200:2::1" in addresses("kv-pd-lan20"))
    wait_for(lambda: "2001:db8:1400:4::1" in addresses("kv-pd-lan30"))
    assert not any(ip.startswith("2001:db8:1200:1:") for ip in addresses("kv-pd-lan10"))
    association = next(item for item in status(state).associations if item.iaid == 10)
    assert association.state == "partially delegated"
    assert any("excluded by the server" in issue for issue in association.issues)


def test_a_refused_association_is_reported_and_the_others_work(pd_vm):
    state = pd_vm
    lease(state, {**THREE_LANS, "status": {"20": 6}})
    apply_three_lans(state)
    wait_for(lambda: "2001:db8:1200:1::1" in addresses("kv-pd-lan10"))
    refused = wait_for(
        lambda: next(
            (
                item
                for item in (status(state).associations if status(state) else ())
                if item.iaid == 20 and item.state == "server declined delegation"
            ),
            None,
        )
    )
    assert "DHCPv6 status code 6" in refused.issues
    assert not owned("kv-pd-lan30")


# --------------------------------------------------------------------------
# DHCPv6 identity
# --------------------------------------------------------------------------


def wan_mac():
    return Path(f"/sys/class/net/{WAN}/address").read_text().strip()


@pytest.mark.parametrize(
    "duid, expected, exact",
    [
        ({"type": "ll"}, lambda: "00:03:00:01:" + wan_mac(), True),
        ({"type": "llt"}, lambda: "00:01:00:01:", False),
        ({"type": "auto"}, lambda: "00:04:", False),
        ({"type": "uuid"}, lambda: "00:04:", False),
        (
            {"type": "raw", "value": "00:03:00:01:02:aa:bb:cc:dd:ee"},
            lambda: "00:03:00:01:02:aa:bb:cc:dd:ee",
            True,
        ),
    ],
    ids=["ll", "llt", "auto", "uuid", "raw"],
)
def test_the_duid_on_the_wire_follows_the_configured_type(pd_vm, duid, expected, exact):
    state = pd_vm
    lease(state, {"0": ["2001:db8:30::/64"], "lifetime": 600})
    write_interfaces(
        state,
        [{"iaid": 0, "requested_prefix_length": 64, "subnets": [subnet(10, 0)]}],
        duid=duid,
    )
    state.apply(confirmed=True)
    wait_for(lambda: wire(state))
    first = wire(state)[0]["duid"]
    assert first == expected() if exact else first.startswith(expected())
    wait_for(lambda: status(state).state == "bound")
    # Verify a DHCPv6 request sent by the new client process.
    marker = len(wire(state))
    run("systemctl", "restart", SERVICE)
    wait_for(lambda: len(wire(state)) > marker)
    assert {item["duid"] for item in wire(state)[marker:]} == {first}


def test_a_replaced_wan_nic_changes_the_ll_duid_and_never_rebinds_the_old_lease(pd_vm):
    state = pd_vm
    lease(state, {"0": ["2001:db8:30::/64"], "lifetime": 600})
    write_interfaces(
        state,
        [{"iaid": 0, "requested_prefix_length": 64, "subnets": [subnet(10, 0)]}],
    )
    state.apply(confirmed=True)
    wait_for(lambda: status(state) and status(state).state == "bound")
    old = wire(state)[0]["duid"]
    scope = next(Path("/var/lib/kavernis-pd").glob("leases-*"))
    assert (scope / f"{WAN}.lease6").exists()
    marker = len(wire(state))

    run("systemctl", "stop", SERVICE)
    run("ip", "link", "set", WAN, "address", "02:00:00:00:00:99")
    run("systemctl", "start", SERVICE)

    wait_for(lambda: len(wire(state)) > marker)
    new = {item["duid"] for item in wire(state)[marker:]}
    assert new == {"00:03:00:01:02:00:00:00:00:99"} and old not in new
    # The first message under the new identity is a Solicit, not a Rebind.
    assert wire(state)[marker]["message"] == 1
    assert (scope / "kavernis-duid").read_text().strip() == next(iter(new))


# --------------------------------------------------------------------------
# Services that would compete, lifecycle and cleanup
# --------------------------------------------------------------------------


@pytest.mark.parametrize("unit", ["dhcpcd.service", "radvd.service"])
def test_a_competing_service_enabled_for_the_next_boot_blocks_the_apply(pd_vm, unit):
    state = pd_vm
    lease(state, THREE_LANS)
    run("systemctl", "enable", unit)
    try:
        write_interfaces(
            state,
            [{"iaid": 0, "requested_prefix_length": 64, "subnets": [subnet(10, 0)]}],
        )
        with pytest.raises(PrefixDelegationError, match="would start at boot"):
            state.apply(confirmed=True)
        assert not backend().installed()
        assert run("systemctl", "is-enabled", unit).stdout.strip() == "enabled"
    finally:
        run("systemctl", "disable", unit, check=False)
    state.apply(confirmed=True)  # accepted once the administrator disabled it
    assert backend().installed()


def test_removing_the_configuration_withdraws_everything_it_owned(pd_vm):
    state = pd_vm
    lease(state, THREE_LANS)
    apply_three_lans(state)
    bound(state)
    scope = next(Path("/var/lib/kavernis-pd").glob("leases-*"))
    observed = start_capture("vlan10", 20)
    time.sleep(1)

    state.paths.interfaces_path.write_text("version: 2\ninterfaces: []\n")
    state.apply(confirmed=True)

    assert status(state) is None
    assert not backend().installed()
    assert not any(unit_state(unit) == "active" for unit in UNITS)
    for name in ("kv-pd-lan10", "kv-pd-lan20", "kv-pd-lan30"):
        assert not owned(name)
    assert not Path("/run/kavernis-pd/state.json").exists()
    # Nothing refers to the lease directory any more: it is collected.
    assert not scope.exists()
    # radvd said goodbye: the prefix was deprecated on the wire.
    ras = collect(observed)
    assert any(
        preferred == 0 for _, preferred in advertised(ras, "2001:db8:1200:1::/64")
    )


def test_a_generator_update_restarts_the_services_without_renumbering(
    pd_vm, monkeypatch
):
    state = pd_vm
    lease(state, THREE_LANS)
    apply_three_lans(state)
    bound(state)
    addresses_before = {name: owned(name) for name in ("kv-pd-lan10", "kv-pd-lan30")}
    revisions = state.history_revisions()
    current = dhcpv6_pd._event_source()
    monkeypatch.setattr(dhcpv6_pd, "_event_source", lambda: current + "# update\n")

    assert (
        state.status(load_network(state.paths).files).kind
        is NetworkStatusKind.RECONCILIATION_PENDING
    )
    with pytest.raises(NetworkRiskAcknowledgementRequired):
        state.apply()
    state.apply(confirmed=True)

    bound(state)
    assert Path("/etc/systemd/kavernis-pd/event").read_text().endswith("# update\n")
    assert {name: owned(name) for name in addresses_before} == addresses_before
    assert state.history_revisions() == revisions  # the YAML never changed
    assert (
        state.status(load_network(state.paths).files).kind is NetworkStatusKind.IN_SYNC
    )


def test_a_service_that_fails_to_start_puts_the_previous_services_back(
    pd_vm, monkeypatch
):
    state = pd_vm
    lease(state, THREE_LANS)
    apply_three_lans(state)
    bound(state)
    before = backend().installed()
    applied = state.store.get_domain_state("network")
    changed = yaml.safe_load(state.paths.interfaces_path.read_text())
    changed["interfaces"][0]["ipv6"]["delegations"][0]["requested_prefix_length"] = 52
    state.paths.interfaces_path.write_text(yaml.safe_dump(changed))

    activate = PrefixDelegationBackend.activate

    def fail_candidate(self, artifacts):
        if artifacts != before:
            assert self.installed() == artifacts
            raise PrefixDelegationError("injected client startup failure")
        activate(self, artifacts)

    with monkeypatch.context() as patch:
        patch.setattr(PrefixDelegationBackend, "activate", fail_candidate)
        with pytest.raises(PrefixDelegationError, match="injected"):
            state.apply(confirmed=True)
    assert backend().installed() == before
    assert state.store.get_domain_state("network") == applied
    wait_for(lambda: unit_state(SERVICE) == "active")
    wait_for(lambda: status(state).state in {"bound", "converging"})
