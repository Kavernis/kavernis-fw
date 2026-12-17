"""Wire-level IPv6 RA on the safety-gated, disposable Debian 13 guest."""

import subprocess
from pathlib import Path

import pytest
import yaml
from kavernis.backends.dhcpv6_pd import (
    RA_SERVICE,
    RECONCILER_SERVICE,
    SERVICE,
    PrefixDelegationError,
)
from kavernis.core.network import load_network
from kavernis.core.network_risk import NetworkRiskAcknowledgementRequired
from pd_topology import (
    CLIENT,
    ISP,
    WAN,
    addresses,
    advertised,
    backend,
    bound,
    collect,
    lease,
    main_pid,
    ns,
    run,
    start_capture,
    subnet,
    unit_state,
    wait_for,
    write_interfaces,
)
from test_pd_vm import pd_vm as pd_vm

pytestmark = pytest.mark.parametrize("pd_vm", ["/etc/systemd/network"], indirect=True)
FORWARDING = Path("/proc/sys/net/ipv6/conf/all/forwarding")
ULA = "fd12:3456:789a:10::/64"
GLOBAL = "2001:db8:20::/64"
ON_LINK_HOST = "fd12:3456:789a:15::1/128"
RA_CONFIG = Path("/run/kavernis-pd/radvd.conf")


def static_lan(prefix=ULA, policy=True):
    return {
        "id": "lan-10",
        "name": "LAN 10",
        "device": "pd-lan-10",
        "ipv6": {
            "mode": "static",
            "addresses": [prefix.replace("::/", "::1/")],
            "router_advertisements": policy,
        },
    }


def write_lans(state, *interfaces):
    state.paths.interfaces_path.write_text(
        yaml.safe_dump({"version": 2, "interfaces": list(interfaces)})
    )


def capture():
    return collect(start_capture("vlan10", 6))


def ra_status(state):
    return state.status(load_network(state.paths).files).advertisements[0]


def ready(state, *, prefix=ULA):
    def observed():
        return any(
            item.interface == "lan-10"
            and item.service == "active"
            and any(p.network == prefix and p.supplied for p in item.prefixes)
            for item in state.status(load_network(state.paths).files).advertisements
        )

    wait_for(observed)


def test_static_only_wire_slaac_dns_and_no_default(pd_vm):
    state = pd_vm
    FORWARDING.write_text("0")
    policy = {
        "prefixes": [
            {
                "prefix": ULA,
                "autonomous": True,
                "on_link": False,
                "preferred_lifetime": 1800,
                "valid_lifetime": 7200,
            },
            {"prefix": ON_LINK_HOST, "autonomous": False},
        ],
        "dns": {
            "servers": ["fd12:3456:789a:10::53"],
            "search_domains": ["lan.example"],
        },
    }
    lan = static_lan(policy=policy)
    lan["ipv6"]["addresses"].append(ON_LINK_HOST)
    write_lans(state, lan)
    with pytest.raises(NetworkRiskAcknowledgementRequired):
        state.apply()
    assert not backend().installed()
    state.apply(confirmed=True)
    ready(state)
    assert FORWARDING.read_text().strip() == "0"
    assert unit_state(SERVICE) in {"inactive", "unknown"}
    assert (
        run("systemctl", "is-enabled", RECONCILER_SERVICE).stdout.strip() == "enabled"
    )
    lan = (state.paths.networkd_path / "10-kavernis-pd-lan-10.network").read_text()
    assert "IPv6SendRA=no" in lan and "IPv6Forwarding=" not in lan
    ras = capture()
    assert ras and {ra["router_lifetime"] for ra in ras} == {0}
    pio = [pio for ra in ras for pio in ra["prefixes"] if pio["prefix"] == ULA]
    assert pio and all(p["autonomous"] and not p["on_link"] for p in pio)
    assert advertised(ras, ULA) == [(7200, 1800)] * len(pio)
    host_pio = [
        pio for ra in ras for pio in ra["prefixes"] if pio["prefix"] == ON_LINK_HOST
    ]
    assert host_pio and all(p["on_link"] and not p["autonomous"] for p in host_pio)
    assert any(
        {"server": "fd12:3456:789a:10::53", "lifetime": 1800} in ra["rdnss"]
        for ra in ras
    )
    assert any({"domain": "lan.example", "lifetime": 1800} in ra["dnssl"] for ra in ras)
    wait_for(
        lambda: any(
            ip.startswith("fd12:3456:789a:10:") for ip in addresses("vlan10", CLIENT)
        )
    )
    assert not ns(CLIENT, "ip", "-6", "route", "show", "default").stdout.strip()


def test_static_auto_default_forwarding_route_loss_and_daemon_recovery(pd_vm):
    state = pd_vm
    wan = {
        "id": "wan",
        "name": "WAN",
        "device": "pd-wan",
        "ipv6": {"mode": "static", "addresses": ["2001:db8:ffff::2/64"]},
    }
    write_lans(state, wan, static_lan(policy={"router_lifetime": "auto"}))
    FORWARDING.write_text("0")
    with pytest.raises(
        PrefixDelegationError, match="requires net.ipv6.conf.all.forwarding=1"
    ):
        state.apply(confirmed=True)
    assert not backend().installed()
    FORWARDING.write_text("1")
    state.apply(confirmed=True)
    ready(state)
    assert ra_status(state).router_lifetime == 0
    gateway = wait_for(
        lambda: next(
            (
                address
                for address in addresses("isp", ISP)
                if address.startswith("fe80:")
            ),
            None,
        )
    )
    run("ip", "-6", "route", "add", "default", "via", gateway, "dev", WAN)
    wait_for(lambda: ra_status(state).router_lifetime == 1800)
    assert any(ra["router_lifetime"] == 1800 for ra in capture())
    ns(ISP, "ip", "link", "set", "isp", "down")
    wait_for(lambda: ra_status(state).router_lifetime == 0)
    assert advertised(capture(), ULA)
    old_pid = main_pid(RA_SERVICE)
    run("systemctl", "kill", "--kill-whom=main", "--signal=KILL", RA_SERVICE)
    wait_for(lambda: main_pid(RA_SERVICE) not in {"0", old_pid})
    ready(state)
    assert advertised(capture(), ULA)


def test_mixed_ra_rotation_carrier_loss_and_transitions(pd_vm):
    state = pd_vm
    write_lans(state, static_lan())
    state.apply(confirmed=True)
    ready(state)
    write_interfaces(
        state,
        [
            {
                "iaid": 0,
                "requested_prefix_length": 64,
                "subnets": [subnet(10, 0)],
            }
        ],
    )
    document = yaml.safe_load(state.paths.interfaces_path.read_text())
    document["interfaces"][1]["ipv6"]["addresses"] = ["fd12:3456:789a:10::1/64"]
    lease(state, {"0": [GLOBAL], "lifetime": 180})
    write_lans(state, *document["interfaces"])
    radvd = main_pid(RA_SERVICE)
    state.apply(confirmed=True)
    bound(state)
    assert main_pid(RA_SERVICE) == radvd
    ready(state, prefix=GLOBAL)
    ras = capture()
    assert any(len(ra["prefixes"]) == 2 for ra in ras)
    assert advertised(ras, GLOBAL)
    static_lifetimes = advertised(ras, ULA)
    assert static_lifetimes and set(static_lifetimes) == {(7200, 3600)}
    ns(ISP, "ip", "link", "set", "isp", "down")
    wait_for(
        lambda: (
            state.status(load_network(state.paths).files)
            .advertisements[0]
            .router_lifetime
            == 0
        )
    )
    assert advertised(capture(), ULA)
    replacement = "2001:db8:30::/64"
    lease(state, {"0": [replacement], "lifetime": 180})
    ns(ISP, "ip", "link", "set", "isp", "up")
    ready(state, prefix=replacement)
    ras = capture()
    assert advertised(ras, ULA) and advertised(ras, replacement)
    assert (0, 0) in advertised(ras, GLOBAL)
    write_lans(state, static_lan())
    state.apply(confirmed=True)
    ready(state)
    assert unit_state(SERVICE) in {"inactive", "unknown"}
    assert main_pid(RA_SERVICE) == radvd
    ras = capture()
    assert advertised(ras, ULA)
    assert (0, 0) in advertised(ras, replacement)


def test_static_prefix_withdrawal_failed_reload_and_rollback(pd_vm, monkeypatch):
    state = pd_vm
    write_lans(state, static_lan())
    state.apply(confirmed=True)
    ready(state)
    old_revision = state.status(load_network(state.paths).files).applied_revision
    old_artifacts = backend().installed()
    write_lans(state, static_lan(GLOBAL))
    real_event = state.services._event

    def fail_verification(action):
        if action == "verify-ra":
            monkeypatch.setattr(state.services, "_event", real_event)
            raise PrefixDelegationError("injected radvd activation failure")
        real_event(action)

    monkeypatch.setattr(state.services, "_event", fail_verification)
    with pytest.raises(
        PrefixDelegationError, match="injected radvd activation failure"
    ):
        state.apply(confirmed=True)
    assert backend().installed() == old_artifacts
    assert (
        state.status(load_network(state.paths).files).applied_revision == old_revision
    )
    ready(state)

    with monkeypatch.context() as injection:

        def fail_receipt(*args, **kwargs):
            raise RuntimeError("injected applied-state recording failure")

        injection.setattr(state.store, "record_successful_apply", fail_receipt)
        with pytest.raises(
            RuntimeError, match="injected applied-state recording failure"
        ):
            state.apply(confirmed=True)
    assert backend().installed() == old_artifacts
    assert (
        state.status(load_network(state.paths).files).applied_revision == old_revision
    )
    ready(state)
    state.apply(confirmed=True)
    ready(state, prefix=GLOBAL)
    ras = capture()
    assert (0, 0) in advertised(ras, ULA)
    assert advertised(ras, GLOBAL)
    state.rollback(old_revision, confirmed=True)
    ready(state)
    assert (0, 0) in advertised(capture(), GLOBAL)

    listener = start_capture("vlan10", 8)
    write_lans(state, static_lan(policy=False))
    state.apply(confirmed=True)
    assert not backend().installed() and not RA_CONFIG.exists()
    assert unit_state(RA_SERVICE) != "active"
    # The final RA is best effort; radvd has to be listening before removal.
    assert (0, 0) in advertised(collect(listener), ULA)


def test_radvd_conflict_before_native_install(pd_vm, tmp_path):
    state = pd_vm
    config = tmp_path / "foreign.conf"
    config.write_text(
        "interface kv-not-present { IgnoreIfMissing on; AdvSendAdvert off; };\n"
    )
    process = subprocess.Popen(
        [
            "/usr/sbin/radvd",
            "-n",
            "-C",
            str(config),
            "-p",
            str(tmp_path / "foreign.pid"),
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    try:
        wait_for(
            lambda: (tmp_path / "foreign.pid").exists() or process.poll() is not None
        )
        assert process.poll() is None
        write_lans(state, static_lan())
        with pytest.raises(PrefixDelegationError, match="radvd process"):
            state.apply(confirmed=True)
        assert process.poll() is None
        assert not backend().installed()
    finally:
        process.terminate()
        process.communicate(timeout=10)
