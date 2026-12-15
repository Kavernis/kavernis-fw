"""Strict PD intent, deterministic generation, and side-effect-free lease logic."""

import json
import struct
import subprocess
from dataclasses import replace
from ipaddress import IPv6Address, IPv6Interface

import pytest
import yaml
from kavernis.backends import dhcpv6_pd as native
from kavernis.backends import networkd
from kavernis.backends import pd_runtime as runtime
from kavernis.config.addressing import IPv6Config
from kavernis.config.prefix_delegation import DuidConfig
from kavernis.core.network import plan_network
from kavernis.core.network_risk import NetworkRiskAcknowledgementRequired
from network_helpers import desired, interface, physical, service, write_desired

DEVICES = [physical("wan-nic", "enp1s0"), physical("lan-nic", "eth1")]


def subnet(interface_id="lan", sla_id=0, suffix=1):
    return {"interface": interface_id, "sla_id": sla_id, "suffix": suffix}


def ia(iaid=0, hint=64, subnets=None):
    return {
        "iaid": iaid,
        "requested_prefix_length": hint,
        "subnets": subnets if subnets is not None else [subnet()],
    }


def interfaces(*associations, ra=True, downstream_mode="delegated", **wan_options):
    downstream = {"mode": downstream_mode}
    if downstream_mode == "delegated":
        downstream["router_advertisements"] = ra
    if downstream_mode == "static":
        downstream["addresses"] = ["2001:db8:20::1/64"]
    return [
        interface(
            "wan",
            "wan-nic",
            ipv4={"mode": "dhcp"},
            ipv6={
                "mode": "dhcp6",
                "delegations": associations or [ia()],
                **wan_options,
            },
        ),
        interface("lan", "lan-nic", ipv6=downstream),
    ]


def plan(*associations, **kwargs):
    return plan_network(desired(DEVICES, interfaces(*associations, **kwargs)))


@pytest.mark.parametrize("kind", ["auto", "ll", "llt", "uuid"])
def test_duid_type(kind):
    candidate = plan(duid={"type": kind})
    assert json.loads(candidate.pd[native.POLICY])["duid"] == kind


@pytest.mark.parametrize(
    "value",
    [
        "00030001ff",
        "00:00:aa",
        "00:03:00:01",
        "00:04:01:02",
        "00:03:00:01:gg",
        "00:05" + ":ff" * 129,
    ],
)
def test_bad_duids(value):
    with pytest.raises(ValueError):
        DuidConfig.model_validate({"type": "raw", "value": value})


def test_valid_raw_duid_and_configuration_scoping():
    raw = "00:03:00:01:aa:bb:cc:dd:ee:ff"
    candidate = plan(duid={"type": "raw", "value": raw}, prefix_only=False)
    assert json.loads(candidate.pd[native.POLICY])["raw_duid"] == raw
    config = candidate.pd[native.CONFIG]
    assert "allowinterfaces enp1s0 eth1\n" in config
    assert "ipv6only\nnoipv6rs\nnoup\nnoconfigure\nnodhcp6\nnogateway" in config
    assert "interface enp1s0\n  dhcp6\n  ia_na 0" in config
    assert "ia_pd 0/::/64 -" in config
    assert "ia_na" not in plan().pd[native.CONFIG]
    wan = candidate.files["10-kavernis-wan-nic.network"]
    lan = candidate.files["10-kavernis-lan-nic.network"]
    assert "DHCP=ipv4" in wan
    assert "[IPv6AcceptRA]\nDHCPv6Client=no" in wan
    assert "IPv6AcceptRA=no" in lan
    assert "IPv6SendRA=no" in lan and "Address=" not in lan
    assert native.RA_UNIT not in plan(ra=False).pd


@pytest.mark.parametrize(
    "options",
    [
        {"delegations": []},
        {"prefix_only": "yes"},
        {"router_advertisements": True},
        {"addresses": ["2001:db8::1/64"]},
        {"delegations": [ia(True)]},
        {"delegations": [ia(-1)]},
        {"delegations": [ia(2**32)]},
        {"delegations": [ia(0, 7)]},
        {"delegations": [ia(0, 65)]},
        {"delegations": [ia(0, 64, [subnet(sla_id=-1)])]},
        {"delegations": [ia(0, 64, [subnet(suffix=2**64)])]},
        {"delegations": [ia(0, 64, [{**subnet(), "prefix_length": 60}])]},
        {"delegations": [ia(0, 64, [{**subnet(), "prefix_length": 64.0}])]},
    ],
)
def test_invalid_ipv6_intent(options):
    with pytest.raises(ValueError):
        IPv6Config.model_validate({"mode": "dhcp6", "delegations": [ia()], **options})


@pytest.mark.parametrize(
    "associations, mode, message",
    [
        ([ia(0), ia(0)], "delegated", "duplicate IAID"),
        ([ia(None), ia(None)], "delegated", "specify IAIDs"),
        ([ia(0), ia(1)], "delegated", "multiple assignments"),
        ([ia(0, 64, [subnet(sla_id=1)])], "delegated", "cannot fit"),
        ([ia(0, 64, [subnet("wan")])], "delegated", "self-delegation"),
        ([ia(0, 64, [subnet("missing")])], "delegated", "unknown"),
        ([ia(0)], "static", "requires ipv6.mode delegated"),
    ],
)
def test_topology_validation(associations, mode, message):
    with pytest.raises(ValueError, match=message):
        plan(*associations, downstream_mode=mode)


def test_multiple_associations_and_stable_default_iaid():
    devices = [*DEVICES, physical("iot-nic", "eth2"), physical("lab-nic", "eth3")]
    first = ia(None, 56, [subnet(), subnet("iot", 1)])
    second = ia(20, None, [subnet("lab", 4)])
    extra = [
        interface("iot", "iot-nic", ipv6={"mode": "delegated"}),
        interface("lab", "lab-nic", ipv6={"mode": "delegated"}),
    ]
    one = plan_network(desired(devices, [*interfaces(first, second), *extra]))
    two = plan_network(desired(devices[::-1], [*extra, *interfaces(second, first)]))
    assert one.artifacts == two.artifacts
    assert "ia_pd 20 -" in one.pd[native.CONFIG]
    assert "/::/56 -" in one.pd[native.CONFIG]
    duplicate = ia(10, 56, [subnet(), subnet("iot")])
    with pytest.raises(ValueError, match="duplicate SLA ID"):
        plan_network(desired(devices, [*interfaces(duplicate, second), *extra]))


def option(code, contents):
    return struct.pack("!HH", code, len(contents)) + contents


def ia_prefix(prefix, valid=60, exclude=False):
    data = struct.pack("!IIB", 50, valid, 56) + IPv6Address(prefix).packed
    return option(26, data + (option(67, b"\x40\x00") if exclude else b""))


def pd_assignment(iaid, *prefixes, status=0):
    data = struct.pack("!III", iaid, 10, 20) + b"".join(prefixes)
    if status:
        data += option(13, struct.pack("!H", status))
    return option(25, data)


def reply(*associations):
    if not associations:
        associations = (
            pd_assignment(
                10, ia_prefix("2001:db8:1200::"), ia_prefix("2001:db8:1300::")
            ),
        )
    return bytes.fromhex("07000000") + b"".join(associations)


def link(ifindex=2):
    return {
        "ifindex": ifindex,
        "flags": ["LOWER_UP"],
        "addr_info": [
            {
                "local": "fe80::201",
                "scope": "link",
                "valid_life_time": 4294967295,
            }
        ],
    }


def allocation_policy():
    candidate = plan(ia(10, 56, [subnet(sla_id=5, suffix=0)]))
    return json.loads(candidate.pd[native.POLICY])


def test_assign_every_prefix_use_link_local_suffix_and_age():
    leases, addresses, refused = runtime.parse_lease(reply(), 100)
    assert not refused
    allocated, errors = runtime.allocate(
        allocation_policy(), leases, addresses, {"eth1": link()}, 120
    )
    assert not errors
    assert [item.address for item in allocated] == [
        "2001:db8:1200:5::201/64",
        "2001:db8:1300:5::201/64",
    ]
    assert [(item.preferred, item.valid) for item in allocated] == [(150, 160)] * 2
    assert (
        runtime.allocate(allocation_policy(), leases, [], {"eth1": link()}, 160)[0]
        == []
    )


def test_reject_actual_prefix_too_small_and_overlapping():
    leases, _, _ = runtime.parse_lease(reply(), 100)
    too_small = replace(leases[0], network="2001:db8:1200::/64")
    expected = allocation_policy()
    result, errors = runtime.allocate(expected, [too_small], [], {"eth1": link()}, 120)
    assert not result and "cannot fit" in errors[10][0]
    result, errors = runtime.allocate(
        expected, [leases[0], too_small, leases[1]], [], {"eth1": link()}, 120
    )
    assert len(result) == 1
    assert "overlapping" in errors[10][0]


def test_read_native_lease_preserves_distinct_iaids():
    data = reply(
        pd_assignment(10, ia_prefix("2001:db8:1200::"), ia_prefix("2001:db8:1300::")),
        pd_assignment(20, ia_prefix("2001:db8:1400::")),
        pd_assignment(30, status=6),
    )
    prefixes, addresses, refused = runtime.parse_lease(data, 100)
    assert [prefix.iaid for prefix in prefixes] == [10, 10, 20]
    assert not addresses
    assert refused == {30: 6}


def test_parse_malformed_and_unsupported_lease():
    with pytest.raises(ValueError, match="truncated DHCPv6 option"):
        runtime.parse_lease(reply()[:-3], 100)
    with pytest.raises(ValueError, match="invalid DHCPv6 preferred"):
        runtime.parse_lease(
            reply(pd_assignment(10, ia_prefix("2001:db8:1200::", valid=5))), 100
        )
    with pytest.raises(ValueError, match="Prefix Exclude"):
        runtime.parse_lease(
            reply(pd_assignment(10, ia_prefix("2001:db8:1200::", exclude=True))), 100
        )
    with pytest.raises(ValueError, match="duplicate identity association"):
        runtime.parse_lease(reply(pd_assignment(10), pd_assignment(10)), 100)


def test_radvd_lifetimes_and_deprecation(tmp_path, monkeypatch):
    monkeypatch.setattr(runtime, "RUNTIME", tmp_path)
    monkeypatch.setattr(runtime, "now", lambda: 130)
    policy = allocation_policy()
    current = runtime.Allocation(10, "eth1", "2001:db8:1300:5::201/64", 2, 150, 160)
    actual = link()
    address = IPv6Interface(current.address)
    actual["addr_info"].append(
        {
            "local": str(address.ip),
            "prefixlen": 64,
            "protocol": runtime.PROTOCOL,
        }
    )
    monkeypatch.setattr(runtime, "link_snapshot", lambda: {"eth1": actual})
    monkeypatch.setattr(
        runtime, "connected_subnets", lambda: {("eth1", str(address.network))}
    )
    monkeypatch.setattr(runtime, "command", lambda *args: "")
    state = {
        "version": 1,
        "allocations": [vars(current)],
    }
    (tmp_path / "state.json").write_text(json.dumps(state))
    runtime.ra_config(policy)
    config = (tmp_path / "radvd.conf").read_text()
    assert "AdvValidLifetime 30;" in config
    assert "AdvPreferredLifetime 20;" in config
    assert "DeprecatePrefix on;" in config
    assert "DecrementLifetimes on;" in config


def test_foreign_pd_config_is_never_replaced(tmp_path):
    backend = native.NativePrefixDelegation(tmp_path, 1)
    path = backend.path(native.CONFIG)
    path.parent.mkdir()
    path.write_text("foreign\n")
    with pytest.raises(native.PrefixDelegationError, match="foreign"):
        backend.replace({key: value.encode() for key, value in plan().pd.items()})
    assert path.read_text() == "foreign\n"


def test_activation_failure_keeps_applied_state_and_restores_artifacts(
    tmp_path, monkeypatch
):
    state = service(tmp_path)
    write_desired(state.paths.interfaces_path.parent)
    monkeypatch.setattr(
        networkd.NativeNetworkdOperations,
        "reload",
        lambda self, **kwargs: subprocess.CompletedProcess(["networkctl"], 0),
    )
    monkeypatch.setattr(native.NativePrefixDelegation, "preflight", lambda *args: None)
    monkeypatch.setattr(native.NativePrefixDelegation, "stop", lambda *args: None)
    monkeypatch.setattr(
        native.NativePrefixDelegation,
        "systemctl",
        lambda self, *args, **kwargs: subprocess.CompletedProcess(args, 0, stdout=""),
    )
    old = state.apply(confirmed=True)
    applied = state.store.get_domain_state("network")
    state.paths.devices_path.write_text(
        yaml.safe_dump({"version": 2, "devices": DEVICES})
    )
    state.paths.interfaces_path.write_text(
        yaml.safe_dump(
            {
                "version": 2,
                "interfaces": interfaces(),
            }
        )
    )
    backend = native.native_for(state.paths.networkd_path, 1)
    with pytest.raises(NetworkRiskAcknowledgementRequired):
        state.apply()
    assert not backend.installed()

    def fail(*args):
        assert backend.installed()
        raise native.PrefixDelegationError("injected client startup failure")

    monkeypatch.setattr(native.NativePrefixDelegation, "activate", fail)
    with pytest.raises(native.PrefixDelegationError, match="injected"):
        state.apply(confirmed=True)
    assert not backend.installed()
    assert state.store.get_domain_state("network") == applied
    for filename, contents in old.files.items():
        assert (state.paths.networkd_path / filename).read_text() == contents


def test_update_and_retire_addresses_only_owned_by_the_lease(tmp_path, monkeypatch):
    commands = []
    actual = link()
    first = runtime.Lease(10, "2001:db8:1200::/56", 150, 160)
    second = runtime.Lease(10, "2001:db8:1300::/56", 170, 180)
    policy = allocation_policy()
    policy["ra"] = []
    monkeypatch.setattr(runtime, "RUNTIME", tmp_path)
    monkeypatch.setattr(runtime, "link_snapshot", lambda: {"eth1": actual})
    monkeypatch.setattr(runtime, "now", lambda: 130)
    monkeypatch.setattr(runtime, "command", lambda *args: commands.append(args))
    state = {"prefixes": [vars(first)]}
    runtime.reconcile(policy, state)
    assert commands[-1][3:5] == ("add", "2001:db8:1200:5::201/64")
    actual["addr_info"].append(
        {
            "local": "2001:db8:1200:5::201",
            "prefixlen": 64,
            "scope": "global",
            "protocol": "0xc4",
            "valid_life_time": 30,
        }
    )
    state["prefixes"] = [vars(first)]
    runtime.reconcile(policy, state)
    assert commands[-1][3:5] == ("change", "2001:db8:1200:5::201/64")
    state["prefixes"] = [vars(second)]
    runtime.reconcile(policy, state)
    assert commands[-2][3:5] == ("del", "2001:db8:1200:5::201/64")
    assert commands[-1][3:5] == ("add", "2001:db8:1300:5::201/64")
    assert state["allocations"][0]["address"] == "2001:db8:1300:5::201/64"


def test_native_candidate_validation_rejects_modified_client_config():
    candidate = plan()
    candidate.pd[native.CONFIG] += "ipv6rs\n"
    with pytest.raises(ValueError, match="generated files disagree"):
        networkd.validate(candidate)


def test_native_duids_keep_stable_identity(tmp_path, monkeypatch):
    address = "aa:bb:cc:dd:ee:ff"
    wan = tmp_path / "enp1s0"
    wan.mkdir()
    (wan / "address").write_text(address + "\n")
    (wan / "type").write_text("1")
    (wan / "uevent").write_text("INTERFACE=enp1s0\n")
    machine_id = tmp_path / "machine-id"
    machine_id.write_text("484f1a8bbeea4a01afb22d75df59366d\n")
    monkeypatch.setattr(runtime, "SYS_NET", tmp_path)
    monkeypatch.setattr(runtime, "MACHINE_ID", machine_id)
    monkeypatch.setattr(runtime, "LEASES", tmp_path)
    monkeypatch.setattr(runtime.time, "time", lambda: 946684900)
    policy = {"duid": "ll", "device": wan.name}
    assert runtime.ethernet_wan(wan.name) == wan
    assert runtime.client_duid(policy) == f"00:03:00:01:{address}"
    policy["duid"] = "llt"
    assert runtime.client_duid(policy) == f"00:01:00:01:00:00:00:64:{address}"
    monkeypatch.setattr(runtime.time, "time", lambda: 946685000)
    assert runtime.client_duid(policy) == f"00:01:00:01:00:00:00:64:{address}"
    first = runtime.client_duid({**policy, "duid": "auto"})
    assert first.startswith("00:04:") and len(first.split(":")) == 18
    assert runtime.client_duid({**policy, "duid": "uuid"}) == first
    (wan / "uevent").write_text("DEVTYPE=wlan\n")
    with pytest.raises(ValueError, match="wired Ethernet"):
        runtime.ethernet_wan(wan.name)
