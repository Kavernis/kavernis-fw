"""Strict PD intent, deterministic generation, DHCPv6 parsing and allocation."""

import struct
from ipaddress import IPv6Network

import pytest
from kavernis.backends import dhcpv6_pd as native
from kavernis.backends import networkd
from kavernis.backends import pd_runtime as runtime
from kavernis.config.addressing import IPv6Config
from kavernis.config.prefix_delegation import DuidConfig
from kavernis.core.network import plan_network
from network_helpers import desired, interface, physical
from pd_fakes import FakeKernel, ia_prefix, option, pd_assignment, reply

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


def policy_of(candidate) -> runtime.Policy:
    return native.policy_of(candidate.services)


@pytest.mark.parametrize("kind", ["auto", "ll", "llt", "uuid"])
def test_duid_type(kind):
    assert policy_of(plan(duid={"type": kind})).duid == kind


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
    assert policy_of(candidate).raw_duid == raw
    config = candidate.services[native.CONFIG]
    # dhcpcd watches the WAN only: LAN links are followed through netlink.
    assert "allowinterfaces enp1s0\n" in config
    assert "ipv6only\nnoipv6rs\nnoup\nnoconfigure\nnodhcp6\nnogateway" in config
    assert "interface enp1s0\n  dhcp6\n  ia_na 0" in config
    assert "ia_pd 0/::/64 -" in config
    assert "ia_na" not in plan().services[native.CONFIG]
    wan = candidate.files["10-kavernis-wan-nic.network"]
    lan = candidate.files["10-kavernis-lan-nic.network"]
    assert "DHCP=ipv4" in wan
    assert "[IPv6AcceptRA]\nDHCPv6Client=no" in wan
    assert "IPv6AcceptRA=no" in lan
    assert "IPv6SendRA=no" in lan and "Address=" not in lan
    assert native.RA_UNIT not in plan(ra=False).services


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
    assert "ia_pd 20 -" in one.services[native.CONFIG]
    assert "/::/56 -" in one.services[native.CONFIG]
    duplicate = ia(10, 56, [subnet(), subnet("iot")])
    with pytest.raises(ValueError, match="duplicate SLA ID"):
        plan_network(desired(devices, [*interfaces(duplicate, second), *extra]))


def test_policy_round_trips_through_its_strict_contract():
    candidate = plan(ia(10, 56, [subnet(sla_id=5, suffix=0)]), prefix_only=False)
    policy = policy_of(candidate)
    assert runtime.Policy.from_json(policy.to_json()) == policy
    assert candidate.delegation is not None
    assert candidate.delegation.upstream == "wan"
    assert candidate.delegation.advertising_devices == ("eth1",)
    assert native.policy_for(candidate.delegation) == policy


@pytest.mark.parametrize(
    "edit",
    [
        lambda text: text.replace('"version": 1', '"version": 2'),
        lambda text: text.replace('"device": "enp1s0"', '"device": "../x"'),
        lambda text: text.replace('"iaid": 0', '"iaid": -1'),
        lambda text: text.replace('"prefix_only": true', '"prefix_only": "yes"'),
        lambda text: text.replace('"sla_id": 0', '"sla_id": 4294967296'),
        lambda text: text.replace("Managed by Kavernis DHCPv6-PD.", "other"),
        lambda text: text.replace('"raw_duid": null', '"raw_duid": "00:03:00"'),
    ],
)
def test_policy_contract_rejects_unexpected_values(edit):
    text = policy_of(plan()).to_json()
    with pytest.raises(ValueError):
        runtime.Policy.from_json(edit(text))


def test_native_candidate_validation_rejects_modified_client_config():
    candidate = plan()
    services = dict(candidate.services)
    services[native.CONFIG] += "ipv6rs\n"
    with pytest.raises(ValueError, match="generated files disagree"):
        native.validate(services)
    # networkd itself only knows its own files.
    networkd.validate(candidate.networkd)


def test_rendering_is_deterministic_and_never_contains_a_timestamp():
    assert plan().artifacts == plan().artifacts
    assert plan().services[native.UNIT] == plan().services[native.UNIT]


# --------------------------------------------------------------------------
# DHCPv6 Reply parsing (RFC 8415, RFC 6603)
# --------------------------------------------------------------------------


def test_rfc6603_prefix_exclude_example():
    delegated = IPv6Network("2001:db8:dead:bee0::/59")
    excluded = runtime.excluded_prefix(delegated, bytes([64, 0b01111000]))
    assert excluded == IPv6Network("2001:db8:dead:beef::/64")


@pytest.mark.parametrize(
    "option_bytes",
    [
        b"",
        b"\x40",
        bytes([56, 0]),  # not longer than the delegated prefix
        bytes([129, 0]),
        bytes([64, 0, 0]),  # subnet ID too long for the length
        bytes([62, 0b00000011]),  # nonzero padding bits
    ],
)
def test_malformed_prefix_exclude_is_rejected(option_bytes):
    with pytest.raises(ValueError):
        runtime.excluded_prefix(IPv6Network("2001:db8:1200::/56"), option_bytes)


def test_read_native_lease_preserves_distinct_iaids():
    parsed = runtime.parse_lease(
        reply(
            pd_assignment(
                10, ia_prefix("2001:db8:1200::"), ia_prefix("2001:db8:1300::")
            ),
            pd_assignment(20, ia_prefix("2001:db8:1400::")),
            pd_assignment(30, status=6),
        ),
        100,
    )
    assert [prefix.iaid for prefix in parsed.prefixes] == [10, 10, 20]
    assert not parsed.addresses
    assert parsed.refused == ((30, 6),)
    assert parsed.prefixes[0].preferred == 150 and parsed.prefixes[0].valid == 160


def test_a_message_that_cannot_be_framed_is_unusable():
    with pytest.raises(ValueError, match="truncated DHCPv6 option"):
        runtime.parse_lease(reply()[:-3], 100)
    with pytest.raises(ValueError, match="Reply header"):
        runtime.parse_lease(b"\x02\x00\x00\x00", 100)


def test_an_invalid_prefix_never_disturbs_independent_delegations():
    """RFC 8415 21.22 discards only the offending prefix."""
    parsed = runtime.parse_lease(
        reply(
            pd_assignment(
                10,
                ia_prefix("2001:db8:1200::", preferred=70, valid=60),  # preferred>valid
                ia_prefix("2001:db8:1300::"),
                ia_prefix("fe80::", length=64),  # unusable
                ia_prefix("2001:db8:1400::", length=56, status=2),
            ),
            pd_assignment(20, ia_prefix("2001:db8:1500::")),
        ),
        100,
    )
    assert [lease.network for lease in parsed.prefixes] == [
        "2001:db8:1300::/56",
        "2001:db8:1500::/56",
    ]
    errors = dict(parsed.errors)
    assert len(errors[10]) == 3
    assert any("preferred lifetime exceeds" in message for message in errors[10])
    assert 20 not in errors


def test_a_malformed_association_is_dropped_alone():
    broken = option(25, struct.pack("!III", 10, 0, 0) + option(26, b"\x00" * 5))
    truncated = option(25, struct.pack("!III", 30, 0, 0) + b"\x00\x1a\x00\xff")
    parsed = runtime.parse_lease(
        reply(broken, truncated, pd_assignment(20, ia_prefix("2001:db8:1500::"))), 100
    )
    assert [lease.iaid for lease in parsed.prefixes] == [20]
    errors = dict(parsed.errors)
    assert 10 in errors and 30 in errors


def test_duplicate_associations_are_dropped_not_guessed():
    parsed = runtime.parse_lease(
        reply(
            pd_assignment(10, ia_prefix("2001:db8:1200::")),
            pd_assignment(10, ia_prefix("2001:db8:1300::")),
            pd_assignment(20, ia_prefix("2001:db8:1500::")),
        ),
        100,
    )
    assert [lease.iaid for lease in parsed.prefixes] == [20]
    assert "duplicate" in dict(parsed.errors)[10][0]


def test_prefix_exclude_is_decoded_and_malformed_exclude_drops_that_prefix():
    parsed = runtime.parse_lease(
        reply(
            pd_assignment(
                10,
                ia_prefix("2001:db8:1200::", exclude=bytes([64, 0])),
                ia_prefix("2001:db8:1300::", exclude=bytes([40, 0])),
            )
        ),
        100,
    )
    assert [(lease.network, lease.excluded) for lease in parsed.prefixes] == [
        ("2001:db8:1200::/56", "2001:db8:1200::/64")
    ]
    assert "Prefix Exclude" in dict(parsed.errors)[10][0]


# --------------------------------------------------------------------------
# Allocation
# --------------------------------------------------------------------------


def snapshot(*leases, addresses=()):
    return runtime.LeaseSnapshot(1, tuple(leases), tuple(addresses))


def lease(network="2001:db8:1200::/56", iaid=10, preferred=150, valid=160, **extra):
    return runtime.Lease(iaid, network, preferred, valid, **extra)


def allocation_policy(sla_id=5, suffix=0, ra=True):
    candidate = plan(ia(10, 56, [subnet(sla_id=sla_id, suffix=suffix)]), ra=ra)
    return policy_of(candidate)


def links(**kwargs):
    kernel = FakeKernel()
    kernel.add_link("eth1", **kwargs)
    return kernel.snapshot()


def test_assign_every_prefix_use_link_local_suffix_and_lifetimes():
    leases = runtime.parse_lease(reply(), 100)
    result = runtime.allocate(
        allocation_policy(), snapshot(*leases.prefixes), links(), 120
    )
    assert not result.issues
    assert [item.address for item in result.allocations] == [
        "2001:db8:1200:5::201/64",
        "2001:db8:1300:5::201/64",
    ]
    assert [(item.preferred, item.valid) for item in result.allocations] == [
        (150, 160)
    ] * 2
    expired = runtime.allocate(
        allocation_policy(), snapshot(*leases.prefixes), links(), 160
    )
    assert expired.allocations == ()


def test_an_explicit_suffix_needs_no_link_local_address():
    """Allocation depends on the link-local address only when the suffix does."""
    policy = allocation_policy(suffix=1)
    result = runtime.allocate(policy, snapshot(lease()), links(link_local=False), 120)
    assert [item.address for item in result.allocations] == ["2001:db8:1200:5::1/64"]
    derived = allocation_policy(suffix=0)
    waiting = runtime.allocate(derived, snapshot(lease()), links(link_local=False), 120)
    assert waiting.allocations == ()
    assert waiting.pending == {(10, "eth1")}
    (issue,) = waiting.issues[10]
    assert issue.transient and "link-local" in issue.message


def test_carrier_is_not_required_to_build_an_allocation():
    down = links()
    down["eth1"]["flags"] = ["NO-CARRIER", "UP"]
    result = runtime.allocate(allocation_policy(), snapshot(lease()), down, 120)
    assert len(result.allocations) == 1


def test_an_absent_link_is_a_transient_issue_not_an_error():
    result = runtime.allocate(allocation_policy(), snapshot(lease()), {}, 120)
    assert result.allocations == ()
    assert result.pending == {(10, "eth1")}
    assert result.issues[10][0].transient


def test_reject_actual_prefix_too_small_and_overlapping():
    too_small = lease("2001:db8:1200::/64")
    result = runtime.allocate(allocation_policy(), snapshot(too_small), links(), 120)
    assert not result.allocations
    assert "cannot fit" in result.issues[10][0].message
    result = runtime.allocate(
        allocation_policy(),
        snapshot(lease(), too_small, lease("2001:db8:1300::/56")),
        links(),
        120,
    )
    assert [item.address for item in result.allocations] == ["2001:db8:1300:5::201/64"]
    assert "overlapping" in result.issues[10][0].message


def test_never_use_a_subnet_the_server_excluded():
    """RFC 6603: the excluded subnet stays unused; other LANs keep working."""
    devices = [*DEVICES, physical("iot-nic", "eth2")]
    extra = [interface("iot", "iot-nic", ipv6={"mode": "delegated"})]
    association = ia(10, 56, [subnet(sla_id=0), subnet("iot", sla_id=1)])
    candidate = plan_network(desired(devices, [*interfaces(association), *extra]))
    kernel = FakeKernel()
    kernel.add_link("eth1")
    kernel.add_link("eth2")
    excluded = lease(excluded="2001:db8:1200::/64")
    result = runtime.allocate(
        policy_of(candidate), snapshot(excluded), kernel.snapshot(), 120
    )
    assert [item.device for item in result.allocations] == ["eth2"]
    assert "excluded by the server" in result.issues[10][0].message


def test_a_foreign_overlapping_address_blocks_only_that_prefix():
    kernel = FakeKernel()
    kernel.add_link("eth1")
    kernel.links["eth1"]["addr_info"].append(
        {
            "local": "2001:db8:1200:9::1",
            "prefixlen": 64,
            "scope": "global",
            "valid_life_time": 100,
        }
    )
    result = runtime.allocate(
        allocation_policy(),
        snapshot(lease(), lease("2001:db8:1300::/56")),
        kernel.snapshot(),
        120,
    )
    assert [item.address for item in result.allocations] == ["2001:db8:1300:5::201/64"]
    assert "overlaps existing" in result.issues[10][0].message


def test_wan_address_from_ia_na_is_skipped_inside_delegated_space():
    kernel = FakeKernel()
    kernel.add_link("eth1")
    kernel.add_link("enp1s0")
    policy = policy_of(plan(ia(10, 56, [subnet(sla_id=5)]), prefix_only=False))
    ia_na = runtime.Lease(0, "2001:db8:ffff::2/128", 150, 160)
    inside = runtime.Lease(0, "2001:db8:1200:7::2/128", 150, 160)
    result = runtime.allocate(
        policy, snapshot(lease(), addresses=[ia_na, inside]), kernel.snapshot(), 120
    )
    wan = [item for item in result.allocations if item.iaid == -1]
    assert [item.address for item in wan] == ["2001:db8:ffff::2/128"]
