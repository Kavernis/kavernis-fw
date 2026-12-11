"""Device MTU validation, activation targets and transition planning."""

from dataclasses import replace
from pathlib import Path

import pytest
from kavernis.backends.network_runtime import (
    NetworkRuntimeSnapshot,
    RuntimeLink,
    convergence_issues,
    parse_snapshot,
)
from kavernis.core.network import plan_network
from kavernis.core.network_transition import (
    TransitionKind,
    UnsupportedNetworkTransition,
    draft_transition,
    plan_transition,
)
from network_helpers import desired, interface, physical, resolved_model
from pydantic import ValidationError

VLAN = {
    "id": "guest",
    "type": "vlan",
    "name": "vlan10",
    "vlan": {"parent": "nic", "tag": 10},
}
BRIDGE = {
    "id": "bridge",
    "type": "bridge",
    "name": "br0",
    "bridge": {"members": ["guest"]},
}
DEVICES = [physical(), VLAN, BRIDGE]


@pytest.mark.parametrize("index", range(3), ids=["physical", "vlan", "bridge"])
@pytest.mark.parametrize("mtu", [None, 68, 1500, 9000])
def test_device_mtu_configuration_and_native_placement(index, mtu):
    devices = [dict(device) for device in DEVICES]
    if mtu is not None:
        devices[index]["mtu"] = mtu
    config = desired(devices)
    identifier = devices[index]["id"]
    resolved = next(d for d in resolved_model(config).devices if d.id == identifier)
    assert resolved.mtu == mtu
    files = plan_network(config).files
    assert len(files) == 5
    for filename, content in files.items():
        if mtu is not None and filename == f"10-kavernis-{identifier}.network":
            assert f"\n[Link]\nMTUBytes={mtu}\n\n[Network]\n" in content
        else:
            assert "MTUBytes=" not in content


@pytest.mark.parametrize("index", range(3), ids=["physical", "vlan", "bridge"])
@pytest.mark.parametrize("mtu", [None, False, True, "9000", 1500.0, -1, 0, 67, 2**31])
def test_mtu_must_be_a_supported_integer(index, mtu):
    devices = [dict(device) for device in DEVICES]
    devices[index]["mtu"] = mtu
    with pytest.raises(ValidationError, match="mtu"):
        desired(devices)


def test_linux_bridge_mtu_upper_limit():
    assert plan_network(desired([physical(), VLAN, {**BRIDGE, "mtu": 65535}]))
    with pytest.raises(ValidationError, match="mtu"):
        desired([physical(), VLAN, {**BRIDGE, "mtu": 65536}])


@pytest.mark.parametrize("mode", ["static", "dhcp6", "slaac"])
def test_ipv6_requires_mtu_at_least_1280(mode):
    settings = {"mode": mode}
    if mode == "static":
        settings["addresses"] = ["2001:db8::1/64"]
    interfaces = [interface(ipv6=settings)]
    with pytest.raises(ValueError, match="IPv6 requires an MTU of at least 1280"):
        plan_network(desired([{**physical(), "mtu": 1279}], interfaces))
    assert plan_network(desired([{**physical(), "mtu": 1280}], interfaces))


def test_vlan_mtu_cannot_exceed_declared_parent_mtu():
    with pytest.raises(ValueError, match="VLAN guest: MTU 9000 exceeds parent nic"):
        plan_network(desired([{**physical(), "mtu": 1500}, {**VLAN, "mtu": 9000}]))
    assert plan_network(desired([{**physical(), "mtu": 9000}, {**VLAN, "mtu": 9000}]))
    assert plan_network(desired([physical(), {**VLAN, "mtu": 9000}]))


def test_ipv6_on_vlan_cannot_fit_a_declared_low_parent_mtu():
    with pytest.raises(ValueError, match="IPv6 requires an MTU"):
        plan_network(
            desired(
                [{**physical(), "mtu": 1000}, VLAN],
                [interface(device="guest", ipv6={"mode": "slaac"})],
            )
        )


def test_explicit_bridge_mtu_can_differ_from_port_mtu():
    # Linux permits this. Egress MTU on a port still limits traffic.
    assert plan_network(
        desired([physical(), {**VLAN, "mtu": 1500}, {**BRIDGE, "mtu": 9000}])
    )


def test_observed_physical_limits_are_checked_before_native_mutation():
    observed = parse_snapshot(
        [{"ifindex": 2, "ifname": "eth0", "mtu": 1500, "min_mtu": 68, "max_mtu": 8000}],
        [],
        [],
        [],
        {"Interfaces": []},
    )
    assert observed.links[0].mtu == 1500
    candidate = resolved_model(desired([{**physical(), "mtu": 9000}]))
    with pytest.raises(UnsupportedNetworkTransition, match="reported driver limits"):
        plan_transition(None, candidate, observed)
    unknown_max = replace(observed.links[0], max_mtu=0)
    assert plan_transition(None, candidate, NetworkRuntimeSnapshot((unknown_max,)))


@pytest.mark.parametrize("target", [None, 9000])
def test_mtu_edits_are_in_place_and_have_explicit_plan_changes(target):
    previous = resolved_model(desired([{**device, "mtu": 1500} for device in DEVICES]))
    candidate = replace(
        previous,
        devices=tuple(replace(device, mtu=target) for device in previous.devices),
    )
    plan = draft_transition(previous, candidate)
    assert not plan.operations
    assert not plan.recovery_delete_names
    assert all(change.kind is TransitionKind.RELOAD for change in plan.transitions)
    assert {change.device_id for change in plan.mtu_changes} == {
        "nic",
        "guest",
        "bridge",
    }
    assert all(
        (change.before, change.after) == (1500, target) for change in plan.mtu_changes
    )


def test_runtime_enforces_explicit_target_and_accepts_released_mtu():
    directory = Path("/test/network")
    link = RuntimeLink(
        "eth0",
        mtu=1500,
        setup_state="configured",
        network_file=str(directory / "10-kavernis-nic.network"),
    )
    explicit = resolved_model(desired([{**physical(), "mtu": 9000}]))
    unspecified = resolved_model(desired([physical()]))
    snapshot = NetworkRuntimeSnapshot((link,))
    assert convergence_issues(explicit, snapshot, directory) == [
        "device eth0: expected MTU 9000, observed 1500"
    ]
    assert not convergence_issues(unspecified, snapshot, directory, explicit)
    converged = replace(snapshot, links=(replace(link, mtu=9000),))
    assert not convergence_issues(explicit, converged, directory)
    assert not convergence_issues(unspecified, converged, directory, explicit)
