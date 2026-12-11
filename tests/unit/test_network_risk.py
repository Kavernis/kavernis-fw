from dataclasses import replace

import pytest
from kavernis.backends.networkd import generate
from kavernis.core.network_risk import assess_apply_risk
from kavernis.core.network_transition import TransitionOperationKind, draft_transition
from network_helpers import desired, interface, physical, resolved_model

NIC_FILE = "10-kavernis-nic.network"
PHYSICAL = [physical(), physical("other", "eth1")]
STATIC4 = {"mode": "static", "addresses": ["192.0.2.1/24"]}
STATIC6 = {"mode": "static", "addresses": ["2001:db8::1/64"]}


def assess(before, after):
    return assess_apply_risk(
        generate(before).files,
        generate(after).files,
        draft_transition(before, after),
        (),
    )


def test_noop_and_display_name_are_safe():
    before = resolved_model(desired(PHYSICAL, [interface(ipv4=STATIC4)]))
    after = replace(
        before, interfaces=(replace(before.interfaces[0], name="Management"),)
    )
    assert not assess(before, before).requires_confirmation
    assert not assess(before, after).requires_confirmation


@pytest.mark.parametrize(
    "family, before, after",
    [
        ("ipv4", STATIC4, {**STATIC4, "addresses": ["192.0.2.254/24"]}),
        ("ipv6", STATIC6, {**STATIC6, "addresses": ["2001:db8::2/64"]}),
        ("ipv4", STATIC4, {"mode": "dhcp"}),
        ("ipv4", {"mode": "dhcp"}, {"mode": "dhcp", "dhcp": {"use_routes": False}}),
        ("ipv6", {"mode": "disabled"}, {"mode": "slaac"}),
        ("ipv6", {"mode": "slaac"}, {"mode": "dhcp6"}),
    ],
    ids=["ipv4", "ipv6", "dhcp-mode", "dhcp-policy", "slaac", "dhcpv6"],
)
def test_addressing_change_requires_confirmation(family, before, after):
    def model(settings):
        return resolved_model(desired(PHYSICAL, [interface(**{family: settings})]))

    risk = assess(model(before), model(after))
    assert risk.requires_confirmation
    assert [change.filename for change in risk.artifacts] == [NIC_FILE]
    assert not risk.operations


@pytest.mark.parametrize(
    "before, after",
    [
        (("0.0.0.0/0", "192.0.2.2"), ("0.0.0.0/0", "192.0.2.3")),
        (("198.51.100.0/24", "192.0.2.2"), ("203.0.113.0/24", "192.0.2.2")),
    ],
    ids=["default-gateway", "static-route"],
)
def test_routing_change_requires_confirmation(before, after):
    def model(network, address):
        return resolved_model(
            desired(
                PHYSICAL,
                [interface(ipv4=STATIC4)],
                [{"id": "router", "interface": "lan", "address": address}],
                [{"id": "route", "network": network, "gateway": "router"}],
            )
        )

    risk = assess(model(*before), model(*after))
    assert risk.requires_confirmation
    assert [change.filename for change in risk.artifacts] == [NIC_FILE]


def vlan(tag=10, parent="nic", name="vlan10"):
    return {
        "id": "guest",
        "name": name,
        "type": "vlan",
        "vlan": {"parent": parent, "tag": tag},
    }


def bridge(*members, stp=True):
    return {
        "id": "lan-bridge",
        "name": "br0",
        "type": "bridge",
        "bridge": {"members": members, "stp": stp},
    }


@pytest.mark.parametrize(
    "before, after, operation",
    [
        (None, vlan(), TransitionOperationKind.CREATE),
        (vlan(), None, TransitionOperationKind.DELETE),
        (vlan(), vlan(tag=20), TransitionOperationKind.DELETE),
        (vlan(), vlan(parent="other"), TransitionOperationKind.DELETE),
        (vlan(), vlan(name="renamed"), TransitionOperationKind.DELETE),
        (None, bridge("nic"), TransitionOperationKind.CREATE),
        (bridge("nic"), None, TransitionOperationKind.DELETE),
        (bridge("nic"), bridge("nic", "other"), TransitionOperationKind.ATTACH),
        (bridge("nic", "other"), bridge("nic"), TransitionOperationKind.DETACH),
        (bridge("nic"), bridge("nic", stp=False), TransitionOperationKind.UPDATE),
    ],
    ids=[
        "vlan-create",
        "vlan-remove",
        "vlan-retag",
        "vlan-parent",
        "vlan-rename",
        "bridge-create",
        "bridge-remove",
        "bridge-attach",
        "bridge-detach",
        "bridge-stp",
    ],
)
def test_structural_change_requires_confirmation(before, after, operation):
    def model(device):
        return resolved_model(desired([*PHYSICAL, *([device] if device else [])]))

    previous, candidate = model(before), model(after)
    risk = assess(previous, candidate)
    assert risk.requires_confirmation
    assert operation in {item.kind for item in risk.operations}

    artifacts = generate(previous).files
    transition = draft_transition(previous, candidate)
    assert assess_apply_risk(artifacts, artifacts, transition, ()).requires_confirmation


def test_unclassified_native_change_requires_confirmation():
    model = resolved_model(desired(PHYSICAL))
    before = generate(model).files
    after = {**before, NIC_FILE: before[NIC_FILE] + "ConfigureWithoutCarrier=yes\n"}
    risk = assess_apply_risk(before, after, draft_transition(model, model), ())
    assert risk.requires_confirmation
    assert [change.filename for change in risk.artifacts] == [NIC_FILE]
