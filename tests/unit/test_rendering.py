"""Tests for package-owned native configuration templates."""

from importlib.resources import files

import pytest
from jinja2 import UndefinedError
from kavernis.rendering import render_template


def test_network_template_renders_resolved_context() -> None:
    content = render_template(
        "network/network.j2",
        {
            "device": "eth1",
            "path": None,
            "permanent_mac": None,
            "mtu": None,
            "activation_policy": None,
            "addresses": ("192.0.2.1/24",),
            "dhcp": None,
            "dhcp_v4": None,
            "ipv6_accept_ra": "no",
            "pd_upstream": False,
            "pd_link": False,
            "ra_link": False,
            "link_local_addressing": None,
            "vlans": (),
            "bridge": None,
            "routes": (),
        },
    )

    assert content == (
        "[Match]\nName=eth1\n\n[Network]\nKeepConfiguration=yes\n"
        "Address=192.0.2.1/24\nIPv6AcceptRA=no\n"
    )


def test_network_template_binds_hardware_identity_to_the_match() -> None:
    content = render_template(
        "network/network.j2",
        {
            "device": "eth1",
            "path": "pci-0000:01:00.0",
            "permanent_mac": "52:54:00:11:22:33",
            "mtu": None,
            "activation_policy": "always-down",
            "addresses": (),
            "dhcp": None,
            "dhcp_v4": None,
            "ipv6_accept_ra": None,
            "pd_upstream": False,
            "pd_link": False,
            "ra_link": False,
            "link_local_addressing": None,
            "vlans": (),
            "bridge": None,
            "routes": (),
        },
    )

    assert content == (
        "[Match]\nName=eth1\nPath=pci-0000:01:00.0\n"
        "PermanentMACAddress=52:54:00:11:22:33\n\n"
        "[Link]\nActivationPolicy=always-down\n\n[Network]\nKeepConfiguration=yes\n"
    )


def test_missing_template_context_is_an_error() -> None:
    with pytest.raises(UndefinedError):
        render_template("network/network.j2", {})


def test_templates_are_available_through_package_resources() -> None:
    template = files("kavernis").joinpath("templates/network/network.j2")

    assert template.is_file()
    assert template.read_text(encoding="utf-8").startswith("[Match]\n")
