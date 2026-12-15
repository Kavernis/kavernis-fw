"""The helpers the Debian VM campaign relies on are checked offline too.

The VM suite cannot run here, so the pure parts of its fixtures (what the fake
ISP encodes and what the RA capture decodes) are unit tested: a wrong encoding
would otherwise make a native test pass or fail for the wrong reason.
"""

import importlib.util
import ipaddress
import socket
import struct
from pathlib import Path

from kavernis.backends import pd_runtime as runtime

INTEGRATION = Path(__file__).parents[1] / "integration"


def load(name):
    spec = importlib.util.spec_from_file_location(name, INTEGRATION / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


server = load("pd_test_server")
capture = load("ra_capture")


def test_the_fake_isp_encodes_prefix_exclude_as_rfc_6603_example():
    prefix = ipaddress.IPv6Network("2001:db8:dead:bee0::/59")
    excluded = ipaddress.IPv6Network("2001:db8:dead:beef::/64")
    assert server.exclude_option(prefix, excluded) == struct.pack("!HH", 67, 2) + bytes(
        [64, 0b01111000]
    )


def test_the_fake_isp_exclude_round_trips_through_the_runtime_decoder():
    for prefix, excluded in (
        ("2001:db8:1200::/56", "2001:db8:1200::/64"),
        ("2001:db8:1200::/56", "2001:db8:1200:ff::/64"),
        ("2001:db8:1200::/60", "2001:db8:1200:3::/64"),
        ("2001:db8::/32", "2001:db8:0:1::/64"),
        ("2001:db8:1200::/56", "2001:db8:1200:4::/62"),
    ):
        parsed = ipaddress.IPv6Network(prefix)
        wanted = ipaddress.IPv6Network(excluded)
        encoded = server.exclude_option(parsed, wanted)
        assert runtime.excluded_prefix(parsed, encoded[4:]) == wanted


def test_a_full_fake_isp_reply_parses_with_the_runtime():
    association = server._association(
        {
            "10": ["2001:db8:1200::/56"],
            "lifetime": 600,
            "renew_after": 180,
            "exclude": {"10": ["2001:db8:1200::/64"]},
            "invalid": {"10": ["2001:db8:1700::/56"]},
            "garbage": {"10": "00ff0003414141"},
        },
        "10",
        struct.pack("!I", 10),
    )
    assert struct.unpack_from("!III", association, offset=4) == (10, 180, 360)
    parsed = runtime.parse_lease(bytes.fromhex("07000000") + association, 0)
    assert [(lease.network, lease.excluded) for lease in parsed.prefixes] == [
        ("2001:db8:1200::/56", "2001:db8:1200::/64")
    ]
    assert "preferred lifetime exceeds" in dict(parsed.errors)[10][0]


def test_the_ra_capture_decodes_prefix_information():
    prefix = socket.inet_pton(socket.AF_INET6, "2001:db8:1200:1::")
    option = bytes([3, 4, 64, 0xC0]) + struct.pack("!II", 7200, 0) + bytes(4) + prefix
    packet = bytes([134, 0, 0, 0, 64, 0]) + struct.pack("!HII", 1800, 0, 0) + option
    parsed = capture.parse(packet)
    assert parsed["router_lifetime"] == 1800
    assert parsed["prefixes"] == [
        {
            "prefix": "2001:db8:1200:1::/64",
            "on_link": True,
            "autonomous": True,
            "valid": 7200,
            "preferred": 0,
        }
    ]
