"""Controlled DHCPv6-PD responder for the isolated Debian VM fixture.

The control file (JSON, replaced atomically by the test) decides every answer:

``"<iaid>": ["<prefix>", ...]``   prefixes granted to that IA_PD; none refuses
                                    it with status NoPrefixAvail
``"lifetime": N``                  valid lifetime in seconds (default 24)
``"renew_after": N``               seconds before T1 (default 4), with T2 at twice T1
``"address": "<ip>"``              IA_NA address granted to a client asking for one
``"alternate": true``              answer with another server DUID
``"ignore": [type, ...]``          DHCPv6 message types never answered
``"exclude": {"<iaid>": ["<network>", ...]}``
                                    add a Prefix Exclude (RFC 6603) for each listed
                                    prefix of that IA, naming the excluded subnet
``"invalid": {"<iaid>": ["<prefix>", ...]}``
                                    add prefixes whose preferred lifetime exceeds
                                    their valid lifetime
``"garbage": {"<iaid>": "<hex>"}`` append raw option bytes inside that IA_PD
``"status": {"<iaid>": code}``     answer that IA_PD with this failure status

Every request is logged with its type, DUID, IA_NA presence and per-IA prefix
length hints, so a test can assert what the client really sent.
"""

import errno
import ipaddress
import json
import socket
import struct
import sys
from pathlib import Path


def option(code, contents):
    return struct.pack("!HH", code, len(contents)) + contents


def options(contents):
    while contents:
        code, size = struct.unpack_from("!HH", contents)
        yield code, contents[4 : 4 + size]
        contents = contents[4 + size :]


def exclude_option(prefix: ipaddress.IPv6Network, excluded: ipaddress.IPv6Network):
    """OPTION_PD_EXCLUDE as RFC 6603 section 4.2 encodes it."""
    base = prefix.prefixlen
    bits = excluded.prefixlen - base
    size = (bits + 7) // 8
    shifted = (int(excluded.network_address) << base) & ((1 << 128) - 1)
    subnet = (shifted >> (128 - 8 * size)).to_bytes(size, "big")
    return option(67, bytes([excluded.prefixlen]) + subnet)


def iaprefix(prefix, preferred, valid, extra=b""):
    parsed = ipaddress.IPv6Network(prefix)
    return option(
        26,
        struct.pack("!IIB", preferred, valid, parsed.prefixlen)
        + parsed.network_address.packed
        + extra,
    )


def serve(device, control, observations):
    sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    index = socket.if_nametoindex(device)
    sock.setsockopt(
        socket.IPPROTO_IPV6,
        socket.IPV6_JOIN_GROUP,
        socket.inet_pton(socket.AF_INET6, "ff02::1:2") + struct.pack("@I", index),
    )
    sock.bind(("::", 547))
    primary = bytes.fromhex("000300010200002000ff")
    alternate = bytes.fromhex("000300010200002000fe")
    while True:
        packet, source = sock.recvfrom(8192)
        policy = json.loads(control.read_text())
        message = packet[0]
        if message not in (1, 3, 5, 6):
            continue
        response = bytes([2 if message == 1 else 7]) + packet[1:4]
        response += option(2, alternate if policy.get("alternate") else primary)
        ids = {}
        hints = {}
        for code, data in options(packet[4:]):
            if code == 1:
                response += option(1, data)
                ids["duid"] = data.hex(":")
            if code == 3:
                ids["ia_na"] = True
                if policy.get("address"):
                    address = ipaddress.IPv6Address(policy["address"]).packed
                    iaaddr = option(5, address + struct.pack("!II", 20, 30))
                    response += option(3, data[:4] + struct.pack("!II", 4, 8) + iaaddr)
            if code == 25:
                iaid = struct.unpack_from("!I", data)[0]
                hints[str(iaid)] = [
                    item[8] for kind, item in options(data[12:]) if kind == 26
                ]
                response += _association(policy, str(iaid), data[:4])
        with observations.open("a") as log:
            log.write(json.dumps({"message": message, "hints": hints, **ids}) + "\n")
        if policy and message not in policy.get("ignore", []):
            try:
                sock.sendto(response, source)
            except OSError as error:
                # The ISP veth can receive a Rebind before link-local DAD
                # completes after a carrier cycle. Let the client retransmit.
                if error.errno not in (errno.EADDRNOTAVAIL, errno.ENETUNREACH):
                    raise


def _association(policy, iaid, header):
    status = policy.get("status", {}).get(iaid)
    configured = policy.get(iaid, [])
    if status:
        return option(25, header + bytes(8) + option(13, struct.pack("!H", status)))
    if not configured:
        return option(25, header + bytes(8) + option(13, b"\x00\x06"))
    valid = policy.get("lifetime", 24)
    excluded = policy.get("exclude", {}).get(iaid, [])
    body = b""
    for prefix in configured:
        parsed = ipaddress.IPv6Network(prefix)
        extra = b"".join(
            exclude_option(parsed, ipaddress.IPv6Network(item))
            for item in excluded
            if ipaddress.IPv6Network(item).subnet_of(parsed)
        )
        body += iaprefix(prefix, valid - 2, valid, extra)
    for prefix in policy.get("invalid", {}).get(iaid, []):
        body += iaprefix(prefix, valid + 10, valid)
    body += bytes.fromhex(policy.get("garbage", {}).get(iaid, ""))
    renew = policy.get("renew_after", 4)
    return option(25, header + struct.pack("!II", renew, renew * 2) + body)


if __name__ == "__main__":
    serve(sys.argv[1], Path(sys.argv[2]), Path(sys.argv[3]))
