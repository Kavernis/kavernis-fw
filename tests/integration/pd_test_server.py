"""Controlled DHCPv6-PD responder for the isolated Debian VM fixture."""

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
                configured = policy.get(str(iaid), [])
                if not configured:
                    response += option(
                        25, data[:4] + bytes(8) + option(13, b"\x00\x06")
                    )
                    continue
                prefixes = b""
                for prefix in configured:
                    parsed = ipaddress.IPv6Network(prefix)
                    valid = policy.get("lifetime", 24)
                    prefixes += option(
                        26,
                        struct.pack("!IIB", valid - 2, valid, parsed.prefixlen)
                        + parsed.network_address.packed,
                    )
                response += option(25, data[:4] + struct.pack("!II", 4, 8) + prefixes)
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


if __name__ == "__main__":
    serve(sys.argv[1], Path(sys.argv[2]), Path(sys.argv[3]))
