"""Capture the Router Advertisements a LAN client really receives.

Runs inside the client network namespace of the Debian VM fixture:

    ra_capture.py <interface> <seconds>

It sends a Router Solicitation when IPv6 is ready and prints one JSON object
per Router Advertisement received until the time is up. The captured lifetimes
let a test distinguish deprecation (preferred 0) from a countdown.
"""

import errno
import json
import socket
import struct
import sys
import time

ICMP6_FILTER = 1
ROUTER_SOLICITATION = 133
ROUTER_ADVERTISEMENT = 134


def parse(packet: bytes) -> dict:
    lifetime = struct.unpack_from("!H", packet, 6)[0]
    prefixes = []
    offset = 16
    while offset + 2 <= len(packet):
        kind, units = packet[offset], packet[offset + 1]
        if units == 0 or offset + 8 * units > len(packet):
            break
        if kind == 3 and units == 4:
            length, flags, valid, preferred = struct.unpack_from(
                "!BBII", packet, offset + 2
            )
            raw = packet[offset + 16 : offset + 32]
            prefixes.append(
                {
                    "prefix": f"{socket.inet_ntop(socket.AF_INET6, raw)}/{length}",
                    "on_link": bool(flags & 0x80),
                    "autonomous": bool(flags & 0x40),
                    "valid": valid,
                    "preferred": preferred,
                }
            )
        offset += 8 * units
    return {"router_lifetime": lifetime, "prefixes": prefixes, "at": time.time()}


def main(interface: str, seconds: float) -> None:
    sock = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, interface.encode())
    blocked = [0xFFFFFFFF] * 8
    blocked[ROUTER_ADVERTISEMENT >> 5] &= ~(1 << (ROUTER_ADVERTISEMENT & 31))
    sock.setsockopt(socket.IPPROTO_ICMPV6, ICMP6_FILTER, struct.pack("=8I", *blocked))
    index = socket.if_nametoindex(interface)
    sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255)
    try:
        sock.sendto(
            bytes([ROUTER_SOLICITATION, 0, 0, 0, 0, 0, 0, 0]),
            ("ff02::2", 0, 0, index),
        )
    except OSError as error:
        # Keep listening for periodic RAs if the client address is still
        # tentative when the capture starts.
        if error.errno not in (errno.EADDRNOTAVAIL, errno.ENETUNREACH):
            raise
    deadline = time.monotonic() + seconds
    while (remaining := deadline - time.monotonic()) > 0:
        sock.settimeout(remaining)
        try:
            packet, _ = sock.recvfrom(4096)
        except TimeoutError:
            break
        print(json.dumps(parse(packet)), flush=True)


if __name__ == "__main__":
    main(sys.argv[1], float(sys.argv[2]))
