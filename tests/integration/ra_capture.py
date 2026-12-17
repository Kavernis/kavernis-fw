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


def _domains(payload: bytes) -> list[str]:
    names, labels = [], []
    offset = 0
    while offset < len(payload):
        length = payload[offset]
        offset += 1
        if not length:
            if not labels:
                break  # padding
            names.append(".".join(labels))
            labels.clear()
        else:
            assert length <= 63 and offset + length <= len(payload)
            labels.append(payload[offset : offset + length].decode("ascii"))
            offset += length
    assert not labels
    return names


def parse(packet: bytes) -> dict:
    lifetime = struct.unpack_from("!H", packet, 6)[0]
    prefixes, rdnss, dnssl = [], [], []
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
        elif kind == 25 and units >= 3 and units % 2:
            dns_lifetime = struct.unpack_from("!I", packet, offset + 4)[0]
            for start in range(offset + 8, offset + 8 * units, 16):
                address = socket.inet_ntop(socket.AF_INET6, packet[start : start + 16])
                rdnss.append({"server": address, "lifetime": dns_lifetime})
        elif kind == 31 and units >= 2:
            dns_lifetime = struct.unpack_from("!I", packet, offset + 4)[0]
            domains = _domains(packet[offset + 8 : offset + 8 * units])
            dnssl.extend(
                {"domain": domain, "lifetime": dns_lifetime} for domain in domains
            )
        offset += 8 * units
    return {
        "router_lifetime": lifetime,
        "prefixes": prefixes,
        "rdnss": rdnss,
        "dnssl": dnssl,
        "at": time.time(),
    }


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
