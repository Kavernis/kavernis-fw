#!/usr/bin/python3 -I
# Managed by Kavernis DHCPv6-PD.
"""Trixie dhcpcd event adapter, installed as a standalone stdlib-only script."""

from __future__ import annotations

import hashlib
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterator, Mapping
from dataclasses import asdict, dataclass
from ipaddress import IPv6Address, IPv6Interface, IPv6Network
from pathlib import Path
from typing import Any
from uuid import NAMESPACE_OID, uuid5

CONFIG = Path("/etc/systemd/kavernis-pd")
RUNTIME = Path("/run/kavernis-pd")
LEASES = Path("/var/lib/dhcpcd")  # Private bind mount in the client unit.
SYS_NET = Path("/sys/class/net")
MACHINE_ID = Path("/etc/machine-id")
RA_UNIT = "kavernis-dhcpv6-pd-ra.service"
PROTOCOL = "196"
PROTOCOL_NAMES = {PROTOCOL, hex(int(PROTOCOL))}
INFINITE = (1 << 32) - 1
ACQUIRED = {"BOUND6", "RENEW6", "REBIND6", "REBOOT6"}
LOST = {"EXPIRE6", "STOP6", "NOCARRIER", "DEPARTED", "STOPPED"}
LINK_EVENTS = {"CARRIER", "NOCARRIER", "DEPARTED", "STATIC6"}


@dataclass(frozen=True)
class Lease:
    iaid: int
    network: str
    preferred: int
    valid: int


@dataclass(frozen=True)
class Allocation:
    iaid: int
    device: str
    address: str
    ifindex: int
    preferred: int
    valid: int

    @property
    def key(self) -> tuple[str, str, int]:
        return self.device, self.address, self.ifindex


def now() -> int:
    return int(time.clock_gettime(time.CLOCK_BOOTTIME))


def command(*args: str) -> str:
    return subprocess.run(
        args,
        check=True,
        capture_output=True,
        text=True,
        timeout=5,
        env={"PATH": "/usr/sbin:/usr/bin", "LC_ALL": "C"},
    ).stdout


def write_file(path: Path, contents: str) -> None:
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as file:
        temporary = Path(file.name)
        try:
            file.write(contents)
            file.close()
            os.replace(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)


def read_state() -> dict[str, Any]:
    try:
        state = json.loads((RUNTIME / "state.json").read_text())
    except FileNotFoundError:
        return {}
    if not isinstance(state, dict) or state.get("version") != 1:
        raise ValueError("invalid DHCPv6-PD runtime state")
    return state


def _options(packet: bytes) -> Iterator[tuple[int, bytes]]:
    while packet:
        if len(packet) < 4:
            raise ValueError("truncated DHCPv6 option header")
        code, size = struct.unpack_from("!HH", packet)
        if len(packet) < 4 + size:
            raise ValueError("truncated DHCPv6 option")
        yield code, packet[4 : 4 + size]
        packet = packet[4 + size :]


def _prefix_lease(iaid: int, option: bytes, acquired: int) -> Lease:
    if len(option) < 25:
        raise ValueError("truncated DHCPv6 IA Prefix")
    preferred, valid, length, address = struct.unpack_from("!IIB16s", option)
    if any(code == 67 for code, _ in _options(option[25:])):
        raise ValueError("DHCPv6 Prefix Exclude is unsupported")
    return _lease(iaid, address, length, preferred, valid, acquired)


def _address_lease(iaid: int, option: bytes, acquired: int) -> Lease:
    if len(option) < 24:
        raise ValueError("truncated DHCPv6 IA Address")
    address, preferred, valid = struct.unpack_from("!16sII", option)
    return _lease(iaid, address, 128, preferred, valid, acquired)


def _lease(
    iaid: int, raw: bytes, length: int, preferred: int, valid: int, acquired: int
) -> Lease:
    address = IPv6Address(raw)
    if address.is_multicast or address.is_link_local or address.is_unspecified:
        raise ValueError("unusable DHCPv6 address or prefix")
    if preferred > valid:
        raise ValueError("invalid DHCPv6 preferred or valid lifetime")
    return Lease(
        iaid,
        str(IPv6Network((address, length))),
        INFINITE if preferred == INFINITE else acquired + preferred,
        INFINITE if valid == INFINITE else acquired + valid,
    )


def parse_lease(
    packet: bytes, acquired: int
) -> tuple[list[Lease], list[Lease], dict[int, int]]:
    """Read the Reply dhcpcd persisted before invoking its lifecycle hook.

    In 10.1.0 the indexed hook environment can group IAPREFIX fields under
    the wrong IAID. The packet preserves the actual association nesting.
    """
    if len(packet) < 4 or packet[0] != 7:
        raise ValueError("invalid DHCPv6 Reply header")
    prefixes = []
    addresses = []
    refused = {}
    seen: set[tuple[int, int]] = set()
    for code, association in _options(packet[4:]):
        if code not in (3, 25):
            continue
        if len(association) < 12:
            raise ValueError("truncated DHCPv6 identity association")
        iaid = int.from_bytes(association[:4], "big")
        if (code, iaid) in seen:
            raise ValueError("duplicate identity association in DHCPv6 reply")
        seen.add((code, iaid))
        for kind, option in _options(association[12:]):
            if code == 25 and kind == 26:
                prefixes.append(_prefix_lease(iaid, option, acquired))
            elif code == 3 and kind == 5:
                addresses.append(_address_lease(iaid, option, acquired))
            elif code == 25 and kind == 13:
                if len(option) < 2:
                    raise ValueError("truncated DHCPv6 Status Code")
                status = int.from_bytes(option[:2], "big")
                if status:
                    refused[iaid] = status
    return prefixes, addresses, refused


def remaining(deadline: int, instant: int) -> int:
    return INFINITE if deadline == INFINITE else max(0, deadline - instant)


def link_snapshot() -> dict[str, dict[str, Any]]:
    links = json.loads(command("/usr/sbin/ip", "-6", "-j", "address", "show"))
    return {link["ifname"]: link for link in links}


def connected_subnets() -> set[tuple[str, str]]:
    routes = json.loads(
        command("/usr/sbin/ip", "-6", "-j", "route", "show", "table", "main")
    )
    return {
        (route["dev"], route["dst"])
        for route in routes
        if route.get("protocol") == "kernel" and "dev" in route and "dst" in route
    }


def usable_addresses(link: Mapping[str, Any]) -> list[dict[str, Any]]:
    return [
        item
        for item in link["addr_info"]
        if not (item.get("tentative") or item.get("dadfailed"))
        and item["valid_life_time"]
    ]


def _local_link_address(link: Mapping[str, Any]) -> IPv6Address | None:
    for item in usable_addresses(link):
        if item["scope"] == "link":
            return IPv6Address(item["local"])
    return None


def allocate(
    policy: Mapping[str, Any],
    leases: list[Lease],
    wan_addresses: list[Lease],
    links: Mapping[str, dict[str, Any]],
    instant: int,
) -> tuple[list[Allocation], dict[int, list[str]]]:
    """Apply the same fixed SLA mapping to every valid prefix of an IA_PD."""
    associations = {ia["iaid"]: ia for ia in policy["associations"]}
    foreign = [
        IPv6Interface((item["local"], item["prefixlen"])).network
        for link in links.values()
        for item in usable_addresses(link)
        if item["scope"] == "global" and not owned_address(item)
    ]
    active = [
        (IPv6Network(lease.network), lease)
        for lease in leases
        if remaining(lease.valid, instant) and lease.iaid in associations
    ]
    errors: dict[int, list[str]] = {}
    allocations: list[Allocation] = []
    for index, (network, lease) in enumerate(active):
        if any(
            network.overlaps(other)
            for pos, (other, _) in enumerate(active)
            if pos != index
        ):
            errors.setdefault(lease.iaid, []).append(
                f"overlapping delegated prefix {network}"
            )
            continue
        if any(network.overlaps(other) for other in foreign):
            errors.setdefault(lease.iaid, []).append(
                f"{network} overlaps existing IPv6 addressing"
            )
            continue
        targets = associations[lease.iaid]["subnets"]
        if network.prefixlen > 64 or any(
            sub["sla_id"].bit_length() > 64 - network.prefixlen for sub in targets
        ):
            errors.setdefault(lease.iaid, []).append(
                f"{network} cannot fit the configured downstream SLA IDs"
            )
            continue
        for sub in targets:
            device = sub["device"]
            link = links.get(device)
            local = _local_link_address(link) if link is not None else None
            if link is None or local is None or "LOWER_UP" not in link["flags"]:
                errors.setdefault(lease.iaid, []).append(
                    f"{sub['interface']}: link is not ready"
                )
                continue
            base = int(network.network_address) | (sub["sla_id"] << 64)
            iid = sub["suffix"] or int(local) & ((1 << 64) - 1)
            address = IPv6Interface((base | iid, 64))
            allocations.append(
                Allocation(
                    lease.iaid,
                    device,
                    str(address),
                    link["ifindex"],
                    lease.preferred,
                    lease.valid,
                )
            )
    if not policy["prefix_only"] and (wan := links.get(policy["device"])):
        for lease in wan_addresses:
            if lease.iaid == 0 and remaining(lease.valid, instant):
                address = IPv6Interface(lease.network)
                if any(address.ip in prefix for prefix, _ in active):
                    continue
                allocations.append(
                    Allocation(
                        -1,
                        policy["device"],
                        str(address),
                        wan["ifindex"],
                        lease.preferred,
                        lease.valid,
                    )
                )
    return allocations, errors


def find_address(
    allocation: Allocation, links: Mapping[str, dict[str, Any]]
) -> dict[str, Any] | None:
    link = links.get(allocation.device)
    if link is None or link["ifindex"] != allocation.ifindex:
        return None
    address = IPv6Interface(allocation.address)
    addresses: list[dict[str, Any]] = link["addr_info"]
    for item in addresses:
        if (
            IPv6Address(item["local"]) == address.ip
            and item["prefixlen"] == address.network.prefixlen
        ):
            return item
    return None


def owned_address(address: Mapping[str, Any]) -> bool:
    # Trixie's iproute2 displays unregistered address protocols in hexadecimal.
    return str(address.get("protocol")) in PROTOCOL_NAMES


def _lifetime(deadline: int, instant: int) -> str:
    return "forever" if deadline == INFINITE else str(remaining(deadline, instant))


def reconcile(
    policy: Mapping[str, Any], state: dict[str, Any], arriving_lan: str | None = None
) -> None:
    links = link_snapshot()
    if arriving_lan and state.get("prefixes"):
        # A carrier event can arrive before networkd's link-local DAD finishes.
        cutoff = time.monotonic() + 2.5
        while time.monotonic() < cutoff:
            link = links.get(arriving_lan)
            if link is None or _local_link_address(link) is not None:
                break
            time.sleep(0.1)
            links = link_snapshot()
    instant = now()
    leases = [Lease(**item) for item in state.get("prefixes", ())]
    addresses = [Lease(**item) for item in state.get("wan_addresses", ())]
    desired, errors = allocate(policy, leases, addresses, links, instant)
    previous = {
        item.key: item
        for field in ("allocations", "installing")
        for data in state.get(field, ())
        for item in (Allocation(**data),)
    }
    wanted = {}
    for item in desired:
        actual = find_address(item, links)
        if actual and (item.key not in previous or not owned_address(actual)):
            errors.setdefault(item.iaid, []).append(
                f"{item.device}: address already owned by another agent"
            )
        else:
            wanted[item.key] = item

    # Record identities before changing Linux. A subsequent hook or service
    # cleanup can reconcile an interrupted installation using the same scope.
    state.update(
        version=1,
        installing=[asdict(item) for item in {**previous, **wanted}.values()],
    )
    write_file(RUNTIME / "state.json", json.dumps(state))
    installed = []
    retry = []
    for key in sorted(previous.keys() - wanted.keys()):
        item = previous[key]
        actual = find_address(item, links)
        if actual and owned_address(actual):
            try:
                command(
                    "/usr/sbin/ip",
                    "-6",
                    "address",
                    "del",
                    item.address,
                    "dev",
                    item.device,
                )
            except subprocess.SubprocessError:
                errors.setdefault(item.iaid, []).append(
                    f"{item.device}: retired address removal failed"
                )
                retry.append(asdict(item))
    for item in wanted.values():
        command_name = "change" if find_address(item, links) else "add"
        try:
            command(
                "/usr/sbin/ip",
                "-6",
                "address",
                command_name,
                item.address,
                "dev",
                item.device,
                "proto",
                PROTOCOL,
                "valid_lft",
                _lifetime(item.valid, instant),
                "preferred_lft",
                _lifetime(item.preferred, instant),
            )
        except subprocess.SubprocessError:
            errors.setdefault(item.iaid, []).append(
                f"{item.device}: IPv6 address installation failed"
            )
            retry.append(asdict(item))
        else:
            installed.append(asdict(item))
    state.update(allocations=installed, installing=retry, errors=errors)
    state.pop("generation", None)
    state["generation"] = hashlib.sha256(json.dumps(state).encode()).hexdigest()
    write_file(RUNTIME / "state.json", json.dumps(state))
    if policy["ra"] and state.get("reason") not in {"STOP6", "STOPPED"}:
        preferred = {
            (item["device"], IPv6Interface(item["address"]).network)
            for item in installed
            if remaining(item["preferred"], instant)
        }
        withdrawn = any(
            old.device in policy["ra"]
            and old.iaid != -1
            and (old.device, IPv6Interface(old.address).network) not in preferred
            for old in previous.values()
        )
        # On shutdown radvd sends its last advertised prefixes with a
        # preferred lifetime of zero. Ordinary renewals only reload.
        action = "restart" if withdrawn else "reload-or-restart"
        command("/usr/bin/systemctl", "--no-block", action, RA_UNIT)


def ra_config(policy: Mapping[str, Any]) -> None:
    state = read_state()
    all_allocations = [
        Allocation(**data)
        for data in state.get("allocations", ())
        if data["device"] in policy["ra"] and data["iaid"] != -1
    ]
    links = link_snapshot()
    cutoff = time.monotonic() + 2.5
    while time.monotonic() < cutoff and any(
        (actual := find_address(item, links)) is not None and actual.get("tentative")
        for item in all_allocations
    ):
        time.sleep(0.1)
        links = link_snapshot()
    routes = connected_subnets() if all_allocations else set()
    instant = now()
    contents: list[str] = []
    for device in policy["ra"]:
        allocations = {}
        for item in all_allocations:
            if (
                item.device == device
                and item.iaid != -1
                and remaining(item.valid, instant)
            ):
                actual = find_address(item, links)
                network = str(IPv6Interface(item.address).network)
                if (
                    actual
                    and owned_address(actual)
                    and not (actual.get("tentative") or actual.get("dadfailed"))
                    and (device, network) in routes
                ):
                    allocations[network] = item
        contents.extend(
            (
                f"interface {device} {{",
                "  IgnoreIfMissing on;",
                "  AdvSendAdvert on;",
                "  MinRtrAdvInterval 3;",
                "  MaxRtrAdvInterval 10;",
                f"  AdvDefaultLifetime {30 if allocations else 0};",
            )
        )
        for prefix, allocation in allocations.items():
            valid = _lifetime(allocation.valid, instant).replace("forever", "infinity")
            preferred = _lifetime(allocation.preferred, instant).replace(
                "forever", "infinity"
            )
            contents.extend(
                (
                    f"  prefix {prefix} {{",
                    f"    AdvValidLifetime {valid};",
                    f"    AdvPreferredLifetime {preferred};",
                    "    AdvOnLink on;",
                    "    AdvAutonomous on;",
                    "    DecrementLifetimes on;",
                    "    DeprecatePrefix on;",
                    "  };",
                )
            )
        contents.append("};")
    result = "\n".join(contents) + "\n"
    pending = RUNTIME / "radvd.pending"
    write_file(pending, result)
    command("/usr/sbin/radvd", "--configtest", "-C", str(pending))
    os.replace(pending, RUNTIME / "radvd.conf")
    write_file(RUNTIME / "ra-generation", state.get("generation", ""))


def ethernet_wan(device: str) -> Path:
    link = SYS_NET / device
    uevent = (link / "uevent").read_text().splitlines()
    if (
        (link / "type").read_text().strip() != "1"
        or "DEVTYPE=wlan" in uevent
        or (link / "wireless").exists()
    ):
        raise ValueError(f"{device}: DHCPv6-PD requires a wired Ethernet WAN")
    return link


def client_duid(policy: Mapping[str, Any]) -> str:
    kind = policy["duid"]
    if kind == "raw":
        return str(policy["raw_duid"])
    if kind in {"auto", "uuid"}:
        machine = MACHINE_ID.read_text().strip()
        if not re.fullmatch(r"[0-9a-f]{32}", machine) or int(machine, 16) == 0:
            raise ValueError(
                "a stable /etc/machine-id is required for DHCPv6 DUID-UUID"
            )
        return (
            b"\x00\x04" + uuid5(NAMESPACE_OID, f"kavernis-dhcpv6:{machine}").bytes
        ).hex(":")
    mac_address = SYS_NET / policy["device"] / "address"
    mac = bytes.fromhex(mac_address.read_text().strip().replace(":", ""))
    if len(mac) != 6 or not any(mac):
        raise ValueError("DUID-LL and DUID-LLT require an Ethernet WAN MAC address")
    if kind == "ll":
        return (b"\x00\x03\x00\x01" + mac).hex(":")
    stamp = LEASES / f"llt-{mac.hex()}"
    if not stamp.exists():
        write_file(stamp, str((int(time.time()) - 946684800) % (1 << 32)))
        with stamp.open("rb") as file:
            os.fsync(file.fileno())
        directory = os.open(stamp.parent, os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    return (b"\x00\x01\x00\x01" + int(stamp.read_text()).to_bytes(4, "big") + mac).hex(
        ":"
    )


def main() -> None:
    policy = json.loads((CONFIG / "policy.json").read_text())
    action = sys.argv[1] if len(sys.argv) > 1 else "event"
    if action == "start":
        if Path("/proc/sys/net/ipv6/conf/all/forwarding").read_text().strip() != "1":
            raise ValueError("enable global IPv6 forwarding before starting DHCPv6-PD")
        ethernet_wan(policy["device"])
        os.execv(
            "/usr/sbin/dhcpcd",
            [
                "/usr/sbin/dhcpcd",
                "-6",
                "-B",
                "-f",
                str(CONFIG / "dhcpcd.conf"),
                f"--duid={client_duid(policy)}",
            ],
        )
    if action == "ra-config":
        ra_config(policy)
        return
    state = read_state()
    arriving_lan = None
    if action == "stop":
        policy["ra"] = []
        state.update(prefixes=[], wan_addresses=[], refused={}, reason="STOP6")
    else:
        device = os.environ.get("interface")
        reason = os.environ.get("reason")
        if device == policy["device"] and reason in ACQUIRED:
            try:
                path = LEASES / f"{device}.lease6"
                with path.open("rb") as file:
                    packet = file.read(65536)
                    age = max(0, time.time() - os.fstat(file.fileno()).st_mtime)
                prefixes, addresses, refusals = parse_lease(packet, now() - int(age))
            except (OSError, ValueError) as error:
                state.update(
                    prefixes=[],
                    wan_addresses=[],
                    refused={},
                    reason="error",
                    error=str(error),
                )
            else:
                state.pop("error", None)
                state.update(
                    prefixes=[asdict(item) for item in prefixes],
                    wan_addresses=[asdict(item) for item in addresses],
                    refused=refusals,
                    reason=reason,
                )
        elif device == policy["device"] and reason in LOST:
            state.pop("error", None)
            state.update(prefixes=[], wan_addresses=[], refused={}, reason=reason)
        elif reason not in LINK_EVENTS or device not in policy["names"]:
            return
        elif reason == "CARRIER" and device != policy["device"]:
            arriving_lan = device
    reconcile(policy, state, arriving_lan)
    if action == "stop" and state.get("installing"):
        raise ValueError("could not retire all DHCPv6-PD addresses")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        print(f"Kavernis DHCPv6-PD: {error}", file=sys.stderr)
        sys.exit(1)
