#!/usr/bin/python3 -I
# Managed by Kavernis DHCPv6-PD.
"""Trixie dhcpcd event adapter, installed as a standalone stdlib-only script.

One file serves two roles. The Kavernis backend imports its typed contract
(policy, runtime state, lease parsing, allocation) to render and observe the
native services; the host runs the same bytes as the dhcpcd lifecycle hook, the
reconciler daemon and the radvd configuration generator.

Model
-----
* dhcpcd owns DHCPv6 and the lease file. ``noconfigure`` keeps it away from the
  kernel: Kavernis installs the delegated addresses itself.
* The hook learns a lease when dhcpcd confirms it and anchors its lifetimes to
  the boot clock. A lease ends only when its validity ends, when dhcpcd deletes
  its lease file, or when a newer Reply replaces it. Carrier loss, a dhcpcd
  restart or a crash never end it: the server granted the lifetime, and the
  kernel and radvd keep counting it down. Kavernis never extends it.
* ``reconcile`` is idempotent. It turns policy, lease, links and routes into the
  addresses and the radvd configuration, and reports what it could not finish.
  The hook, the reconciler daemon and ``ra-config`` all call it under one
  inter-process lock, so a read-modify-write of the runtime state is atomic.
* The reconciler daemon wakes on rtnetlink events (links, IPv6 addresses and
  routes) and on the next deadline, with a bounded periodic audit as a safety
  net. Nothing here waits for a renewal hours away.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
import select
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
from ipaddress import IPv6Address, IPv6Interface, IPv6Network
from pathlib import Path
from typing import Any
from uuid import NAMESPACE_OID, uuid5

MARKER = "# Managed by Kavernis DHCPv6-PD."
CONFIG = Path("/etc/systemd/kavernis-pd")
RUNTIME = Path("/run/kavernis-pd")
STATE_ROOT = Path("/var/lib/kavernis-pd")
SYS_NET = Path("/sys/class/net")
MACHINE_ID = Path("/etc/machine-id")
RA_UNIT = "kavernis-dhcpv6-pd-ra.service"
PROTOCOL = "196"
PROTOCOL_NAMES = {PROTOCOL, hex(int(PROTOCOL))}
INFINITE = (1 << 32) - 1
ACQUIRED = {"BOUND6", "RENEW6", "REBIND6", "REBOOT6"}
# Reasons after which the lease file may disappear a moment later.
RECHECK = {"EXPIRE6", "STOP6", "STOPPED", "NOCARRIER", "DEPARTED"}
STATE_VERSION = 2
POLICY_VERSION = 1
LOCK_TIMEOUT = 30.0
FUTURE_SLACK = 60
RADVD_SETTLE = 2.0
AUDIT_INTERVAL = 30.0
RETRY_FIRST = 1.0
RETRY_MAX = 15.0
# RFC 7084 L-13: a replaced prefix stays announced, deprecated, for at most the
# lower of its remaining validity and two hours.
DEPRECATION_WINDOW = 7200
# RFC 4861 defaults. Every reload of radvd announces immediately on every
# interface, so a short interval buys nothing on events and only adds noise.
MIN_RA_INTERVAL = 200
MAX_RA_INTERVAL = 600
ROUTER_LIFETIME = 3 * MAX_RA_INTERVAL
ADDRESS_TOLERANCE = 5
LINK_NAME = re.compile(r"[A-Za-z0-9_.-]{1,15}")


# --------------------------------------------------------------------------
# Typed policy contract (the JSON artifact Kavernis renders and this reads)
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class Subnet:
    interface: str
    device: str
    sla_id: int
    prefix_length: int
    suffix: int


@dataclass(frozen=True)
class Association:
    iaid: int
    hint: int | None
    subnets: tuple[Subnet, ...]


@dataclass(frozen=True)
class Policy:
    upstream: str
    device: str
    duid: str
    raw_duid: str | None
    prefix_only: bool
    scope: str
    associations: tuple[Association, ...]
    ra: tuple[str, ...]

    @property
    def lease_dir(self) -> Path:
        return STATE_ROOT / f"leases-{self.scope}"

    @property
    def lease_file(self) -> Path:
        return self.lease_dir / f"{self.device}.lease6"

    @property
    def lan_devices(self) -> tuple[str, ...]:
        return tuple(
            sorted(
                {sub.device for ia in self.associations for sub in ia.subnets}
                | set(self.ra)
            )
        )

    def to_json(self) -> str:
        return (
            json.dumps(
                {
                    "version": POLICY_VERSION,
                    "managed": MARKER,
                    "upstream": self.upstream,
                    "device": self.device,
                    "duid": self.duid,
                    "raw_duid": self.raw_duid,
                    "prefix_only": self.prefix_only,
                    "scope": self.scope,
                    "ra": list(self.ra),
                    "associations": [
                        {
                            "iaid": ia.iaid,
                            "hint": ia.hint,
                            "subnets": [asdict(sub) for sub in ia.subnets],
                        }
                        for ia in self.associations
                    ],
                },
                indent=2,
                sort_keys=True,
            )
            + "\n"
        )

    @classmethod
    def from_json(cls, text: str) -> Policy:
        """Strictly parse the policy artifact; anything unexpected is an error."""
        try:
            return cls._parse(json.loads(text))
        except (KeyError, TypeError, AttributeError) as error:
            raise ValueError(f"malformed DHCPv6-PD policy ({error!r})") from error

    @classmethod
    def _parse(cls, data: Any) -> Policy:
        if not isinstance(data, dict) or data.get("version") != POLICY_VERSION:
            raise ValueError("unsupported DHCPv6-PD policy version")
        if data.get("managed") != MARKER:
            raise ValueError("policy is not managed by Kavernis")
        policy = cls(
            upstream=_text(data["upstream"]),
            device=_link(data["device"]),
            duid=_choice(data["duid"], ("auto", "ll", "llt", "uuid", "raw")),
            raw_duid=_optional_text(data["raw_duid"]),
            prefix_only=_flag(data["prefix_only"]),
            scope=_scope(data["scope"]),
            ra=tuple(_link(name) for name in _list(data["ra"])),
            associations=tuple(
                Association(
                    _uint(item["iaid"], 32),
                    None if item["hint"] is None else _range(item["hint"], 8, 64),
                    tuple(
                        Subnet(
                            _text(sub["interface"]),
                            _link(sub["device"]),
                            _uint(sub["sla_id"], 32),
                            _range(sub["prefix_length"], 64, 64),
                            _uint(sub["suffix"], 64),
                        )
                        for sub in _list(item["subnets"])
                    ),
                )
                for item in _list(data["associations"])
            ),
        )
        if not re.fullmatch(r"[a-z][a-z0-9-]*", policy.upstream):
            raise ValueError("invalid logical interface identity")
        if (policy.duid == "raw") != (policy.raw_duid is not None):
            raise ValueError("raw DUID value does not match the DUID type")
        return policy


def _text(value: Any) -> str:
    if not isinstance(value, str):
        raise ValueError("expected text")
    return value


def _optional_text(value: Any) -> str | None:
    return None if value is None else _text(value)


def _choice(value: Any, allowed: tuple[str, ...]) -> str:
    if value not in allowed:
        raise ValueError("unsupported value")
    return str(value)


def _flag(value: Any) -> bool:
    if type(value) is not bool:
        raise ValueError("expected boolean")
    return value


def _list(value: Any) -> list[Any]:
    if not isinstance(value, list):
        raise ValueError("expected list")
    return value


def _uint(value: Any, bits: int) -> int:
    if type(value) is not int or not 0 <= value < 1 << bits:
        raise ValueError(f"expected unsigned {bits}-bit integer")
    return value


def _range(value: Any, low: int, high: int) -> int:
    if type(value) is not int or not low <= value <= high:
        raise ValueError(f"expected integer {low}-{high}")
    return value


def _link(value: Any) -> str:
    name = _text(value)
    if not LINK_NAME.fullmatch(name) or name in {".", ".."}:
        raise ValueError("invalid link name")
    return name


def _scope(value: Any) -> str:
    scope = _text(value)
    if not re.fullmatch(r"[0-9a-f]{20}", scope):
        raise ValueError("invalid lease scope")
    return scope


# --------------------------------------------------------------------------
# Typed runtime state
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class Lease:
    iaid: int
    network: str
    preferred: int
    valid: int
    # Prefix Exclude (RFC 6603): a subnet of ``network`` that must not be used.
    excluded: str | None = None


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


@dataclass(frozen=True)
class Issue:
    message: str
    # Transient issues resolve by themselves; the reconciler keeps retrying.
    transient: bool = False


@dataclass(frozen=True)
class Deprecated:
    """A withdrawn prefix still announced with zero lifetimes (RFC 7084 L-13)."""

    device: str
    network: str
    until: int


@dataclass(frozen=True)
class LeaseSnapshot:
    """What dhcpcd's last confirmed Reply granted, anchored to the boot clock."""

    mtime_ns: int
    prefixes: tuple[Lease, ...] = ()
    addresses: tuple[Lease, ...] = ()
    refused: tuple[tuple[int, int], ...] = ()
    errors: tuple[tuple[int, tuple[str, ...]], ...] = ()


@dataclass(frozen=True)
class RaRecord:
    """What was last written and signalled to radvd. Not wire observation."""

    key: str
    written: float  # CLOCK_MONOTONIC
    prefixes: tuple[tuple[str, str], ...]
    default_route: bool
    signalled_pid: int | None = None
    signalled: float | None = None


@dataclass
class State:
    generation: int = 0
    lease: LeaseSnapshot | None = None
    allocations: list[Allocation] = field(default_factory=list)
    installing: list[Allocation] = field(default_factory=list)
    deprecated: list[Deprecated] = field(default_factory=list)
    issues: dict[int, list[Issue]] = field(default_factory=dict)
    ra: RaRecord | None = None
    reason: str | None = None
    recheck_lease: bool = False
    stray: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def to_json(self) -> str:
        return json.dumps(
            {
                "version": STATE_VERSION,
                "generation": self.generation,
                "lease": asdict(self.lease) if self.lease else None,
                "allocations": [asdict(item) for item in self.allocations],
                "installing": [asdict(item) for item in self.installing],
                "deprecated": [asdict(item) for item in self.deprecated],
                "issues": {
                    str(iaid): [asdict(issue) for issue in items]
                    for iaid, items in sorted(self.issues.items())
                },
                "ra": asdict(self.ra) if self.ra else None,
                "reason": self.reason,
                "recheck_lease": self.recheck_lease,
                "stray": self.stray,
                "notes": self.notes[-8:],
            },
            sort_keys=True,
        )

    @classmethod
    def from_json(cls, text: str) -> State:
        data = json.loads(text)
        if not isinstance(data, dict) or data.get("version") != STATE_VERSION:
            raise ValueError("unsupported DHCPv6-PD runtime state version")
        lease = data["lease"]
        ra = data["ra"]
        state = cls(
            generation=_uint(data["generation"], 63),
            lease=_lease_snapshot(lease) if lease is not None else None,
            allocations=[Allocation(**item) for item in _list(data["allocations"])],
            installing=[Allocation(**item) for item in _list(data["installing"])],
            deprecated=[Deprecated(**item) for item in _list(data["deprecated"])],
            issues={
                int(iaid): [Issue(**issue) for issue in _list(items)]
                for iaid, items in dict(data["issues"]).items()
            },
            ra=RaRecord(
                key=_text(ra["key"]),
                written=float(ra["written"]),
                prefixes=tuple((_text(a), _text(b)) for a, b in ra["prefixes"]),
                default_route=_flag(ra["default_route"]),
                signalled_pid=ra["signalled_pid"],
                signalled=ra["signalled"],
            )
            if ra is not None
            else None,
            reason=_optional_text(data["reason"]),
            recheck_lease=_flag(data["recheck_lease"]),
            stray=[_text(item) for item in _list(data["stray"])],
            notes=[_text(item) for item in _list(data["notes"])],
        )
        return state


def _lease_snapshot(data: Mapping[str, Any]) -> LeaseSnapshot:
    return LeaseSnapshot(
        mtime_ns=_uint(data["mtime_ns"], 63),
        prefixes=tuple(Lease(**item) for item in _list(data["prefixes"])),
        addresses=tuple(Lease(**item) for item in _list(data["addresses"])),
        refused=tuple((int(a), int(b)) for a, b in data["refused"]),
        errors=tuple(
            (int(iaid), tuple(_text(message) for message in messages))
            for iaid, messages in data["errors"]
        ),
    )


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


def write_file(path: Path, contents: str, mode: int = 0o600) -> None:
    descriptor, name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    temporary = Path(name)
    try:
        with os.fdopen(descriptor, "w") as file:
            file.write(contents)
            file.flush()
            os.fchmod(file.fileno(), mode)
            os.fsync(file.fileno())
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


@contextmanager
def locked(timeout: float = LOCK_TIMEOUT) -> Iterator[None]:
    """Serialize every read-modify-write of the runtime state and radvd files.

    Hooks, the reconciler and radvd's ExecStartPre are separate processes. The
    lock is advisory and held only for one reconciliation. Nothing waits for a
    unit job while holding it: systemctl is only called with --no-block.
    """
    RUNTIME.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(RUNTIME / "lock", os.O_CREAT | os.O_RDWR, 0o600)
    try:
        deadline = time.monotonic() + timeout
        while True:
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise TimeoutError("timed out waiting for the DHCPv6-PD lock")
                time.sleep(0.05)
        yield
    finally:
        os.close(descriptor)


def load_state() -> State:
    """Read the runtime state. Loss or corruption never blocks convergence.

    Leases, journal and RA record are rebuilt from the kernel and the next
    dhcpcd event. The unreadable file is kept once for diagnosis.
    """
    path = RUNTIME / "state.json"
    try:
        text = path.read_text()
    except FileNotFoundError:
        return State()
    try:
        return State.from_json(text)
    except (ValueError, KeyError, TypeError, AttributeError) as error:
        path.replace(RUNTIME / "state.json.corrupt")
        state = State()
        state.notes.append(f"runtime state discarded ({error}); rebuilt from the host")
        return state


def peek_state() -> tuple[State, str | None]:
    """Read the state for observation only: nothing is moved or rewritten."""
    try:
        text = (RUNTIME / "state.json").read_text()
    except FileNotFoundError:
        return State(), None
    try:
        return State.from_json(text), None
    except (ValueError, KeyError, TypeError, AttributeError) as error:
        return (
            State(),
            f"runtime state unreadable ({error}); the reconciler rebuilds it",
        )


def save_state(state: State) -> None:
    write_file(RUNTIME / "state.json", state.to_json())


# --------------------------------------------------------------------------
# DHCPv6 Reply parsing
# --------------------------------------------------------------------------


def _options(packet: bytes) -> Iterator[tuple[int, bytes]]:
    while packet:
        if len(packet) < 4:
            raise ValueError("truncated DHCPv6 option header")
        code, size = struct.unpack_from("!HH", packet)
        if len(packet) < 4 + size:
            raise ValueError("truncated DHCPv6 option")
        yield code, packet[4 : 4 + size]
        packet = packet[4 + size :]


def excluded_prefix(delegated: IPv6Network, option: bytes) -> IPv6Network:
    """Decode OPTION_PD_EXCLUDE (RFC 6603 section 4.2) inside ``delegated``."""
    if not 2 <= len(option) <= 17:
        raise ValueError("malformed Prefix Exclude option")
    length = option[0]
    base = delegated.prefixlen
    if not base < length <= 128:
        raise ValueError("Prefix Exclude length outside the delegated prefix")
    needed = (length - base + 7) // 8
    if len(option) != 1 + needed:
        raise ValueError("Prefix Exclude subnet ID has the wrong size")
    # The subnet ID is the excluded prefix left-shifted by ``base`` bits and
    # zero padded to an octet boundary.
    value = int.from_bytes(option[1:], "big") << (128 - 8 * needed)
    if value & ((1 << (128 - (length - base))) - 1):
        raise ValueError("Prefix Exclude subnet ID has nonzero padding")
    return IPv6Network(
        (IPv6Address(int(delegated.network_address) | value >> base), length)
    )


def _lease(
    iaid: int,
    raw: bytes,
    length: int,
    preferred: int,
    valid: int,
    acquired: int,
    excluded: str | None = None,
) -> Lease:
    address = IPv6Address(raw)
    if address.is_multicast or address.is_link_local or address.is_unspecified:
        raise ValueError("unusable DHCPv6 address or prefix")
    # RFC 8415 sections 21.6 and 21.22: discard when preferred exceeds valid.
    if preferred > valid:
        raise ValueError("preferred lifetime exceeds valid lifetime")
    return Lease(
        iaid,
        str(IPv6Network((address, length), strict=False)),
        INFINITE if preferred == INFINITE else acquired + preferred,
        INFINITE if valid == INFINITE else acquired + valid,
        excluded,
    )


def _prefix_lease(iaid: int, option: bytes, acquired: int) -> Lease:
    if len(option) < 25:
        raise ValueError("truncated DHCPv6 IA Prefix")
    preferred, valid, length, raw = struct.unpack_from("!IIB16s", option)
    excluded: str | None = None
    seen_exclude = False
    for code, nested in _options(option[25:]):
        if code == 67:
            if seen_exclude:
                raise ValueError("duplicate Prefix Exclude option")
            seen_exclude = True
            excluded = str(
                excluded_prefix(
                    IPv6Network((IPv6Address(raw), length), strict=False), nested
                )
            )
        elif code == 13:
            if len(nested) < 2:
                raise ValueError("truncated DHCPv6 Status Code")
            if int.from_bytes(nested[:2], "big"):
                raise ValueError("IA Prefix carries a failure status")
    return _lease(iaid, raw, length, preferred, valid, acquired, excluded)


def _address_lease(option: bytes, acquired: int) -> Lease:
    if len(option) < 24:
        raise ValueError("truncated DHCPv6 IA Address")
    raw, preferred, valid = struct.unpack_from("!16sII", option)
    return _lease(0, raw, 128, preferred, valid, acquired)


@dataclass(frozen=True)
class ParsedReply:
    prefixes: tuple[Lease, ...]
    addresses: tuple[Lease, ...]
    refused: tuple[tuple[int, int], ...]
    errors: tuple[tuple[int, tuple[str, ...]], ...]


def parse_lease(packet: bytes, acquired: int) -> ParsedReply:
    """Read the Reply dhcpcd persisted before invoking its lifecycle hook.

    In 10.1.0 the indexed hook environment can group IAPREFIX fields under the
    wrong IAID. The packet preserves the actual association nesting.

    A message that cannot be framed is unusable and raises. Anything narrower
    is isolated: one invalid prefix, status or malformed association is dropped
    and reported without disturbing the other associations or prefixes.
    """
    if len(packet) < 4 or packet[0] != 7:
        raise ValueError("invalid DHCPv6 Reply header")
    prefixes: list[Lease] = []
    addresses: list[Lease] = []
    refused: dict[int, int] = {}
    errors: dict[int, list[str]] = {}
    seen: dict[tuple[int, int], int] = {}
    wanted = []
    for code, association in _options(packet[4:]):
        if code not in (3, 25):
            continue
        if len(association) < 12:
            errors.setdefault(-1, []).append("truncated identity association")
            continue
        iaid = int.from_bytes(association[:4], "big")
        seen[(code, iaid)] = seen.get((code, iaid), 0) + 1
        wanted.append((code, iaid, association))
    for code, iaid, association in wanted:
        report = iaid if code == 25 else -1
        if seen[(code, iaid)] > 1:
            errors.setdefault(report, []).append("duplicate identity association")
            continue
        found: list[Lease] = []
        status = 0
        try:
            for kind, option in _options(association[12:]):
                if kind == 13:
                    if len(option) < 2:
                        raise ValueError("truncated DHCPv6 Status Code")
                    status = int.from_bytes(option[:2], "big")
                elif (code, kind) in ((25, 26), (3, 5)):
                    try:
                        found.append(
                            _prefix_lease(iaid, option, acquired)
                            if code == 25
                            else _address_lease(option, acquired)
                        )
                    except ValueError as error:
                        errors.setdefault(report, []).append(
                            f"ignored invalid DHCPv6 option ({error})"
                        )
        except ValueError as error:
            errors.setdefault(report, []).append(f"association dropped ({error})")
            continue
        if status:
            if code == 25:
                refused[iaid] = status
            else:
                errors.setdefault(-1, []).append(f"IA_NA status code {status}")
            continue
        (prefixes if code == 25 else addresses).extend(found)
    return ParsedReply(
        tuple(prefixes),
        tuple(addresses),
        tuple(sorted(refused.items())),
        tuple((iaid, tuple(messages)) for iaid, messages in sorted(errors.items())),
    )


def remaining(deadline: int, instant: int) -> int:
    return INFINITE if deadline == INFINITE else max(0, deadline - instant)


# --------------------------------------------------------------------------
# Kernel observation
# --------------------------------------------------------------------------


def link_snapshot() -> dict[str, dict[str, Any]]:
    links = json.loads(command("/usr/sbin/ip", "-6", "-j", "address", "show"))
    return {link["ifname"]: link for link in links}


@dataclass(frozen=True)
class Routes:
    connected: frozenset[tuple[str, str]]
    upstream_default: bool


def route_snapshot(wan: str) -> Routes:
    routes = json.loads(
        command("/usr/sbin/ip", "-6", "-j", "route", "show", "table", "main")
    )
    connected = frozenset(
        (route["dev"], route["dst"])
        for route in routes
        if route.get("protocol") == "kernel" and "dev" in route and "dst" in route
    )
    default = any(
        route.get("dst") == "default"
        and route.get("dev") == wan
        and "linkdown" not in route.get("flags", ())
        for route in routes
    )
    return Routes(connected, default)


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


# --------------------------------------------------------------------------
# Allocation
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class AllocationPlan:
    allocations: tuple[Allocation, ...]
    issues: Mapping[int, tuple[Issue, ...]]
    # (iaid, device) pairs that could not be built yet for a transient reason.
    # An address already installed for one of them is left alone, not removed.
    pending: frozenset[tuple[int, str]] = frozenset()


def allocate(
    policy: Policy,
    snapshot: LeaseSnapshot | None,
    links: Mapping[str, dict[str, Any]],
    instant: int,
) -> AllocationPlan:
    """Apply the fixed SLA mapping to every valid prefix of each association.

    An address needs only the link to exist, and the link-local address when the
    suffix is derived from it. Carrier is not required: the kernel keeps the
    address and radvd follows the link by itself. Router advertisements wait for
    DAD and the connected route separately (see ``reconcile``).
    """
    issues: dict[int, list[Issue]] = {}
    pending: set[tuple[int, str]] = set()

    def report(iaid: int, message: str, *, transient: bool = False) -> None:
        issues.setdefault(iaid, []).append(Issue(message, transient))

    associations = {ia.iaid: ia for ia in policy.associations}
    foreign = [
        IPv6Interface((item["local"], item["prefixlen"])).network
        for link in links.values()
        for item in usable_addresses(link)
        if item["scope"] == "global" and not owned_address(item)
    ]
    leases = snapshot.prefixes if snapshot else ()
    active = [
        (IPv6Network(lease.network), lease)
        for lease in leases
        if remaining(lease.valid, instant) and lease.iaid in associations
    ]
    allocations: list[Allocation] = []
    for index, (network, lease) in enumerate(active):
        if any(
            network.overlaps(other)
            for pos, (other, _) in enumerate(active)
            if pos != index
        ):
            report(lease.iaid, f"overlapping delegated prefix {network}")
            continue
        if any(network.overlaps(other) for other in foreign):
            report(lease.iaid, f"{network} overlaps existing IPv6 addressing")
            continue
        targets = associations[lease.iaid].subnets
        if network.prefixlen > 64 or any(
            sub.sla_id.bit_length() > 64 - network.prefixlen for sub in targets
        ):
            report(
                lease.iaid, f"{network} cannot fit the configured downstream SLA IDs"
            )
            continue
        excluded = IPv6Network(lease.excluded) if lease.excluded else None
        for sub in targets:
            base = int(network.network_address) | (sub.sla_id << 64)
            if excluded is not None and IPv6Network((IPv6Address(base), 64)).overlaps(
                excluded
            ):
                report(
                    lease.iaid,
                    f"{sub.interface}: {IPv6Network((IPv6Address(base), 64))} "
                    f"is excluded by the server ({excluded})",
                )
                continue
            link = links.get(sub.device)
            if link is None:
                report(lease.iaid, f"{sub.interface}: link is absent", transient=True)
                pending.add((lease.iaid, sub.device))
                continue
            suffix = sub.suffix
            if not suffix:
                local = _local_link_address(link)
                if local is None:
                    report(
                        lease.iaid,
                        f"{sub.interface}: waiting for a usable link-local address",
                        transient=True,
                    )
                    pending.add((lease.iaid, sub.device))
                    continue
                suffix = int(local) & ((1 << 64) - 1)
            allocations.append(
                Allocation(
                    lease.iaid,
                    sub.device,
                    str(IPv6Interface((base | suffix, 64))),
                    link["ifindex"],
                    lease.preferred,
                    lease.valid,
                )
            )
    wan = links.get(policy.device)
    if not policy.prefix_only and snapshot and wan is not None:
        for lease in snapshot.addresses:
            if remaining(lease.valid, instant):
                address = IPv6Interface(lease.network)
                if any(address.ip in prefix for prefix, _ in active):
                    continue
                allocations.append(
                    Allocation(
                        -1,
                        policy.device,
                        str(address),
                        wan["ifindex"],
                        lease.preferred,
                        lease.valid,
                    )
                )
    return AllocationPlan(
        tuple(allocations),
        {iaid: tuple(items) for iaid, items in issues.items()},
        frozenset(pending),
    )


# --------------------------------------------------------------------------
# Router advertisements
# --------------------------------------------------------------------------


def _lifetime(deadline: int, instant: int) -> str:
    return "forever" if deadline == INFINITE else str(remaining(deadline, instant))


def radvd_key(
    announced: list[tuple[str, str, int, int]],
    deprecated: list[Deprecated],
    policy: Policy,
    default_route: bool,
) -> str:
    """Identify an RA configuration by deadlines, not by the countdown values.

    Rendered lifetimes shrink every second; only a change of the prefix set, a
    renewed deadline, a deprecation or the default route warrants a reload.
    """
    return hashlib.sha256(
        json.dumps(
            [
                sorted(announced),
                sorted((item.device, item.network, item.until) for item in deprecated),
                list(policy.ra),
                default_route,
            ]
        ).encode()
    ).hexdigest()


def render_radvd(
    policy: Policy,
    announced: list[tuple[str, str, int, int]],
    deprecated: list[Deprecated],
    default_route: bool,
    instant: int,
) -> str:
    """The radvd configuration for the prefixes that are currently usable.

    The router advertises itself as a default router only while it has both a
    prefix on the link and an upstream default route (RFC 7084 G-4, L-4).
    Withdrawn prefixes are announced with zero lifetimes for a bounded time
    (L-13) so one interface's change never disturbs another interface.
    """
    contents: list[str] = [MARKER]
    for device in policy.ra:
        prefixes = [item for item in announced if item[0] == device]
        withdrawn = [item for item in deprecated if item.device == device]
        lifetime = ROUTER_LIFETIME if prefixes and default_route else 0
        contents.extend(
            (
                f"interface {device} {{",
                "  IgnoreIfMissing on;",
                "  AdvSendAdvert on;",
                f"  MinRtrAdvInterval {MIN_RA_INTERVAL};",
                f"  MaxRtrAdvInterval {MAX_RA_INTERVAL};",
                f"  AdvDefaultLifetime {lifetime};",
            )
        )
        for _, network, preferred, valid in sorted(prefixes):
            valid_text = _lifetime(valid, instant).replace("forever", "infinity")
            preferred_text = _lifetime(preferred, instant).replace(
                "forever", "infinity"
            )
            contents.extend(
                (
                    f"  prefix {network} {{",
                    f"    AdvValidLifetime {valid_text};",
                    f"    AdvPreferredLifetime {preferred_text};",
                    "    AdvOnLink on;",
                    "    AdvAutonomous on;",
                    "    DecrementLifetimes on;",
                    "    DeprecatePrefix on;",
                    "  };",
                )
            )
        for item in sorted(withdrawn, key=lambda value: value.network):
            contents.extend(
                (
                    f"  prefix {item.network} {{",
                    "    AdvValidLifetime 0;",
                    "    AdvPreferredLifetime 0;",
                    "    AdvOnLink on;",
                    "    AdvAutonomous on;",
                    "    DecrementLifetimes off;",
                    "    DeprecatePrefix off;",
                    "  };",
                )
            )
        contents.append("};")
    return "\n".join(contents) + "\n"


def install_radvd(text: str) -> None:
    """Validate then atomically publish the configuration radvd will read.

    The file is world readable: radvd rereads it on reload after dropping to
    its own user. It holds only the prefixes being advertised.
    """
    pending = RUNTIME / "radvd.pending"
    write_file(pending, text, 0o644)
    try:
        command("/usr/sbin/radvd", "--configtest", "-C", str(pending))
        os.replace(pending, RUNTIME / "radvd.conf")
    finally:
        pending.unlink(missing_ok=True)


def radvd_main() -> tuple[int | None, float]:
    """radvd's main PID (None when it is not running) and seconds since it started."""
    output = command(
        "/usr/bin/systemctl",
        "show",
        "-p",
        "MainPID",
        "-p",
        "ExecMainStartTimestampMonotonic",
        RA_UNIT,
    )
    values = dict(line.split("=", 1) for line in output.splitlines() if "=" in line)
    pid = int(values.get("MainPID", "0") or 0)
    started = int(values.get("ExecMainStartTimestampMonotonic", "0") or 0) / 1e6
    return (pid or None), time.monotonic() - started


def _reload_radvd(state: State, *, supervise: bool) -> bool:
    """Make a running radvd read the last configuration written; True if deferred.

    Goes through systemd and never waits on a unit job: the caller holds the
    state lock, and radvd's ExecStartPre takes it. radvd installs its SIGHUP
    handler only after it has set its interfaces up, so a signal to a process
    that has just started would kill it: that reload waits a moment. Only the
    daemon starts radvd; a dhcpcd stop hook must not undo a deliberate stop.
    """
    record = state.ra
    assert record is not None
    pid, age = radvd_main()
    if pid is None:
        if supervise:
            command("/usr/bin/systemctl", "--no-block", "start", RA_UNIT)
        return False
    if record.signalled_pid == pid and (record.signalled or 0) >= record.written:
        return False
    if time.monotonic() - age >= record.written:
        return False  # radvd started after the write: it read this configuration
    if age < RADVD_SETTLE:
        return True
    command(
        "/usr/bin/systemctl",
        "--no-block",
        "kill",
        "--kill-whom=main",
        "--signal=HUP",
        RA_UNIT,
    )
    state.ra = RaRecord(
        record.key,
        record.written,
        record.prefixes,
        record.default_route,
        pid,
        time.monotonic(),
    )
    return False


def ra_config(policy: Policy) -> None:
    """ExecStartPre of the RA unit: publish the configuration for current state."""
    with locked():
        state = load_state()
        instant = now()
        links = link_snapshot()
        routes = route_snapshot(policy.device)
        announced = _announced(policy, state, links, routes, instant)
        text = render_radvd(
            policy, announced, state.deprecated, routes.upstream_default, instant
        )
        install_radvd(text)
        state.ra = RaRecord(
            radvd_key(announced, state.deprecated, policy, routes.upstream_default),
            time.monotonic(),
            tuple((device, network) for device, network, _, _ in announced),
            routes.upstream_default,
        )
        save_state(state)


def _announced(
    policy: Policy,
    state: State,
    links: Mapping[str, dict[str, Any]],
    routes: Routes,
    instant: int,
) -> list[tuple[str, str, int, int]]:
    """Prefixes radvd may advertise: installed, out of DAD, routed, preferred."""
    announced = []
    for item in state.allocations:
        if item.device not in policy.ra or item.iaid == -1:
            continue
        actual = find_address(item, links)
        network = IPv6Interface(item.address).network
        if (
            actual is not None
            and owned_address(actual)
            and not (actual.get("tentative") or actual.get("dadfailed"))
            and (item.device, str(network)) in routes.connected
            and remaining(item.preferred, instant)
        ):
            announced.append((item.device, str(network), item.preferred, item.valid))
    return announced


# --------------------------------------------------------------------------
# Reconciliation
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class Outcome:
    """How soon the reconciler should look again."""

    converged: bool
    wake: float


def _written_this_boot(modified: float) -> bool:
    """Whether a file was written after the system booted (clock permitting)."""
    booted = time.time() - time.clock_gettime(time.CLOCK_BOOTTIME)
    return modified >= booted - 2


def _learn_lease(policy: Policy, state: State, reason: str) -> bool:
    """Record dhcpcd's Reply from its lease file, anchored to the boot clock.

    Returns whether the lease is now known. An unreadable file (an unfinished
    write, or bytes that cannot be framed) keeps what was known and is retried;
    it is not mistaken for the end of the lease.
    """
    try:
        with policy.lease_file.open("rb") as file:
            packet = file.read(65536)
            mtime_ns = os.fstat(file.fileno()).st_mtime_ns
    except FileNotFoundError:
        state.lease = None
        return False
    skew = time.time() - mtime_ns / 1e9
    if skew < -FUTURE_SLACK:
        # The clock went backwards since dhcpcd wrote the file. Its age cannot
        # be told, and guessing zero would extend the lease beyond the grant.
        state.notes.append(
            f"{reason}: lease file is dated in the future; waiting for a Reply "
            "dhcpcd writes with a trustworthy clock"
        )
        return False
    age = max(0, int(skew))
    try:
        parsed = parse_lease(packet, now() - age)
    except ValueError as error:
        state.notes.append(f"{reason}: lease file unreadable ({error})")
        state.recheck_lease = True
        return False
    state.lease = LeaseSnapshot(
        mtime_ns, parsed.prefixes, parsed.addresses, parsed.refused, parsed.errors
    )
    state.recheck_lease = False
    return True


def _sync_lease(policy: Policy, state: State, reason: str | None) -> None:
    """Bring the known lease in line with dhcpcd's lease file.

    dhcpcd rewrites the file in place and unlinks it only when it abandons the
    lease (expiry, release, an unusable stored lease). Carrier loss, a stop or a
    crash leave it, and so leave the lease: its lifetimes keep counting down.
    """
    if reason in ACQUIRED:
        _learn_lease(policy, state, reason)
        return
    if reason in RECHECK:
        state.recheck_lease = True
    elif reason is None:
        # A daemon pass is the recheck an event asked for; a failed read below
        # sets the flag again.
        state.recheck_lease = False
    try:
        modified = os.stat(policy.lease_file)
    except FileNotFoundError:
        state.lease = None
        state.recheck_lease = False
        return
    except OSError:
        return
    if state.lease is None:
        # The state was lost. A lease dhcpcd wrote during this boot was confirmed
        # by the server; one from an earlier boot waits for dhcpcd to confirm it.
        if _written_this_boot(modified.st_mtime) and _learn_lease(
            policy, state, "recovery"
        ):
            state.notes.append(
                "lease recovered from dhcpcd's lease file after the runtime "
                "state was lost"
            )
    elif modified.st_mtime_ns != state.lease.mtime_ns:
        # A newer Reply whose hook was missed.
        _learn_lease(policy, state, "audit")


def reconcile(
    policy: Policy,
    state: State,
    reason: str | None = None,
    *,
    supervise: bool = False,
) -> Outcome:
    """One idempotent pass; the caller holds the lock and saves the state."""
    instant = now()
    if reason is not None:
        state.reason = reason
    _sync_lease(policy, state, reason)
    links = link_snapshot()
    routes = route_snapshot(policy.device)
    plan = allocate(policy, state.lease, links, instant)
    issues = {iaid: list(items) for iaid, items in plan.issues.items()}

    journal = {item.key: item for item in (*state.allocations, *state.installing)}
    wanted: dict[tuple[str, str, int], Allocation] = {}
    for item in plan.allocations:
        actual = find_address(item, links)
        if actual is not None and not owned_address(actual):
            issues.setdefault(item.iaid, []).append(
                Issue(f"{item.device}: address already owned by another agent")
            )
        else:
            # A matching address that carries our protocol but is missing from
            # the journal is ours by construction: adopt it.
            wanted[item.key] = item

    state.installing = list({**journal, **wanted}.values())
    save_state(state)
    retry: list[Allocation] = []
    kept: list[Allocation] = []
    retired: list[Allocation] = []
    touched = False
    for key in sorted(journal.keys() - wanted.keys()):
        item = journal[key]
        actual = find_address(item, links)
        if (item.iaid, item.device) in plan.pending and remaining(item.valid, instant):
            # Not built again yet (link or link-local pending): keep what exists.
            kept.append(item)
        elif actual is None:
            retired.append(item)
        elif not owned_address(actual):
            state.notes.append(
                f"{item.device}: {item.address} is no longer ours; left in place"
            )
        else:
            touched = True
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
                retired.append(item)
            except subprocess.SubprocessError:
                issues.setdefault(item.iaid, []).append(
                    Issue(f"{item.device}: retired address removal failed", True)
                )
                retry.append(item)
    for item in wanted.values():
        actual = find_address(item, links)
        if actual is not None and _lifetimes_match(actual, item, instant):
            kept.append(item)
            continue
        touched = True
        try:
            command(
                "/usr/sbin/ip",
                "-6",
                "address",
                "change" if actual is not None else "add",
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
            issues.setdefault(item.iaid, []).append(
                Issue(f"{item.device}: IPv6 address installation failed", True)
            )
            retry.append(item)
        else:
            kept.append(item)
    state.allocations = kept
    state.installing = retry
    if touched:
        # What radvd may announce depends on what the kernel now holds, DAD
        # state and connected routes included.
        links = link_snapshot()
        routes = route_snapshot(policy.device)

    # Withdrawn prefixes stay announced, deprecated, for a bounded time.
    still = {(item.device, str(IPv6Interface(item.address).network)) for item in kept}
    deprecated = [
        item
        for item in state.deprecated
        if item.until > instant and (item.device, item.network) not in still
    ]
    known = {(item.device, item.network) for item in deprecated}
    for item in retired:
        network = str(IPv6Interface(item.address).network)
        if (
            item.device in policy.ra
            and item.iaid != -1
            and (item.device, network) not in still
            and (item.device, network) not in known
            and remaining(item.valid, instant)
        ):
            deprecated.append(
                Deprecated(
                    item.device,
                    network,
                    min(
                        item.valid
                        if item.valid != INFINITE
                        else instant + DEPRECATION_WINDOW,
                        instant + DEPRECATION_WINDOW,
                    ),
                )
            )
            known.add((item.device, network))
    state.deprecated = deprecated

    # Strays: our protocol on a managed link, but in neither journal nor plan.
    owned = {item.key for item in kept}
    state.stray = sorted(
        f"{name}: {IPv6Interface((entry['local'], entry['prefixlen']))}"
        for name, link in links.items()
        if name in policy.lan_devices or name == policy.device
        for entry in link["addr_info"]
        if owned_address(entry)
        and (
            name,
            str(IPv6Interface((entry["local"], entry["prefixlen"]))),
            link["ifindex"],
        )
        not in owned
    )

    # radvd: pending DAD or a missing connected route is transient, not an error.
    deferred = False
    if policy.ra:
        announced = _announced(policy, state, links, routes, instant)
        usable = {(device, network) for device, network, _, _ in announced}
        for item in kept:
            network = str(IPv6Interface(item.address).network)
            if (
                item.device in policy.ra
                and item.iaid != -1
                and (item.device, network) not in usable
                and remaining(item.preferred, instant)
            ):
                issues.setdefault(item.iaid, []).append(
                    Issue(
                        f"{item.device}: {network} not yet announced "
                        "(DAD or connected route pending)",
                        True,
                    )
                )
        ra_key = radvd_key(announced, state.deprecated, policy, routes.upstream_default)
        if (
            state.ra is None
            or state.ra.key != ra_key
            or not (RUNTIME / "radvd.conf").exists()
        ):
            install_radvd(
                render_radvd(
                    policy,
                    announced,
                    state.deprecated,
                    routes.upstream_default,
                    instant,
                )
            )
            state.ra = RaRecord(
                ra_key,
                time.monotonic(),
                tuple((device, network) for device, network, _, _ in announced),
                routes.upstream_default,
            )
        deferred = _reload_radvd(state, supervise=supervise)

    state.issues = issues
    state.generation += 1
    save_state(state)

    transient = deferred or any(
        issue.transient for items in issues.values() for issue in items
    )
    wake = AUDIT_INTERVAL
    deadlines = [
        deadline
        for item in kept
        for deadline in (item.preferred, item.valid)
        if deadline != INFINITE and deadline > instant
    ] + [item.until for item in state.deprecated]
    if deadlines:
        wake = min(wake, max(1.0, min(deadlines) - instant))
    if state.recheck_lease:
        wake = min(wake, 2.0)
    return Outcome(not (transient or retry or state.recheck_lease), wake)


def _lifetimes_match(actual: Mapping[str, Any], item: Allocation, instant: int) -> bool:
    """Whether the kernel already counts down what the lease grants."""
    for field_name, deadline in (
        ("valid_life_time", item.valid),
        ("preferred_life_time", item.preferred),
    ):
        wanted = INFINITE if deadline == INFINITE else remaining(deadline, instant)
        current = actual.get(field_name)
        if current is None:
            return False
        if wanted == INFINITE or current == INFINITE:
            if wanted != current:
                return False
        elif abs(int(current) - wanted) > ADDRESS_TOLERANCE:
            return False
    return True


def reconcile_once(
    policy: Policy, reason: str | None = None, *, supervise: bool = False
) -> Outcome:
    with locked():
        state = load_state()
        return reconcile(policy, state, reason, supervise=supervise)


def retire(policy: Policy) -> None:
    """Remove every address Kavernis installed and forget the runtime state.

    Used when the configuration is withdrawn. Only journaled addresses that
    still carry our protocol are removed; anything else is left in place.
    """
    with locked():
        state = load_state()
        links = link_snapshot()
        failures = []
        for item in {
            i.key: i for i in (*state.allocations, *state.installing)
        }.values():
            actual = find_address(item, links)
            if actual is None or not owned_address(actual):
                continue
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
                failures.append(f"{item.device} {item.address}")
        if failures:
            raise ValueError("could not retire " + ", ".join(failures))
        for name in ("state.json", "radvd.conf", "radvd.pending"):
            (RUNTIME / name).unlink(missing_ok=True)


# --------------------------------------------------------------------------
# Reconciler daemon
# --------------------------------------------------------------------------

RTMGRP_LINK = 0x1
RTMGRP_IPV6_IFADDR = 0x100
RTMGRP_IPV6_ROUTE = 0x400


def _netlink() -> socket.socket | None:
    try:
        sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0)
        sock.bind((0, RTMGRP_LINK | RTMGRP_IPV6_IFADDR | RTMGRP_IPV6_ROUTE))
        sock.setblocking(False)
        return sock
    except OSError:
        return None


def watch(
    policy: Policy, monitor: socket.socket | None = None, passes: int | None = None
) -> None:
    """Reconcile on rtnetlink events and deadlines until told to stop.

    ``monitor`` and ``passes`` exist so a test can drive the loop; the daemon
    opens the netlink socket itself and runs until SIGTERM. This is the only
    place that starts radvd. A signal wakes the wait through a pipe: a Python
    handler that merely sets a flag does not interrupt ``select`` or ``sleep``,
    which would leave ``systemctl stop`` waiting out the audit interval.
    """
    stopping = False
    wake_read, wake_write = socket.socketpair()
    wake_read.setblocking(False)
    wake_write.setblocking(False)

    def stop(*_: object) -> None:
        nonlocal stopping
        stopping = True

    previous = (
        signal.signal(signal.SIGTERM, stop),
        signal.signal(signal.SIGINT, stop),
    )
    previous_fd = signal.set_wakeup_fd(wake_write.fileno(), warn_on_full_buffer=False)
    if monitor is None:
        monitor = _netlink()
    waiting: list[socket.socket] = (
        [wake_read] if monitor is None else [wake_read, monitor]
    )
    delay = RETRY_FIRST
    completed = 0
    try:
        while not stopping and (passes is None or completed < passes):
            completed += 1
            try:
                outcome = reconcile_once(policy, supervise=True)
            except (
                OSError,
                ValueError,
                KeyError,
                subprocess.SubprocessError,
                TimeoutError,
            ) as error:
                print(f"Kavernis DHCPv6-PD: reconcile failed: {error}", file=sys.stderr)
                outcome = Outcome(False, delay)
            if stopping or (passes is not None and completed >= passes):
                break
            delay = RETRY_FIRST if outcome.converged else min(delay * 2, RETRY_MAX)
            timeout = outcome.wake if outcome.converged else min(outcome.wake, delay)
            ready, _, _ = select.select(waiting, [], [], timeout)
            if wake_read in ready:
                break
            if monitor is not None and monitor in ready:
                # Coalesce a burst of events into one pass.
                time.sleep(0.25)
                _drain(monitor)
    finally:
        signal.set_wakeup_fd(previous_fd)
        signal.signal(signal.SIGTERM, previous[0])
        signal.signal(signal.SIGINT, previous[1])
        wake_read.close()
        wake_write.close()


def _drain(monitor: socket.socket) -> None:
    """Discard queued netlink messages. An overflow (ENOBUFS) only means that a
    burst was lost, which the pass that follows makes up for."""
    try:
        while monitor.recv(65536):
            pass
    except OSError:
        pass


# --------------------------------------------------------------------------
# dhcpcd client lifecycle
# --------------------------------------------------------------------------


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


def client_duid(policy: Policy) -> str:
    kind = policy.duid
    if kind == "raw":
        return str(policy.raw_duid)
    if kind in {"auto", "uuid"}:
        machine = MACHINE_ID.read_text().strip()
        if not re.fullmatch(r"[0-9a-f]{32}", machine) or int(machine, 16) == 0:
            raise ValueError(
                "a stable /etc/machine-id is required for DHCPv6 DUID-UUID"
            )
        return (
            b"\x00\x04" + uuid5(NAMESPACE_OID, f"kavernis-dhcpv6:{machine}").bytes
        ).hex(":")
    mac_address = SYS_NET / policy.device / "address"
    mac = bytes.fromhex(mac_address.read_text().strip().replace(":", ""))
    if len(mac) != 6 or not any(mac):
        raise ValueError("DUID-LL and DUID-LLT require an Ethernet WAN MAC address")
    if kind == "ll":
        return (b"\x00\x03\x00\x01" + mac).hex(":")
    # The first-use timestamp belongs to the hardware identity, not to one
    # configuration, so it lives outside the per-scope lease directory.
    stamp = STATE_ROOT / f"duid-llt-{mac.hex()}"
    if not stamp.exists():
        write_file(stamp, str((int(time.time()) - 946684800) % (1 << 32)))
        directory = os.open(stamp.parent, os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    return (b"\x00\x01\x00\x01" + int(stamp.read_text()).to_bytes(4, "big") + mac).hex(
        ":"
    )


def bind_leases_to_identity(policy: Policy, duid: str) -> None:
    """Keep only leases obtained under the DHCPv6 identity about to be used.

    dhcpcd 10.1.0 starts from its stored lease without comparing the DUID that
    obtained it, and it prefers REBIND over SOLICIT for a stored delegation. An
    identity change (for example a replaced NIC under DUID-LL) would otherwise
    keep rebinding a lease the server holds for another client.
    """
    directory = policy.lease_dir
    identity = directory / "kavernis-duid"
    try:
        previous = identity.read_text().strip()
    except FileNotFoundError:
        previous = None
    if previous == duid:
        return
    for stale in directory.glob("*.lease6"):
        stale.unlink()
    write_file(identity, duid + "\n")


def start(policy: Policy) -> None:
    if Path("/proc/sys/net/ipv6/conf/all/forwarding").read_text().strip() != "1":
        raise ValueError("enable global IPv6 forwarding before starting DHCPv6-PD")
    ethernet_wan(policy.device)
    duid = client_duid(policy)
    # dhcpcd 10.1.0 silently ignores a --duid value it cannot parse and falls
    # back to its cached DUID, so the identity is never passed unchecked.
    if not re.fullmatch(r"[0-9a-f]{2}(:[0-9a-f]{2}){2,129}", duid):
        raise ValueError(f"refusing to start with a malformed DUID {duid!r}")
    bind_leases_to_identity(policy, duid)
    os.execv(
        "/usr/sbin/dhcpcd",
        [
            "/usr/sbin/dhcpcd",
            "-6",
            "-B",
            "-f",
            str(CONFIG / "dhcpcd.conf"),
            f"--duid={duid}",
        ],
    )


def handle_event(policy: Policy) -> None:
    """dhcpcd lifecycle hook. Only the WAN is watched; LANs are netlink's job."""
    device = os.environ.get("interface")
    reason = os.environ.get("reason")
    # The environment is dhcpcd's, but it is only compared and recorded, never
    # executed, and only a plain event name is accepted.
    if device != policy.device or reason is None:
        return
    if not re.fullmatch(r"[A-Z0-9]{1,16}", reason):
        return
    reconcile_once(policy, reason)


def main() -> None:
    policy = Policy.from_json((CONFIG / "policy.json").read_text())
    action = sys.argv[1] if len(sys.argv) > 1 else "event"
    if action == "start":
        start(policy)
    elif action == "watch":
        watch(policy)
    elif action == "ra-config":
        ra_config(policy)
    elif action == "reconcile":
        reconcile_once(policy)
    elif action == "retire":
        retire(policy)
    elif action == "stopped":
        # ExecStopPost: nothing is retired. The lease, the addresses and radvd's
        # countdown all outlive a stop, a crash or a restart.
        with locked():
            state = load_state()
            state.reason = "STOPPED"
            state.recheck_lease = True
            save_state(state)
    else:
        handle_event(policy)


if __name__ == "__main__":
    try:
        main()
    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        subprocess.SubprocessError,
        TimeoutError,
    ) as error:
        print(f"Kavernis DHCPv6-PD: {error}", file=sys.stderr)
        sys.exit(1)
