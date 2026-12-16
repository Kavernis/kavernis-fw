"""Persistent Ethernet policy for systemd-udevd 257."""

import hashlib
import re
from collections.abc import Mapping
from dataclasses import asdict, dataclass
from fnmatch import fnmatchcase
from pathlib import Path

from kavernis.backends.ethernet import ethernet_mac
from kavernis.backends.network_runtime import NetworkRuntimeSnapshot, RuntimeLink
from kavernis.models.device import (
    MAX_SPEED_MBPS,
    MIN_SPEED_MBPS,
    PhysicalSettings,
)
from kavernis.models.network import NetworkModel
from kavernis.rendering import render_template

LINK_FILENAME = re.compile(r"10-kavernis-([a-z][a-z0-9-]*)-([0-9a-f]{24})\.link")
NETWORK_FILENAME = re.compile(r"10-kavernis-([a-z][a-z0-9-]*)\.network")
PATH_PATTERN = r"[A-Za-z0-9_.:+-]+"
MAC_PATTERN = r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}"
_BPS_PER_MBIT = 1_000_000
_STOCK_LINK = Path("/usr/lib/systemd/network/99-default.link")
STOCK_LINK_PATHS = (str(_STOCK_LINK), "/lib/systemd/network/99-default.link")
_STOCK_LINES = (
    "[Match]",
    "OriginalName=*",
    "[Link]",
    "NamePolicy=keep kernel database onboard slot path",
    "AlternativeNamesPolicy=database onboard slot path mac",
    "MACAddressPolicy=persistent",
)
_SYSTEM_DIRECTORIES = (
    Path("/etc/systemd/network"),
    Path("/run/systemd/network"),
    Path("/usr/local/lib/systemd/network"),
    _STOCK_LINK.parent,
)


@dataclass(frozen=True)
class EthernetIdentity:
    path: str
    permanent_mac: str

    @classmethod
    def observe(cls, link: RuntimeLink | None) -> "EthernetIdentity | None":
        if (
            link is not None
            and link.ethernet_device
            and link.path
            and re.fullmatch(PATH_PATTERN, link.path)
            and (permanent := ethernet_mac(link.ethernet.permanent_mac))
        ):
            return cls(link.path, permanent)
        return None


@dataclass(frozen=True)
class EthernetBinding:
    """Hardware identities selected for this plan and what could not be proven."""

    identities: Mapping[str, EthernetIdentity]
    advisories: tuple[str, ...] = ()


@dataclass(frozen=True)
class LinkTemplateContext:
    path: str
    permanent_mac: str
    mac_address: str | None
    autonegotiation: str | None
    bits_per_second: int | None
    duplex: str | None
    wake_on_lan: str | None


def binds_hardware(settings: PhysicalSettings) -> bool:
    """Whether native policy for this device must name its hardware identity."""
    return settings.manages_link or settings.enabled is not None


def requires_binding(model: NetworkModel) -> bool:
    return any(
        isinstance(device.settings, PhysicalSettings)
        and binds_hardware(device.settings)
        for device in model.devices
    )


def _filename(identifier: str, content: str) -> str:
    digest = hashlib.sha256(content.encode()).hexdigest()[:24]
    return f"10-kavernis-{identifier}-{digest}.link"


def render_link(
    identifier: str, settings: PhysicalSettings, identity: EthernetIdentity
) -> tuple[str, str]:
    ethernet = settings.ethernet
    context = LinkTemplateContext(
        identity.path,
        identity.permanent_mac,
        settings.mac_address,
        {True: "yes", False: "no"}.get(ethernet.autonegotiation)
        if ethernet.autonegotiation is not None
        else None,
        ethernet.speed * _BPS_PER_MBIT if ethernet.speed is not None else None,
        ethernet.duplex,
        {True: "magic", False: "off"}.get(ethernet.wake_on_lan)
        if ethernet.wake_on_lan is not None
        else None,
    )
    content = render_template("network/ethernet.link.j2", asdict(context))
    return _filename(identifier, content), content


def validate_link(filename: str, content: str) -> EthernetIdentity:
    """Validate the constrained native grammar and return its exact binding."""
    name = LINK_FILENAME.fullmatch(filename)
    match = re.fullmatch(
        rf"\[Match\]\nType=ether\nPath=({PATH_PATTERN})\n"
        rf"PermanentMACAddress=({MAC_PATTERN})\n\n"
        r"\[Link\]\nNamePolicy=keep kernel database onboard slot path\n"
        r"AlternativeNamesPolicy=database onboard slot path mac\n"
        rf"(?:MACAddress=({MAC_PATTERN})\n)?"
        r"(?:AutoNegotiation=(yes|no)\n)?"
        r"(?:BitsPerSecond=([0-9]+)\n)?"
        r"(?:Duplex=(half|full)\n)?"
        r"(?:WakeOnLan=(magic|off)\n)?",
        content,
    )
    if name is None or match is None or _filename(name[1], content) != filename:
        raise ValueError(f"{filename}: invalid Ethernet artifact")
    path, permanent, mac, autoneg, speed, duplex, wake = match.groups()
    forced = speed is not None or duplex is not None
    if (
        not ethernet_mac(permanent)
        or (mac is not None and not ethernet_mac(mac))
        # A forced mode is always fully specified, and only a forced mode is.
        or (forced and autoneg != "no")
        or (autoneg == "no" and (speed is None or duplex is None))
        or (
            speed is not None
            and (
                not MIN_SPEED_MBPS * _BPS_PER_MBIT
                <= int(speed)
                <= MAX_SPEED_MBPS * _BPS_PER_MBIT
                or int(speed) % _BPS_PER_MBIT
            )
        )
        or not any((mac, autoneg, speed, duplex, wake))
    ):
        raise ValueError(f"{filename}: invalid Ethernet directives")
    return EthernetIdentity(path, permanent)


def recorded_links(
    artifacts: Mapping[str, bytes],
) -> dict[str, tuple[str, EthernetIdentity]]:
    result = {}
    for filename, content in artifacts.items():
        if match := LINK_FILENAME.fullmatch(filename):
            if match[1] in result:
                raise ValueError(f"multiple applied Ethernet artifacts for {match[1]}")
            bound = re.match(
                rf"\[Match\]\nType=ether\nPath=({PATH_PATTERN})\n"
                rf"PermanentMACAddress=({MAC_PATTERN})\n\n",
                content.decode(),
            )
            if bound is None or ethernet_mac(bound[2]) is None:
                raise ValueError(
                    f"{filename}: cannot read the recorded Ethernet identity"
                )
            result[match[1]] = filename, EthernetIdentity(bound[1], bound[2])
    return result


def recorded_identities(artifacts: Mapping[str, bytes]) -> dict[str, EthernetIdentity]:
    """Hardware identity each device's recorded native policy is bound to.

    A device is bound by its `.link`, or by its `.network` when only the
    administrative state is managed.
    """
    result = {key: identity for key, (_, identity) in recorded_links(artifacts).items()}
    for filename, content in artifacts.items():
        if (match := NETWORK_FILENAME.fullmatch(filename)) is None:
            continue
        bound = re.match(
            rf"\[Match\]\nName=[A-Za-z0-9_.:-]+\nPath=({PATH_PATTERN})\n"
            rf"PermanentMACAddress=({MAC_PATTERN})\n",
            content.decode(),
        )
        if bound is None:
            continue
        if ethernet_mac(bound[2]) is None:
            raise ValueError(f"{filename}: cannot read the recorded Ethernet identity")
        identity = EthernetIdentity(bound[1], bound[2])
        if result.setdefault(match[1], identity) != identity:
            raise ValueError(f"{filename}: identity differs from the applied .link")
    return result


def bind_ethernet(
    model: NetworkModel,
    snapshot: NetworkRuntimeSnapshot,
    applied: Mapping[str, bytes],
    directory: Path,
) -> EthernetBinding:
    """Bind every managed physical device to the NIC currently using its name.

    Only devices whose native policy still names hardware are checked. A device
    whose settings were all removed needs no identity, so the policy bound to
    hardware that is gone or replaced can always be withdrawn.
    """
    recorded = recorded_identities(applied)
    owned_files = {name for name in applied if LINK_FILENAME.fullmatch(name)}
    by_name = {link.name: link for link in snapshot.links}
    identities: dict[str, EthernetIdentity] = {}
    link_identities: dict[str, EthernetIdentity] = {}
    advisories: list[str] = []
    candidates = set()
    for device in model.devices:
        settings = device.settings
        if not isinstance(settings, PhysicalSettings) or not binds_hardware(settings):
            continue
        link = by_name.get(device.name)
        identity = EthernetIdentity.observe(link)
        if link is None:
            raise ValueError(f"physical device {device.name}: the NIC is not present")
        if identity is None:
            if settings.manages_link or link.ethernet_device:
                raise ValueError(
                    f"physical device {device.name}: an Ethernet NIC with a stable "
                    "udev path and a permanent MAC is required for native policy"
                )
            # A link that is not Ethernet hardware (for example veth) has no
            # hardware to confuse, so its name is its identity.
            continue
        if device.id in recorded and recorded[device.id] != identity:
            raise ValueError(
                f"physical device {device.name}: applied Ethernet identity mismatch; "
                f"the policy is bound to {recorded[device.id].path} / "
                f"{recorded[device.id].permanent_mac} but {device.name} is now "
                f"{identity.path} / {identity.permanent_mac}. Policy is never "
                "transferred to other hardware. If the NIC was replaced, remove "
                "mac_address, enabled and ethernet from this device, apply with "
                "--confirm to withdraw the old policy, then declare them again"
            )
        if (
            sum(EthernetIdentity.observe(item) == identity for item in snapshot.links)
            != 1
        ):
            raise ValueError(
                f"physical device {device.name}: ambiguous Ethernet identity"
            )
        if settings.mac_address is not None:
            advisories.extend(_mac_conflicts(device.name, settings, link, snapshot))
        identities[device.id] = identity
        if settings.manages_link:
            selected = Path(link.link_file) if link.link_file else None
            if selected is not None and str(selected) not in STOCK_LINK_PATHS:
                owned = LINK_FILENAME.fullmatch(selected.name)
                if (
                    selected.parent != directory
                    or owned is None
                    or owned[1] != device.id
                ):
                    raise ValueError(
                        f"{device.name}: udev selected foreign policy {selected}"
                    )
            if link.link_dropins is None:
                raise ValueError(
                    f"{device.name}: networkd reported .link drop-ins that "
                    "could not be understood"
                )
            if link.link_dropins:
                raise ValueError(f"{device.name}: udev selected foreign .link drop-ins")
            advisories.extend(_capabilities(link, settings))
            link_identities[device.id] = identity
            candidates.add(render_link(device.id, settings, identity)[0])
    if link_identities:
        check_link_ownership(directory, link_identities, owned_files, candidates)
    return EthernetBinding(identities, tuple(advisories))


def _mac_conflicts(
    name: str,
    settings: PhysicalSettings,
    target: RuntimeLink,
    snapshot: NetworkRuntimeSnapshot,
) -> list[str]:
    """Refuse an address another NIC provably holds; report what is unknown."""
    wanted = settings.mac_address
    unknown = []
    for other in snapshot.links:
        if other is target or not other.ethernet_device:
            continue
        held = {other.mac_address, other.ethernet.permanent_mac}
        if wanted in held:
            raise ValueError(
                f"physical device {name}: MAC address {wanted} is already used by "
                f"the NIC {other.name}"
            )
        if None in held:
            unknown.append(other.name)
    if unknown:
        return [
            f"{name}: MAC address uniqueness could not be verified against "
            f"{', '.join(sorted(unknown))}; their hardware or current address is "
            "not observable"
        ]
    return []


def _capabilities(link: RuntimeLink, settings: PhysicalSettings) -> list[str]:
    """Refuse a mode the driver reports as unsupported; flag what is unverified."""
    desired, observed = settings.ethernet, link.ethernet
    advisories = []
    if desired.autonegotiation is True and observed.supports_autonegotiation is False:
        raise ValueError(f"{link.name}: driver reports no autonegotiation support")
    forced = desired.speed is not None or desired.duplex is not None
    if forced and observed.supported_modes is None:
        advisories.append(
            f"{link.name}: the driver's supported link modes cannot be observed, so "
            "the forced speed and duplex are unverified; a mode the hardware or the "
            "peer rejects can drop the link at the next initialization"
        )
    elif forced and observed.supported_modes is not None:
        if not any(
            (desired.speed is None or speed == desired.speed)
            and (desired.duplex is None or duplex == desired.duplex)
            for speed, duplex in observed.supported_modes
        ):
            raise ValueError(
                f"{link.name}: driver reports no requested speed/duplex mode"
            )
        if desired.speed in observed.autoneg_only_speeds:
            advisories.append(
                f"{link.name}: {desired.speed} Mb/s is offered only as twisted-pair "
                "BASE-T, which IEEE 802.3 does not allow to be forced; the driver may "
                "refuse the mode or the link may not come up"
            )
    if desired.wake_on_lan is True:
        if observed.supported_wake_modes is None:
            advisories.append(
                f"{link.name}: Wake-on-LAN support cannot be observed, so "
                "magic-packet wake is unverified"
            )
        elif "g" not in observed.supported_wake_modes:
            raise ValueError(
                f"{link.name}: driver reports no magic-packet Wake-on-LAN support"
            )
    return advisories


def check_link_ownership(
    directory: Path,
    identities: Mapping[str, EthernetIdentity],
    owned: set[str],
    candidates: set[str],
) -> None:
    """Refuse foreign policies that may match the same NIC at any priority.

    Only immutable, independently parsed match conditions can prove disjointness.
    Complex rules and drop-ins require operator review. Foreign udev rules are
    outside this check; their effect is observed after activation instead.
    """
    directories: tuple[Path, ...] = _SYSTEM_DIRECTORIES
    if directory not in directories:
        directories = (directory, *directories)
    files: dict[str, Path] = {}
    for root in reversed(directories):
        for path in root.glob("*.link"):
            if path.name in candidates and (
                root != directory or path.name not in owned
            ):
                raise ValueError(
                    f"conflicting .link policy {path}: the name belongs to Kavernis; "
                    "review native ownership"
                )
            files[path.name] = path
    for filename, path in sorted(files.items()):
        if path.is_symlink() and path.resolve() == Path("/dev/null"):
            continue
        if not path.is_file():
            raise ValueError(f"cannot inspect Ethernet policy {path}")
        dropins = any(
            item.is_file() or item.is_symlink()
            for root in directories
            for item in (root / f"{filename}.d").glob("*.conf")
        )
        if path.parent == directory and filename in owned and not dropins:
            continue
        content = path.read_text()
        if path == _STOCK_LINK and not dropins and _is_stock_default(content):
            continue
        if not content:
            continue
        reason = "it has drop-ins" if dropins else _overlap(content, identities)
        if reason is not None:
            hint = _stock_difference(content) if path == _STOCK_LINK else ""
            raise ValueError(
                f"conflicting .link policy {path}: {reason}{hint}; "
                "review native ownership"
            )
    for root in directories:
        for folder in root.glob("10-kavernis-*.link.d"):
            if any(folder.glob("*.conf")):
                raise ValueError(
                    f"conflicting .link drop-ins {folder}; review native ownership"
                )


def _overlap(content: str, identities: Mapping[str, EthernetIdentity]) -> str | None:
    """Why a foreign policy may match a managed NIC, or None when it cannot."""
    for identity in identities.values():
        reason = _overlap_reason(content, identity)
        if reason is not None:
            return reason
    return None


def _overlap_reason(content: str, identity: EthernetIdentity) -> str | None:
    # Treat quoting, escapes and continuations as opaque. An invalid Match
    # directive can be ignored by systemd and turn the file into a catch-all.
    section = ""
    matches: dict[str, list[str]] = {}
    seen: list[str] = []
    for line in content.splitlines():
        line = line.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if any(char in line for char in ("\\", '"', "'")):
            return "it uses quoting, escapes or continuations, which are not analysed"
        if line.startswith("["):
            section = line
        elif section == "[Match]":
            key, _, value = line.partition("=")
            key, values = key.strip(), value.split()
            if key not in seen:
                seen.append(key)
            if key in ("Path", "PermanentMACAddress", "Kind"):
                if values:
                    matches.setdefault(key, []).extend(values)
                else:
                    matches.pop(key, None)
    paths = matches.get("Path", [])
    addresses = matches.get("PermanentMACAddress", [])
    kinds = matches.get("Kind", [])
    if (
        kinds
        and set(kinds) <= {"veth", "bridge", "tun", "sit", "vlan"}
        or paths
        and all(re.fullmatch(r"[A-Za-z0-9_.:+*?-]+", item) for item in paths)
        and not any(fnmatchcase(identity.path, item) for item in paths)
        or addresses
        and all(ethernet_mac(item) for item in addresses)
        and identity.permanent_mac not in [item.lower() for item in addresses]
    ):
        return None
    conditions = ", ".join(seen) if seen else "no match conditions"
    return (
        f"its [Match] ({conditions}) does not provably exclude "
        f"{identity.path} / {identity.permanent_mac}"
    )


def _stock_lines(content: str) -> list[str]:
    return [
        line.strip()
        for line in content.splitlines()
        if line.strip() and not line.lstrip().startswith(("#", ";"))
    ]


def _is_stock_default(content: str) -> bool:
    return _stock_lines(content) == list(_STOCK_LINES)


def _stock_difference(content: str) -> str:
    lines = _stock_lines(content)
    unexpected = [line for line in lines if line not in _STOCK_LINES]
    missing = [line for line in _STOCK_LINES if line not in lines]
    detail = "; ".join(
        part
        for part in (
            f"unexpected: {', '.join(unexpected)}" if unexpected else "",
            f"missing: {', '.join(missing)}" if missing else "",
        )
        if part
    )
    return (
        " (this is not the packaged Debian 13 default"
        + (f" - {detail}" if detail else "")
        + "; restore it, for example with `apt reinstall systemd`)"
    )
