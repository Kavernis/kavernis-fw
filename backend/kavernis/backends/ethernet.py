"""Read-only Ethernet observations from Linux and ethtool."""

import os
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path

MAC = re.compile(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}")
_MODE = re.compile(r"(\d+)base\S*/(Half|Full)", re.IGNORECASE)
# Twisted-pair BASE-T. IEEE 802.3 requires autonegotiation from 1000BASE-T up.
_COPPER_MODE = re.compile(r"(\d+)baseT/(?:Half|Full)", re.IGNORECASE)
# ethtool has no "--" separator, so a name that could be read as an option is
# never passed to it. Linux itself would accept more characters.
_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.:+@-]{0,14}")


def ethernet_mac(value: object) -> str | None:
    if isinstance(value, list):
        try:
            value = bytes(value).hex(":")
        except (ValueError, TypeError):
            return None
    if isinstance(value, str):
        value = value.lower()
        if MAC.fullmatch(value) and value != "00:00:00:00:00:00":
            if not int(value[:2], 16) & 1:
                return value
    return None


@dataclass(frozen=True)
class EthernetObservation:
    permanent_mac: str | None = None
    speed: int | None = None
    duplex: str | None = None
    autonegotiation: bool | None = None
    wake_modes: str | None = None
    supported_wake_modes: str | None = None
    supports_autonegotiation: bool | None = None
    supported_modes: frozenset[tuple[int, str]] | None = None
    # Speeds (Mb/s, at least 1000) offered only as twisted-pair BASE-T modes.
    autoneg_only_speeds: frozenset[int] = frozenset()


def _read(path: Path) -> str | None:
    try:
        return path.read_text().strip()
    except OSError:
        return None


def _speed(value: str | None) -> int | None:
    match = re.fullmatch(r"([0-9]+)(?:Mb/s)?", value or "")
    if match is None:
        return None
    speed = int(match[1])
    return speed if 0 < speed < 2**32 - 1 else None


def _duplex(value: str | None) -> str | None:
    normalized = (value or "").lower()
    return normalized if normalized in ("half", "full") else None


def _fields(output: str) -> dict[str, str]:
    fields: dict[str, str] = {}
    key = ""
    for line in output.splitlines():
        if ":" in line:
            key, _, value = line.strip().partition(":")
            fields[key] = value.strip()
        elif line[:1].isspace() and key:
            fields[key] += " " + line.strip()
    return fields


def _autoneg_only_speeds(modes: list[str]) -> frozenset[int]:
    copper: dict[int, bool] = {}
    for mode in modes:
        if (match := _MODE.fullmatch(mode)) is not None:
            speed = int(match[1])
            copper[speed] = copper.get(speed, True) and bool(
                _COPPER_MODE.fullmatch(mode)
            )
    return frozenset(speed for speed, only in copper.items() if only and speed >= 1000)


def parse_ethtool(output: str, permanent: str | None = None) -> EthernetObservation:
    fields = _fields(output)
    modes = fields.get("Supported link modes", "").split()
    parsed = [
        (int(match[1]), match[2].lower())
        for mode in modes
        if (match := _MODE.fullmatch(mode)) is not None
    ]
    return EthernetObservation(
        permanent_mac=permanent,
        autoneg_only_speeds=_autoneg_only_speeds(modes),
        speed=_speed(fields.get("Speed")),
        duplex=_duplex(fields.get("Duplex")),
        autonegotiation={"on": True, "off": False}.get(
            fields.get("Auto-negotiation", "")
        ),
        wake_modes=fields.get("Wake-on") or None,
        supported_wake_modes=fields.get("Supports Wake-on") or None,
        supports_autonegotiation={"Yes": True, "No": False}.get(
            fields.get("Supports auto-negotiation", "")
        ),
        supported_modes=frozenset(parsed)
        if modes and len(parsed) == len(modes)
        else None,
    )


def observe_ethernet(
    name: str,
    ifindex: int,
    permanent: str | None,
    timeout: float,
    sysfs: Path = Path("/sys/class/net"),
) -> EthernetObservation:
    """Treat absent tooling, driver limitations and access errors as unknown."""
    if _NAME.fullmatch(name) is None:
        return EthernetObservation(permanent_mac=permanent)
    device = sysfs / name
    if _read(device / "ifindex") != str(ifindex):
        return EthernetObservation()

    def query(*args: str) -> str:
        try:
            result = subprocess.run(
                ["ethtool", *args, name],
                capture_output=True,
                text=True,
                timeout=max(0.01, timeout / 2),
                env={**os.environ, "LC_ALL": "C"},
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            return ""
        # ethtool may return a nonzero exit status after reporting some fields.
        return result.stdout

    if permanent is None:
        address = query("-P").strip().removeprefix("Permanent address: ")
        permanent = ethernet_mac(address)
    observation = parse_ethtool(query(), permanent)
    speed = observation.speed or _speed(_read(device / "speed"))
    duplex = observation.duplex or _duplex(_read(device / "duplex"))
    if _read(device / "ifindex") != str(ifindex):
        return EthernetObservation()
    return EthernetObservation(
        permanent,
        speed,
        duplex,
        observation.autonegotiation,
        observation.wake_modes,
        observation.supported_wake_modes,
        observation.supports_autonegotiation,
        observation.supported_modes,
        observation.autoneg_only_speeds,
    )
