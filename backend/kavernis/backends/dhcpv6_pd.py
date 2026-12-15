"""Render, activate, and observe Kavernis's dedicated DHCPv6-PD services."""

import hashlib
import json
import os
import re
import socket
import stat
import subprocess
import tempfile
import time
from collections.abc import Mapping
from dataclasses import dataclass
from importlib.resources import files
from ipaddress import IPv6Interface
from pathlib import Path
from typing import Any

from kavernis.backends import pd_runtime
from kavernis.models.network import NetworkModel
from kavernis.rendering import render_template

SERVICE = "kavernis-dhcpv6-pd.service"
RA_SERVICE = pd_runtime.RA_UNIT
PREFIX = "dhcpv6-pd/"
CONFIG = PREFIX + "dhcpcd.conf"
POLICY = PREFIX + "policy.json"
EVENT = PREFIX + "event"
UNIT = PREFIX + SERVICE
RA_UNIT = PREFIX + RA_SERVICE
MARKER = "# Managed by Kavernis DHCPv6-PD."
ARTIFACTS = (CONFIG, POLICY, EVENT, UNIT, RA_UNIT)
LINK_NAME = re.compile(r"[A-Za-z0-9_.-]{1,15}")
IDENTIFIER = re.compile(r"[a-z][a-z0-9-]*")


class PrefixDelegationError(RuntimeError):
    """The dedicated DHCPv6-PD configuration cannot be safely activated."""


def generate(model: NetworkModel) -> dict[str, str]:
    interfaces = {interface.id: interface for interface in model.interfaces}
    devices = {device.id: device.name for device in model.devices}
    for upstream in model.interfaces:
        delegation = upstream.addressing.ipv6.delegation
        if delegation is None:
            continue
        wan = devices[upstream.device]
        names = {wan}
        ra = set()
        associations = []
        for ia in delegation.associations:
            subnets = []
            for item in ia.subnets:
                target = interfaces[item.interface]
                device = devices[target.device]
                names.add(device)
                if target.addressing.ipv6.router_advertisements:
                    ra.add(device)
                subnets.append(
                    {
                        "interface": target.id,
                        "device": device,
                        "sla_id": item.sla_id,
                        "prefix_length": item.prefix_length,
                        "suffix": item.suffix,
                    }
                )
            associations.append(
                {
                    "iaid": ia.iaid,
                    "hint": ia.requested_prefix_length,
                    "subnets": subnets,
                }
            )
        return _render(
            {
                "managed": MARKER,
                "upstream": upstream.id,
                "device": wan,
                "duid": delegation.duid.type.value,
                "raw_duid": delegation.duid.value.hex(":")
                if delegation.duid.value
                else None,
                "prefix_only": delegation.prefix_only,
                "associations": associations,
                "names": sorted(names),
                "ra": sorted(ra),
            }
        )
    return {}


def _event_source() -> str:
    return (
        files("kavernis.backends").joinpath("pd_runtime.py").read_text(encoding="utf-8")
    )


def _render(policy: dict[str, Any]) -> dict[str, str]:
    duid = "uuid" if policy["duid"] == "auto" else policy["duid"]
    identity = f"{policy['upstream']}:{duid}:{policy['raw_duid']}"
    scope = hashlib.sha256(identity.encode()).hexdigest()[:20]
    artifacts = {
        CONFIG: render_template(
            "network/dhcpcd.conf.j2",
            {
                "wan": policy["device"],
                "names": policy["names"],
                "prefix_only": policy["prefix_only"],
                "requests": policy["associations"],
            },
        ),
        POLICY: json.dumps(policy, indent=2, sort_keys=True) + "\n",
        EVENT: _event_source(),
        UNIT: render_template(
            "network/dhcpv6-pd.service.j2", {"identity_scope": scope}
        ),
    }
    if policy["ra"]:
        artifacts[RA_UNIT] = render_template("network/dhcpv6-pd-ra.service.j2", {})
    return artifacts


def validate(artifacts: Mapping[str, str]) -> None:
    if not artifacts:
        return
    try:
        policy = json.loads(artifacts[POLICY])
        names = [policy["device"], *policy["names"], *policy["ra"]]
        for association in policy["associations"]:
            iaid = association["iaid"]
            hint = association["hint"]
            if type(iaid) is not int or not 0 <= iaid < 2**32:
                raise ValueError("IAID")
            if hint is not None and (type(hint) is not int or not 8 <= hint <= 64):
                raise ValueError("prefix hint")
            for subnet in association["subnets"]:
                names.append(subnet["device"])
        if any(not LINK_NAME.fullmatch(name) or name in {".", ".."} for name in names):
            raise ValueError("link name")
        if not IDENTIFIER.fullmatch(policy["upstream"]):
            raise ValueError("logical interface identity")
        if policy["managed"] != MARKER or artifacts != _render(policy):
            raise ValueError("generated files disagree with the delegation policy")
    except (ValueError, KeyError, TypeError) as error:
        raise ValueError(f"invalid DHCPv6-PD candidate ({error})") from error


def _owned(key: str, content: bytes) -> bool:
    if key == POLICY:
        # Keep ownership visible even if a later edit makes the JSON invalid.
        return f'"managed": "{MARKER}"'.encode() in content
    return MARKER.encode() in content.splitlines()[:2]


def native_for(directory: Path, timeout: float) -> "NativePrefixDelegation":
    # The disposable VM harness stages networkd files under /run. The boot
    # service still uses the normal systemd unit and helper search paths.
    path = (
        Path("/etc/systemd")
        if directory == Path("/run/systemd/network")
        else directory.parent
    )
    return NativePrefixDelegation(path, timeout)


@dataclass(frozen=True)
class NativePrefixDelegation:
    systemd: Path
    timeout: float

    def path(self, key: str) -> Path:
        name = key.removeprefix(PREFIX)
        return (
            self.systemd
            / ("system" if key in (UNIT, RA_UNIT) else "kavernis-pd")
            / name
        )

    def installed(self) -> dict[str, bytes]:
        installed = {}
        for key in ARTIFACTS:
            path = self.path(key)
            if path.parent.is_symlink() or path.is_symlink():
                raise PrefixDelegationError(f"refusing symbolic link at {path}")
            if not path.exists():
                continue
            if not path.is_file():
                raise PrefixDelegationError(f"refusing non-regular file at {path}")
            content = path.read_bytes()
            if not _owned(key, content):
                raise PrefixDelegationError(f"refusing foreign DHCPv6-PD file {path}")
            installed[key] = content
        return installed

    def systemctl(
        self, *args: str, check: bool = True
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["/usr/bin/systemctl", *args],
            check=check,
            capture_output=True,
            text=True,
            timeout=self.timeout,
        )

    def preflight(
        self, desired: Mapping[str, str], previous: Mapping[str, bytes]
    ) -> None:
        if not desired:
            return
        try:
            pd_runtime.ethernet_wan(json.loads(desired[POLICY])["device"])
        except (OSError, ValueError) as error:
            raise PrefixDelegationError(
                f"cannot verify wired DHCPv6-PD WAN: {error}"
            ) from error
        if Path("/proc/sys/net/ipv6/conf/all/forwarding").read_text().strip() != "1":
            raise PrefixDelegationError(
                "DHCPv6-PD requires net.ipv6.conf.all.forwarding=1"
            )
        programs = ["/usr/sbin/dhcpcd"]
        if RA_UNIT in desired:
            programs.append("/usr/sbin/radvd")
        for program in programs:
            if not os.access(program, os.X_OK):
                raise PrefixDelegationError(f"DHCPv6-PD requires {program}")
        foreign = ["dhcpcd.service", "dhcpcd@*.service"]
        if RA_UNIT in desired:
            foreign.append("radvd.service")
        result = self.systemctl(
            "list-units", "--no-legend", "--plain", "--state=active", *foreign
        )
        if result.stdout.strip():
            raise PrefixDelegationError("an existing dhcpcd or radvd service is active")
        for key in (UNIT, RA_UNIT):
            if key in previous or key in desired:
                self.check_unit(key, present=key in previous)
        with tempfile.TemporaryDirectory(prefix="kavernis-pd-") as directory:
            paths = []
            for key in (UNIT, RA_UNIT):
                if key in desired:
                    path = Path(directory) / self.path(key).name
                    path.write_text(desired[key])
                    paths.append(str(path))
            result = subprocess.run(
                ["/usr/bin/systemd-analyze", "verify", *paths],
                capture_output=True,
                text=True,
                timeout=self.timeout,
            )
            if result.returncode:
                raise PrefixDelegationError(
                    f"invalid DHCPv6-PD unit: {result.stderr.strip()}"
                )

    def check_unit(self, key: str, *, present: bool) -> None:
        path = self.path(key)
        info = self.systemctl(
            "show",
            "-p",
            "FragmentPath",
            "-p",
            "DropInPaths",
            path.name,
            check=False,
        )
        values = dict(
            line.split("=", 1) for line in info.stdout.splitlines() if "=" in line
        )
        fragment = values.get("FragmentPath", "")
        if info.returncode not in (0, 1) or "FragmentPath" not in values:
            raise PrefixDelegationError(
                f"cannot inspect service ownership for {path.name}"
            )
        if values.get("DropInPaths") or (
            fragment and (not present or fragment != str(path))
        ):
            raise PrefixDelegationError(
                f"refusing foreign service configuration for {path.name}"
            )

    def stop(self, installed: Mapping[str, bytes]) -> None:
        for key in (RA_UNIT, UNIT):
            if key in installed:
                name = self.path(key).name
                unit = self.systemctl("is-active", name, check=False)
                if unit.stdout.strip() not in ("inactive", "failed", "unknown"):
                    self.check_unit(key, present=True)
                    self.systemctl("stop", name)

    def replace(self, artifacts: Mapping[str, bytes]) -> None:
        existing = self.installed()
        if UNIT in existing and UNIT not in artifacts:
            self.systemctl("--no-reload", "disable", SERVICE)
        for key, contents in artifacts.items():
            path = self.path(key)
            mode = 0o755 if key == EVENT else 0o644
            if (
                existing.get(key) == contents
                and stat.S_IMODE(path.stat().st_mode) == mode
            ):
                continue
            path.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as file:
                temporary = Path(file.name)
                try:
                    file.write(contents)
                    file.flush()
                    os.fchmod(file.fileno(), mode)
                    os.fsync(file.fileno())
                    os.replace(temporary, path)
                finally:
                    temporary.unlink(missing_ok=True)
        for key in existing.keys() - artifacts.keys():
            self.path(key).unlink()
        for parent in {
            self.path(key).parent for key in existing.keys() | artifacts.keys()
        }:
            descriptor = os.open(parent, os.O_DIRECTORY)
            try:
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
        self.systemctl("daemon-reload")

    def activate(self, artifacts: Mapping[str, bytes]) -> None:
        if UNIT not in artifacts:
            return
        for key in (UNIT, RA_UNIT):
            if key in artifacts:
                self.check_unit(key, present=True)
        self.systemctl("--no-reload", "enable", SERVICE)
        self.systemctl("start", SERVICE)
        cutoff = time.monotonic() + min(self.timeout, 5)
        while time.monotonic() < cutoff:
            if _client_ready() and (
                self.systemctl("is-active", SERVICE, check=False).stdout.strip()
                == "active"
            ):
                if RA_UNIT in artifacts:
                    self.systemctl("start", RA_SERVICE)
                return
            time.sleep(0.1)
        raise PrefixDelegationError("dhcpcd did not start its dedicated DHCPv6 client")


def _client_ready() -> bool:
    # A preserved socket path alone can survive a daemon crash.
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(0.1)
        try:
            client.connect(str(pd_runtime.RUNTIME / "client/sock"))
        except OSError:
            return False
    return True


@dataclass(frozen=True)
class AssociationStatus:
    iaid: int
    state: str
    prefixes: tuple[str, ...] = ()
    allocations: tuple[str, ...] = ()
    errors: tuple[str, ...] = ()


@dataclass(frozen=True)
class DelegationStatus:
    upstream: str
    device: str
    duid: str
    state: str
    ra: str
    associations: tuple[AssociationStatus, ...] = ()


def describe(policy: Mapping[str, Any]) -> tuple[str, ...]:
    address_mode = "prefix only" if policy["prefix_only"] else "IA_NA and IA_PD"
    lines = [
        f"WAN {policy['upstream']} ({policy['device']}), DUID policy {policy['duid']}",
        f"WAN address request: {address_mode}",
    ]
    for ia in policy["associations"]:
        hint = f"/{ia['hint']}" if ia["hint"] is not None else "none"
        lines.append(f"IA_PD {ia['iaid']}, prefix hint {hint}")
        for sub in ia["subnets"]:
            ra = "on" if sub["device"] in policy["ra"] else "off"
            lines.append(
                f"  {sub['interface']} ({sub['device']}), SLA ID {sub['sla_id']}, "
                f"/{sub['prefix_length']}, suffix {sub['suffix']}, RA {ra}"
            )
    return tuple(lines)


def observe(
    policy: Mapping[str, Any], native: NativePrefixDelegation
) -> DelegationStatus:
    reported = {
        "upstream": policy["upstream"],
        "device": policy["device"],
        "duid": policy["duid"],
    }
    ra = "disabled" if not policy["ra"] else "awaiting allocation"
    try:
        if (
            native.systemctl("is-active", SERVICE, check=False).stdout.strip()
            != "active"
        ):
            return DelegationStatus(**reported, state="service unavailable", ra=ra)
        state = pd_runtime.read_state()
        links = pd_runtime.link_snapshot()
        if policy["ra"]:
            result = native.systemctl(
                "is-active", RA_SERVICE, check=False
            ).stdout.strip()
            marker = pd_runtime.RUNTIME / "ra-generation"
            current = marker.read_text() if marker.exists() else None
            if result == "active" and current == state.get("generation", ""):
                ra = "active"
            elif state.get("allocations"):
                ra = "configuration pending or unavailable"

        instant = pd_runtime.now()
        leases = [pd_runtime.Lease(**item) for item in state.get("prefixes", ())]
        allocations = [
            pd_runtime.Allocation(**item) for item in state.get("allocations", ())
        ]
        associations = []
        routes = pd_runtime.connected_subnets() if allocations else set()
        errors = state.get("errors", {})
        for ia in policy["associations"]:
            iaid = ia["iaid"]
            prefixes = tuple(
                f"{item.network} "
                f"(preferred {pd_runtime.remaining(item.preferred, instant)}s, "
                f"valid {pd_runtime.remaining(item.valid, instant)}s)"
                for item in leases
                if item.iaid == iaid and pd_runtime.remaining(item.valid, instant)
            )
            downstream = []
            issues = list(errors.get(str(iaid), ()))
            for item in allocations:
                if item.iaid != iaid or not pd_runtime.remaining(item.valid, instant):
                    continue
                actual = pd_runtime.find_address(item, links)
                if (
                    not actual
                    or actual.get("dadfailed")
                    or not pd_runtime.owned_address(actual)
                ):
                    issues.append(
                        f"{item.device}: delegated address missing or unusable"
                    )
                elif not actual.get("tentative"):
                    network = str(IPv6Interface(item.address).network)
                    if (item.device, network) not in routes:
                        issues.append(f"{item.device}: connected IPv6 route is missing")
                        continue
                    subnet = next(
                        sub for sub in ia["subnets"] if sub["device"] == item.device
                    )
                    downstream.append(
                        f"{subnet['interface']} {network} ({item.address})"
                    )
            if (
                prefixes
                and len(downstream) == len(prefixes) * len(ia["subnets"])
                and not issues
            ):
                status = "bound"
            elif downstream:
                status = "partially delegated"
            elif issues or state.get("error"):
                status = "allocation error"
            elif str(iaid) in state.get("refused", {}):
                status = "server declined delegation"
                issues.append(f"DHCPv6 status code {state['refused'][str(iaid)]}")
            elif (
                any(item.iaid == iaid for item in leases)
                or state.get("reason") == "EXPIRE6"
            ):
                status = (
                    "expired" if not prefixes else "awaiting downstream configuration"
                )
            else:
                status = "awaiting prefix"
            if state.get("error"):
                issues.append(state["error"])
            associations.append(
                AssociationStatus(
                    iaid, status, prefixes, tuple(downstream), tuple(issues)
                )
            )
        statuses = {ia.state for ia in associations}
        overall = next(iter(statuses)) if len(statuses) == 1 else "partially delegated"
        if "configuration pending or unavailable" == ra and overall == "bound":
            overall = "router advertisement configuration pending or unavailable"
        if errors.get("-1"):
            overall = "allocation error"
        return DelegationStatus(
            **reported, state=overall, ra=ra, associations=tuple(associations)
        )
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
        return DelegationStatus(**reported, state="native state unavailable", ra=ra)
