"""Render, install, activate and observe Kavernis's dedicated DHCPv6-PD services.

Three units cooperate. ``kavernis-dhcpv6-pd.service`` runs dhcpcd for DHCPv6
only. ``kavernis-dhcpv6-pd-reconciler.service`` turns what dhcpcd learned into
addresses and radvd configuration and keeps doing so after a dhcpcd crash.
``kavernis-dhcpv6-pd-ra.service`` runs radvd on the advertising LANs. Their
files are native artifacts of the network revision.
"""

import hashlib
import os
import pwd
import re
import socket
import stat
import subprocess
import tempfile
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, replace
from importlib.resources import files
from ipaddress import IPv6Address, IPv6Interface
from pathlib import Path
from typing import Any

from kavernis.backends import pd_runtime
from kavernis.backends.pd_runtime import (
    Advertisement,
    Allocation,
    Association,
    Policy,
    State,
    StaticPrefix,
    Subnet,
)
from kavernis.models.delegation_view import ResolvedDelegation, resolve_delegation
from kavernis.models.interface import IPv6AddressMode
from kavernis.models.network import NetworkModel
from kavernis.models.prefix_delegation import (
    AssociationStatus,
    DelegationStatus,
    DuidType,
)
from kavernis.models.router_advertisement import (
    AdvertisementDNS,
    PrefixAdvertisementStatus,
    RouterAdvertisementStatus,
)
from kavernis.rendering import render_template
from kavernis.state.models import ArtifactDrift, ArtifactDriftKind

SERVICE = "kavernis-dhcpv6-pd.service"
RECONCILER_SERVICE = "kavernis-dhcpv6-pd-reconciler.service"
RA_SERVICE = pd_runtime.RA_UNIT
PREFIX = "dhcpv6-pd/"
CONFIG = PREFIX + "dhcpcd.conf"
POLICY = PREFIX + "policy.json"
EVENT = PREFIX + "event"
UNIT = PREFIX + SERVICE
RECONCILER_UNIT = PREFIX + RECONCILER_SERVICE
RA_UNIT = PREFIX + RA_SERVICE
ARTIFACTS = (CONFIG, POLICY, EVENT, UNIT, RECONCILER_UNIT, RA_UNIT)
SYSTEM_UNITS = (UNIT, RECONCILER_UNIT, RA_UNIT)
# Stop the reconciler first so it cannot restart radvd, then radvd, then dhcpcd.
STOP_ORDER = (RECONCILER_UNIT, RA_UNIT, UNIT)
RUNNING = {"active", "activating", "reloading", "refreshing", "deactivating"}
ENABLED = {"enabled", "enabled-runtime", "linked", "linked-runtime"}
# Units that would also act as a DHCPv6 client on the WAN or send RAs.
COMPETING_UNITS = ("dhcpcd.service", "dhcpcd@*.service", "wide-dhcpv6-client.service")
RADVD_UNIT = "radvd.service"
COMPETING_PROCESSES = {"dhcpcd": False, "radvd": True}  # name -> only for RA policy
LEASE_DIRECTORY = re.compile(r"leases-[0-9a-f]{20}")
LEASE_ENTRY = re.compile(r"kavernis-duid|duid|secret|[A-Za-z0-9_.-]+\.lease6?")


class PrefixDelegationError(RuntimeError):
    """The dedicated DHCPv6-PD configuration cannot be safely activated."""


# --------------------------------------------------------------------------
# Rendering
# --------------------------------------------------------------------------


def policy_for(delegation: ResolvedDelegation) -> Policy:
    """The runtime policy contract for a resolved delegation."""
    kind = "uuid" if delegation.duid is DuidType.AUTO else delegation.duid.value
    raw = delegation.duid_value.hex(":") if delegation.duid_value else None
    scope = hashlib.sha256(f"{delegation.upstream}:{kind}:{raw}".encode()).hexdigest()
    return Policy(
        upstream=delegation.upstream,
        device=delegation.device,
        duid=delegation.duid.value,
        raw_duid=raw,
        prefix_only=delegation.prefix_only,
        scope=scope[:20],
        associations=tuple(
            Association(
                association.iaid,
                association.requested_prefix_length,
                tuple(
                    Subnet(
                        subnet.interface,
                        subnet.device,
                        subnet.sla_id,
                        subnet.prefix_length,
                        subnet.suffix,
                    )
                    for subnet in association.subnets
                ),
            )
            for association in delegation.associations
        ),
        ra=delegation.advertising_devices,
    )


def generate(model: NetworkModel) -> dict[str, str]:
    delegation = resolve_delegation(model)
    devices = {device.id: device.name for device in model.devices}
    advertisements = []
    static_networks = set()
    for interface in model.interfaces:
        ipv6 = interface.addressing.ipv6
        if not ipv6.ra.enabled:
            continue
        delegated = ipv6.mode is IPv6AddressMode.DELEGATED
        prefixes = ipv6.ra.static_prefixes(ipv6.addresses, delegated=delegated)
        if (
            delegated
            and not prefixes
            and ipv6.ra.router_lifetime is None
            and not (ipv6.ra.dns.servers or ipv6.ra.dns.search_domains)
        ):
            continue  # Preserve the shorthand PD-only policy.
        advertisements.append(
            Advertisement(
                interface.id,
                devices[interface.device],
                tuple(
                    StaticPrefix(
                        str(item.prefix),
                        item.on_link,
                        item.autonomous,
                        item.preferred_lifetime,
                        item.valid_lifetime,
                    )
                    for item in prefixes
                ),
                ipv6.ra.router_lifetime,
                tuple(map(str, ipv6.ra.dns.servers)),
                ipv6.ra.dns.search_domains,
                tuple(sorted(map(str, ipv6.addresses))),
            )
        )
    if delegation is not None:
        static_networks = {
            str(address.network)
            for interface in model.interfaces
            if interface.addressing.ipv6.mode is IPv6AddressMode.DELEGATED
            or advertisements
            for address in interface.addressing.ipv6.addresses
        }
        policy = policy_for(delegation)
    elif advertisements:
        policy = Policy(None, None, None, None, True, None, (), ())
    else:
        return {}
    return render(
        replace(
            policy,
            advertisements=tuple(advertisements),
            static_networks=tuple(sorted(static_networks)),
        )
    )


def render(policy: Policy) -> dict[str, str]:
    artifacts = {
        POLICY: policy.to_json(),
        EVENT: _event_source(),
        RECONCILER_UNIT: render_template("network/dhcpv6-pd-reconciler.service.j2", {}),
    }
    if policy.device is not None:
        artifacts[CONFIG] = render_template(
            "network/dhcpcd.conf.j2",
            {
                "wan": policy.device,
                "prefix_only": policy.prefix_only,
                "requests": [
                    {"iaid": ia.iaid, "hint": ia.hint} for ia in policy.associations
                ],
            },
        )
        artifacts[UNIT] = render_template(
            "network/dhcpv6-pd.service.j2", {"scope": policy.scope}
        )
    if policy.ra_devices:
        artifacts[RA_UNIT] = render_template("network/dhcpv6-pd-ra.service.j2", {})
    return artifacts


def _event_source() -> str:
    return (
        files("kavernis.backends").joinpath("pd_runtime.py").read_text(encoding="utf-8")
    )


def validate(artifacts: Mapping[str, str]) -> None:
    if not artifacts:
        return
    try:
        policy = Policy.from_json(artifacts[POLICY])
        if artifacts != render(policy):
            raise ValueError("generated files disagree with the delegation policy")
    except (ValueError, KeyError, TypeError) as error:
        raise ValueError(f"invalid DHCPv6-PD candidate ({error})") from error


def reviewable(artifacts: Mapping[str, str]) -> dict[str, str]:
    """The configuration and unit files an operator reviews; not the hook code."""
    return {
        key: text
        for key, text in artifacts.items()
        if key != EVENT and (key != POLICY or bool(policy_of(artifacts).advertisements))
    }


def policy_of(artifacts: Mapping[str, str | bytes]) -> Policy:
    """The runtime policy recorded in a set of artifacts."""
    text = artifacts[POLICY]
    return Policy.from_json(text.decode() if isinstance(text, bytes) else text)


def _owned(key: str, content: bytes) -> bool:
    if key == POLICY:
        # Keep ownership visible even if a later edit makes the JSON invalid.
        return f'"managed": "{pd_runtime.MARKER}"'.encode() in content
    return pd_runtime.MARKER.encode() in content.splitlines()[:2]


# --------------------------------------------------------------------------
# Native services
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class PrefixDelegationPaths:
    """Where the artifacts live. Production uses the defaults."""

    config: Path = Path("/etc/systemd/kavernis-pd")
    units: Path = Path("/etc/systemd/system")
    state: Path = Path("/var/lib/kavernis-pd")

    def path(self, key: str) -> Path:
        name = key.removeprefix(PREFIX)
        return (self.units if key in SYSTEM_UNITS else self.config) / name


class Systemd:
    """The only place this backend runs systemctl, with explicit arguments."""

    def __init__(self, timeout: float) -> None:
        self.timeout = timeout

    def run(self, *args: str, check: bool = True) -> "subprocess.CompletedProcess[str]":
        return subprocess.run(
            ["/usr/bin/systemctl", *args],
            check=check,
            capture_output=True,
            text=True,
            timeout=self.timeout,
        )

    def analyze_verify(self, *paths: str) -> "subprocess.CompletedProcess[str]":
        return subprocess.run(
            ["/usr/bin/systemd-analyze", "verify", *paths],
            capture_output=True,
            text=True,
            timeout=self.timeout,
        )


@dataclass
class HostChecks:
    """Host facts the preflight needs; replaced by fakes in unit tests."""

    forwarding: Path = Path("/proc/sys/net/ipv6/conf/all/forwarding")
    proc: Path = Path("/proc")
    executable: Callable[[str], bool] = field(
        default=lambda program: os.access(program, os.X_OK)
    )
    user_exists: Callable[[str], bool] = field(default=lambda name: _user(name))
    wan: Callable[[str], object] = field(default=pd_runtime.ethernet_wan)


def _user(name: str) -> bool:
    try:
        pwd.getpwnam(name)
    except KeyError:
        return False
    return True


class PrefixDelegationBackend:
    """Install, run and observe the three DHCPv6-PD units for one network revision."""

    def __init__(
        self,
        paths: PrefixDelegationPaths = PrefixDelegationPaths(),
        timeout: float = 15.0,
        systemd: Systemd | None = None,
        host: HostChecks | None = None,
    ) -> None:
        self.paths = paths
        self.timeout = timeout
        self.systemd = systemd or Systemd(timeout)
        self.host = host or HostChecks()

    # -- identity of the artifacts ---------------------------------------

    @staticmethod
    def owns(filename: str) -> bool:
        return filename.startswith(PREFIX)

    def path(self, key: str) -> Path:
        return self.paths.path(key)

    def installed(self) -> dict[str, bytes]:
        """The owned artifacts on the host; foreign or unsafe files are refused."""
        installed = {}
        for key in ARTIFACTS:
            path = self.path(key)
            if path.parent.is_symlink() or path.is_symlink():
                raise PrefixDelegationError(f"refusing symbolic link at {path}")
            try:
                metadata = path.lstat()
            except FileNotFoundError:
                continue
            if not stat.S_ISREG(metadata.st_mode):
                raise PrefixDelegationError(f"refusing non-regular file at {path}")
            self._require_trusted(path, metadata)
            if metadata.st_nlink != 1:
                raise PrefixDelegationError(f"refusing hard-linked file at {path}")
            content = path.read_bytes()
            if not _owned(key, content):
                raise PrefixDelegationError(f"refusing foreign DHCPv6-PD file {path}")
            installed[key] = content
        return installed

    @staticmethod
    def _require_trusted(path: Path, metadata: os.stat_result) -> None:
        if metadata.st_uid != os.geteuid():
            raise PrefixDelegationError(
                f"refusing {path}: not owned by the user applying the configuration"
            )
        if metadata.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise PrefixDelegationError(f"refusing {path}: writable by group or others")

    def inspect_artifact_drift(
        self, expected: Mapping[str, str]
    ) -> tuple[ArtifactDrift, ...]:
        """Compare owned files on the host with the hashes recorded at apply."""
        actual = self.installed()
        drift = []
        for key in sorted(expected.keys() | actual.keys()):
            if key not in actual:
                drift.append(ArtifactDrift(key, ArtifactDriftKind.MISSING))
            elif key not in expected:
                drift.append(ArtifactDrift(key, ArtifactDriftKind.UNEXPECTED))
            elif hashlib.sha256(actual[key]).hexdigest() != expected[key]:
                drift.append(ArtifactDrift(key, ArtifactDriftKind.MODIFIED))
        return tuple(drift)

    # -- preflight ---------------------------------------------------------

    def prepare(
        self, desired: Mapping[str, str], installed: Mapping[str, bytes]
    ) -> None:
        """Read-only checks; nothing is changed if one fails."""
        if not desired and not installed:
            return
        for key in SYSTEM_UNITS:
            if key in installed or key in desired:
                self.check_unit(key, present=key in installed)
        if not desired:
            return
        policy = policy_of(desired)
        programs = []
        if policy.device is not None:
            try:
                self.host.wan(policy.device)
            except (OSError, ValueError) as error:
                raise PrefixDelegationError(
                    f"cannot verify wired DHCPv6-PD WAN: {error}"
                ) from error
            programs.append("/usr/sbin/dhcpcd")
        routes = any(
            item.router_lifetime not in (None, 0) for item in policy.advertisements
        )
        if (
            policy.device is not None or routes
        ) and self.host.forwarding.read_text().strip() != "1":
            feature = (
                "DHCPv6-PD" if policy.device is not None else "IPv6 default-router RA"
            )
            raise PrefixDelegationError(
                f"{feature} requires net.ipv6.conf.all.forwarding=1"
            )
        if RA_UNIT in desired:
            programs.append("/usr/sbin/radvd")
            if not self.host.user_exists("radvd"):
                raise PrefixDelegationError(
                    "radvd runs as the radvd user, which does not exist"
                )
        for program in programs:
            if not self.host.executable(program):
                raise PrefixDelegationError(f"IPv6 network services require {program}")
        conflicts = self.competing_services(
            radvd=RA_UNIT in desired, dhcpcd=UNIT in desired
        )
        if conflicts:
            raise PrefixDelegationError(
                "another DHCPv6 client or RA daemon would compete with the "
                "dedicated services:\n  "
                + "\n  ".join(conflicts)
                + "\nKavernis does not stop, disable or mask services it does not "
                "own. Run `systemctl disable --now <unit>` (or `systemctl mask "
                "<unit>`) and stop any manually started daemon, then apply again."
            )
        self.verify_units(desired, installed)
        if policy.advertisements:
            self.verify_ra_config(policy)

    def verify_ra_config(self, policy: Policy) -> None:
        """Check static options with the native parser before mutating the host."""
        effective = pd_runtime.EffectiveRA(
            tuple(
                pd_runtime.StaticAnnouncement(item.device, prefix, 0)
                for item in policy.advertisements
                for prefix in item.prefixes
            ),
            tuple(
                (
                    item.device,
                    item.router_lifetime
                    if isinstance(item.router_lifetime, int)
                    else 0,
                )
                for item in policy.advertisements
            ),
            frozenset(item.device for item in policy.advertisements),
            (),
        )
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8") as candidate:
            candidate.write(
                pd_runtime.render_radvd(policy, [], [], False, 0, effective)
            )
            candidate.flush()
            try:
                pd_runtime.command(
                    "/usr/sbin/radvd", "--configtest", "-C", candidate.name
                )
            except subprocess.CalledProcessError as error:
                raise PrefixDelegationError(
                    f"radvd rejected the candidate: {error.stderr.strip()}"
                ) from error

    def competing_services(self, *, radvd: bool, dhcpcd: bool = True) -> list[str]:
        """Competing units, whether running now or enabled for the next boot."""
        patterns = [
            *(COMPETING_UNITS if dhcpcd else ()),
            *([RADVD_UNIT] if radvd else []),
        ]
        problems = []
        loaded = self._query(
            "list-units", "--all", "--no-legend", "--plain", "--no-pager", *patterns
        )
        for line in loaded:
            fields = line.split()
            if len(fields) >= 3 and fields[1] != "not-found" and fields[2] in RUNNING:
                problems.append(f"{fields[0]} is {fields[2]}")
        for line in self._query(
            "list-unit-files", "--no-legend", "--plain", "--no-pager", *patterns
        ):
            fields = line.split()
            if len(fields) >= 2 and fields[1] in ENABLED:
                problems.append(f"{fields[0]} is {fields[1]} and would start at boot")
        problems.extend(
            f"{name} process {pid} is running outside the dedicated units"
            for name, pid in self.foreign_processes(radvd=radvd, dhcpcd=dhcpcd)
        )
        return sorted(set(problems))

    def _query(self, *args: str) -> list[str]:
        try:
            result = self.systemd.run(*args)
        except (OSError, subprocess.SubprocessError) as error:
            raise PrefixDelegationError(
                f"cannot inspect competing services: {error}"
            ) from error
        return [line for line in result.stdout.splitlines() if line.strip()]

    def foreign_processes(
        self, *, radvd: bool, dhcpcd: bool = True
    ) -> list[tuple[str, int]]:
        """dhcpcd or radvd processes that systemd does not run for Kavernis.

        A process in another network namespace (a container, a test fixture)
        cannot compete on our interfaces and is ignored. If its namespace cannot
        be read it is assumed to be ours to avoid a false negative.
        """
        owners = {"dhcpcd": SERVICE, "radvd": RA_SERVICE}
        found = []
        mine = self._namespace(self.host.proc / "self")
        for entry in sorted(self.host.proc.iterdir()):
            if not entry.name.isdigit():
                continue
            try:
                name = (entry / "comm").read_text().strip()
                cgroup = (entry / "cgroup").read_text()
            except OSError:
                continue
            only_with_ra = COMPETING_PROCESSES.get(name)
            if only_with_ra is None or (not radvd if only_with_ra else not dhcpcd):
                continue
            theirs = self._namespace(entry)
            if mine is not None and theirs is not None and theirs != mine:
                continue
            cgroup_units = {
                part for line in cgroup.splitlines() for part in line.split("/")
            }
            if owners[name] not in cgroup_units:
                found.append((name, int(entry.name)))
        return found

    @staticmethod
    def _namespace(process: Path) -> str | None:
        try:
            return os.readlink(process / "ns" / "net")
        except OSError:
            return None

    def verify_units(
        self, desired: Mapping[str, str], installed: Mapping[str, bytes]
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="kavernis-pd-") as directory:
            paths = []
            for key in SYSTEM_UNITS:
                if key in desired:
                    path = Path(directory) / self.path(key).name
                    path.write_text(desired[key])
                    paths.append(str(path))
            result = self.systemd.analyze_verify(*paths)
            if result.returncode:
                raise PrefixDelegationError(
                    f"invalid DHCPv6-PD unit: {result.stderr.strip()}"
                )

    def check_unit(self, key: str, *, present: bool) -> None:
        path = self.path(key)
        info = self.systemd.run(
            "show", "-p", "FragmentPath", "-p", "DropInPaths", path.name, check=False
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

    # -- transaction steps ---------------------------------------------------

    def quiesce(
        self,
        installed: Mapping[str, bytes],
        desired: Mapping[str, bytes] | None = None,
        *,
        structural: bool = False,
    ) -> None:
        """Freeze the producers while links and service artifacts change."""
        keep_ra = (
            not structural
            and desired is not None
            and RA_UNIT in installed
            and installed[RA_UNIT] == desired.get(RA_UNIT)
            and installed.get(EVENT) == desired.get(EVENT)
        )
        for key in STOP_ORDER:
            if key not in installed or (key == RA_UNIT and keep_ra):
                continue
            if (
                key == RA_UNIT
                and desired is not None
                and RA_UNIT not in desired
                and POLICY in installed
                and policy_of(installed).advertisements
                and self._active(RA_UNIT)
            ):
                self._event("withdraw-ra")
            self._stop(key)

    def _active(self, key: str) -> bool:
        return (
            self.systemd.run(
                "is-active", self.path(key).name, check=False
            ).stdout.strip()
            == "active"
        )

    def _stop(self, key: str) -> None:
        name = self.path(key).name
        unit = self.systemd.run("is-active", name, check=False)
        if unit.stdout.strip() not in ("inactive", "failed", "unknown"):
            self.check_unit(key, present=True)
            self.systemd.run("stop", name)

    def _event(self, action: str) -> None:
        try:
            subprocess.run(
                ["/usr/bin/python3", "-I", str(self.path(EVENT)), action],
                check=True,
                capture_output=True,
                text=True,
                timeout=self.timeout,
            )
        except subprocess.CalledProcessError as error:
            label = "withdraw delegated addresses" if action == "retire" else action
            raise PrefixDelegationError(
                f"cannot {label}: {error.stderr.strip()}"
            ) from error

    def withdraw(self, installed: Mapping[str, bytes]) -> None:
        """Remove the addresses and runtime state the stopped services installed.

        Needs the installed script, so it runs before the files are deleted.
        """
        if EVENT not in installed:
            return
        self._event("retire")

    def install(self, artifacts: Mapping[str, bytes]) -> None:
        existing = self.installed()
        for key in (UNIT, RECONCILER_UNIT):
            if key in existing and key not in artifacts:
                self.systemd.run("--no-reload", "disable", self.path(key).name)
        for key, contents in artifacts.items():
            path = self.path(key)
            mode = 0o755 if key == EVENT else 0o644
            if (
                existing.get(key) == contents
                and stat.S_IMODE(path.stat().st_mode) == mode
            ):
                continue
            self._ensure_directory(path.parent, create=key not in SYSTEM_UNITS)
            descriptor, name = tempfile.mkstemp(
                dir=path.parent, prefix=f".{path.name}."
            )
            temporary = Path(name)
            try:
                with os.fdopen(descriptor, "wb") as file:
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
        self.systemd.run("daemon-reload")

    def _ensure_directory(self, directory: Path, *, create: bool) -> None:
        if directory.is_symlink():
            raise PrefixDelegationError(f"refusing symbolic link at {directory}")
        if create and not directory.exists():
            directory.mkdir(parents=True, mode=0o755)
            os.chmod(directory, 0o755)  # independent of the umask
        try:
            metadata = directory.lstat()
        except FileNotFoundError as error:
            raise PrefixDelegationError(f"{directory} does not exist") from error
        if not stat.S_ISDIR(metadata.st_mode):
            raise PrefixDelegationError(f"refusing non-directory at {directory}")
        self._require_trusted(directory, metadata)

    def activate(self, artifacts: Mapping[str, bytes]) -> None:
        for key in SYSTEM_UNITS:
            if key in artifacts:
                self.check_unit(key, present=True)
        if UNIT in artifacts:
            self.systemd.run("--no-reload", "enable", SERVICE)
            self.systemd.run("start", SERVICE)
            cutoff = time.monotonic() + min(self.timeout, 5)
            while not (self.client_ready() and self._active(UNIT)):
                if time.monotonic() >= cutoff:
                    raise PrefixDelegationError(
                        "dhcpcd did not start its dedicated DHCPv6 client"
                    )
                time.sleep(0.1)
        if RECONCILER_UNIT in artifacts:
            if UNIT not in artifacts:
                self.systemd.run("--no-reload", "enable", RECONCILER_SERVICE)
            self.systemd.run("start", RECONCILER_SERVICE)
        if RA_UNIT in artifacts:
            self.systemd.run("start", RA_SERVICE)
            if POLICY in artifacts and policy_of(artifacts).advertisements:
                self._event("verify-ra")
                if not self._active(RECONCILER_UNIT) or not self._active(RA_UNIT):
                    raise PrefixDelegationError(
                        "radvd and its reconciler must stay active during application"
                    )

    def client_ready(self) -> bool:
        # A preserved socket path alone can survive a daemon crash.
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(0.1)
            try:
                client.connect(str(pd_runtime.RUNTIME / "client/sock"))
            except OSError:
                return False
        return True

    def all_active(self, artifacts: Mapping[str, bytes]) -> bool:
        return all(
            self.systemd.run(
                "is-active", self.path(key).name, check=False
            ).stdout.strip()
            == "active"
            for key in SYSTEM_UNITS
            if key in artifacts
        )

    def abort(self, previous: Mapping[str, bytes]) -> list[str]:
        """Stop what is installed and put the previous artifacts back.

        With nothing to go back to, whatever the failed attempt installed is
        withdrawn too, while the script that knows how is still there.
        """
        notes = []
        try:
            current = self.installed()
            self.quiesce(current)
        except BaseException as failure:
            return [f"DHCPv6-PD client could not be stopped: {failure}"]
        if not previous:
            try:
                self.withdraw(current)
            except BaseException as failure:
                notes.append(f"DHCPv6-PD runtime could not be withdrawn: {failure}")
        try:
            self.install(previous)
        except BaseException as failure:
            notes.append(f"DHCPv6-PD artifact recovery failed: {failure}")
        return notes

    def resume(self, previous: Mapping[str, bytes]) -> list[str]:
        """Start the previous services again after the topology was restored."""
        try:
            self.activate(previous)
        except BaseException as failure:
            return [f"DHCPv6-PD service recovery failed: {failure}"]
        return []

    def collect_garbage(self, applied: Mapping[str, str]) -> list[str]:
        """Remove lease directories the applied configuration does not refer to.

        Runs only after a successful, recorded apply. A directory is removed only
        if its name and every entry in it prove it is dhcpcd lease data that this
        backend created; anything else is left alone and reported.
        """
        try:
            keep_scope = policy_of(applied).scope if POLICY in applied else None
        except ValueError as error:
            return [
                f"lease directories not collected: applied policy unreadable ({error})"
            ]
        warnings = []
        try:
            directories = sorted(self.paths.state.iterdir())
        except FileNotFoundError:
            return []
        for directory in directories:
            if (
                not LEASE_DIRECTORY.fullmatch(directory.name)
                or directory.name == f"leases-{keep_scope}"
            ):
                continue
            try:
                if directory.is_symlink() or not directory.is_dir():
                    warnings.append(f"left {directory} in place: not a directory")
                    continue
                entries = sorted(directory.iterdir())
                if any(
                    entry.is_symlink()
                    or not entry.is_file()
                    or not LEASE_ENTRY.fullmatch(entry.name)
                    for entry in entries
                ):
                    warnings.append(f"left {directory} in place: unrecognised content")
                    continue
                for entry in entries:
                    entry.unlink()
                directory.rmdir()
            except OSError as error:
                warnings.append(f"could not remove {directory}: {error}")
        return warnings

    # -- observation -------------------------------------------------------

    def observe(self, applied: Mapping[str, bytes]) -> DelegationStatus | None:
        """Observed runtime of the applied delegation, if one was applied."""
        if POLICY not in applied:
            return None
        try:
            policy = policy_of(applied)
        except ValueError as error:
            return DelegationStatus(
                "unknown",
                "unknown",
                "unknown",
                f"applied policy unreadable ({error})",
                "unknown",
            )
        return observe_policy(policy, self) if policy.device is not None else None

    def observe_ra(
        self, applied: Mapping[str, bytes]
    ) -> tuple[RouterAdvertisementStatus, ...]:
        if RA_UNIT not in applied:
            return ()
        policy = policy_of(applied)
        return observe_advertisements(policy, self)


# --------------------------------------------------------------------------
# Observation
# --------------------------------------------------------------------------


def _show(backend: PrefixDelegationBackend, unit: str) -> dict[str, str]:
    result = backend.systemd.run(
        "show",
        "-p",
        "ActiveState",
        "-p",
        "MainPID",
        "-p",
        "ExecMainStartTimestampMonotonic",
        unit,
        check=False,
    )
    return dict(
        line.split("=", 1) for line in result.stdout.splitlines() if "=" in line
    )


def observe_advertisements(
    policy: Policy, backend: PrefixDelegationBackend
) -> tuple[RouterAdvertisementStatus, ...]:
    """Describe the exact applied policy against the worker journal and kernel."""
    identities = {
        subnet.device: subnet.interface
        for association in policy.associations
        for subnet in association.subnets
    }
    by_device = {item.device: item for item in policy.advertisements}
    configured = [
        by_device[device]
        if device in by_device
        else Advertisement(
            identities[device],
            device,
            (),
            None,
            (),
            (),
        )
        for device in policy.ra_devices
    ]
    try:
        radvd = _show(backend, RA_SERVICE)
        worker = _show(backend, RECONCILER_SERVICE)
        state, recovered = pd_runtime.peek_state()
        links = pd_runtime.link_snapshot()
        routes = pd_runtime.route_snapshot(policy.device)
        instant = pd_runtime.now()
        announced = pd_runtime._announced(policy, state, links, routes, instant)
        effective = pd_runtime.effective_ra(
            policy, state, links, routes, announced, instant
        )
        key = pd_runtime.radvd_key(
            announced,
            list(effective.withdrawn),
            policy,
            routes.upstream_default,
            effective,
        )
        supplied = (
            not recovered
            and state.ra is not None
            and state.ra.key == key
            and pd_runtime.radvd_config_matches(state.ra)
            and _ra_loaded(state, radvd)
        )
        service = radvd.get("ActiveState", "unknown")
        watchdog = worker.get("ActiveState", "unknown")
        foreign = backend.competing_services(radvd=True, dhcpcd=False)
    except (
        OSError,
        RuntimeError,
        ValueError,
        TypeError,
        KeyError,
        subprocess.SubprocessError,
    ):
        return tuple(
            _ra_status(policy, item, "unknown", ("Native RA state unavailable",))
            for item in configured
        )

    results = []
    for item in configured:
        warnings = list(foreign)
        if watchdog != "active":
            warnings.append(f"Reconciler {watchdog}")
        static = {
            entry.prefix.network
            for entry in effective.static
            if entry.device == item.device
        }
        prefixes = (
            tuple(
                PrefixAdvertisementStatus(
                    prefix.network,
                    prefix.on_link,
                    prefix.autonomous,
                    prefix.preferred,
                    prefix.valid,
                    "static",
                    supplied and prefix.network in static,
                )
                for prefix in item.prefixes
            )
            + tuple(
                PrefixAdvertisementStatus(
                    network,
                    True,
                    True,
                    pd_runtime.remaining(preferred, instant),
                    pd_runtime.remaining(valid, instant),
                    "delegated",
                    supplied,
                )
                for device, network, preferred, valid in sorted(announced)
                if device == item.device
            )
            + tuple(
                PrefixAdvertisementStatus(
                    prefix.network,
                    prefix.on_link,
                    prefix.autonomous,
                    0,
                    0,
                    "withdrawn",
                    supplied,
                )
                for prefix in effective.withdrawn
                if prefix.device == item.device
            )
        )
        if len(static) < len(item.prefixes):
            warnings.append(
                "Static prefix waiting for link, address, DAD or connected route"
            )
        if item.device in policy.ra and not any(
            prefix.source == "delegated" for prefix in prefixes
        ):
            warnings.append("Awaiting a usable delegated prefix")
        if item.router_lifetime not in (0, None) and not routes.forwarding:
            warnings.append("Global IPv6 forwarding disabled")
        if (
            item.router_lifetime == "auto"
            and not dict(effective.router_lifetimes)[item.device]
        ):
            warnings.append(
                "No usable upstream route and advertised prefix combination"
            )
        status = _ra_status(policy, item, service, tuple(warnings))
        if service in {"failed", "inactive"} or foreign:
            phase = "degraded"
        elif not supplied or warnings:
            phase = "pending"
        else:
            phase = "configuration supplied"
        results.append(
            replace(
                status,
                state=phase,
                prefixes=prefixes,
                router_lifetime=dict(effective.router_lifetimes)[item.device]
                if supplied
                else None,
                dns_supplied=supplied and item.device in effective.reachable_lans,
            )
        )
    return tuple(results)


def _ra_status(
    policy: Policy, item: Advertisement, service: str, warnings: tuple[str, ...]
) -> RouterAdvertisementStatus:
    choice = item.router_lifetime
    if choice is None:
        router = (
            "delegation and upstream default route"
            if item.device in policy.ra
            else "disabled"
        )
    elif choice == "auto":
        router = "automatic"
    elif choice == 0:
        router = "disabled"
    else:
        router = f"explicit {choice}s"
    return RouterAdvertisementStatus(
        item.interface,
        item.device,
        service,
        "unknown",
        router,
        None,
        tuple(
            PrefixAdvertisementStatus(
                prefix.network,
                prefix.on_link,
                prefix.autonomous,
                prefix.preferred,
                prefix.valid,
                "static",
                False,
            )
            for prefix in item.prefixes
        ),
        AdvertisementDNS(tuple(map(IPv6Address, item.servers)), item.search_domains),
        False,
        warnings,
    )


def observe_policy(
    policy: Policy, backend: PrefixDelegationBackend
) -> DelegationStatus:
    """What systemd and the kernel report, set against what the policy expects.

    A recorded generation marker is not proof of a working delegation. Every
    expected downstream network is checked against the addresses, DAD state,
    lifetimes and connected routes in the kernel, and against the prefixes in the
    radvd configuration that radvd has loaded.
    """
    upstream, device, duid = (
        policy.upstream or "unknown",
        policy.device or "unknown",
        policy.duid or "unknown",
    )
    try:
        client = _show(backend, SERVICE).get("ActiveState", "unknown")
        reconciler = _show(backend, RECONCILER_SERVICE).get("ActiveState", "unknown")
        radvd = _show(backend, RA_SERVICE) if policy.ra else {}
        state, recovered = pd_runtime.peek_state()
        links = pd_runtime.link_snapshot()
        routes = pd_runtime.route_snapshot(policy.device)
        instant = pd_runtime.now()
        plan = pd_runtime.allocate(policy, state.lease, links, instant)
        snapshot = state.lease
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
        return DelegationStatus(
            upstream, device, duid, "native state unavailable", "unknown"
        )

    components = [
        f"dhcpcd client: {client}",
        f"reconciler: {reconciler}",
        *([f"radvd: {radvd.get('ActiveState', 'unknown')}"] if policy.ra else []),
    ]
    announced = set(state.ra.prefixes) if state.ra else set()
    ra_loaded = _ra_loaded(state, radvd)
    refused = dict(snapshot.refused) if snapshot else {}
    parse_errors = dict(snapshot.errors) if snapshot else {}

    associations = []
    expected_ra: set[tuple[str, str]] = set()
    for association in policy.associations:
        iaid = association.iaid
        leases = [
            lease
            for lease in (snapshot.prefixes if snapshot else ())
            if lease.iaid == iaid
        ]
        active = [
            lease for lease in leases if pd_runtime.remaining(lease.valid, instant)
        ]
        prefixes = tuple(
            f"{lease.network} "
            f"(preferred {pd_runtime.remaining(lease.preferred, instant)}s, "
            f"valid {pd_runtime.remaining(lease.valid, instant)}s)"
            + (f", excludes {lease.excluded}" if lease.excluded else "")
            for lease in active
        )
        issues = [
            message
            for message in (
                *(f"protocol: {text}" for text in parse_errors.get(iaid, ())),
                *(
                    ("waiting: " if issue.transient else "error: ") + issue.message
                    for issue in plan.issues.get(iaid, ())
                ),
            )
        ]
        expected = [item for item in plan.allocations if item.iaid == iaid]
        usable: list[str] = []
        unannounced: list[str] = []
        for item in expected:
            problem = _address_problem(item, links, routes, instant)
            network = str(IPv6Interface(item.address).network)
            if problem is not None:
                issues.append(f"{item.device}: {problem}")
                continue
            subnet = next(
                sub for sub in association.subnets if sub.device == item.device
            )
            usable.append(f"{subnet.interface} {network} ({item.address})")
            if item.device in policy.ra:
                expected_ra.add((item.device, network))
                if (item.device, network) not in announced or not ra_loaded:
                    unannounced.append(
                        f"{item.device}: waiting: not yet announced by radvd"
                    )
        issues.extend(unannounced)
        total = len(active) * len(association.subnets)
        # Options the client ignored are reported, but a delegation that is
        # otherwise complete is not "partial" because of them.
        blocking = [text for text in issues if not text.startswith("protocol:")]
        permanent = any(text.startswith("error") for text in blocking) or (
            any(text.startswith("protocol:") for text in issues) and not usable
        )
        if iaid in refused:
            label = "server declined delegation"
            issues.append(f"DHCPv6 status code {refused[iaid]}")
        elif active and len(usable) == total and not blocking:
            label = "bound"
        elif active and len(usable) == total and len(blocking) == len(unannounced):
            label = "advertisement pending"
        elif usable:
            label = "partially delegated"
        elif active and permanent:
            label = "allocation error"
        elif active:
            label = "converging"
        elif leases:
            label = "expired"
        else:
            label = "awaiting prefix"
        associations.append(
            AssociationStatus(iaid, label, prefixes, tuple(usable), tuple(issues))
        )

    ra = _ra_label(policy, radvd, state, expected_ra, announced, ra_loaded, routes)
    labels = {item.state for item in associations}
    overall = next(iter(labels)) if len(labels) == 1 else "partially delegated"
    notes = list(state.notes)
    if recovered:
        notes.append(recovered)
    if overall in {"awaiting prefix", "expired"} and client != "active":
        overall = "service unavailable"
    elif client != "active":
        notes.append(
            "the dhcpcd client is not running; the delegation is retained until "
            "its lifetimes end and is renewed once the client returns"
        )
    if overall in {"bound", "advertisement pending"} and (
        reconciler != "active" or ra.startswith("stopped")
    ):
        overall = "degraded"
    notes.extend(f"unrecognised owned address {text}" for text in state.stray)
    return DelegationStatus(
        upstream,
        device,
        duid,
        overall,
        ra,
        associations=tuple(associations),
        components=tuple(components),
        notes=tuple(notes),
        verified=(
            "unit states (systemd)",
            "addresses, DAD state, lifetimes and connected routes (kernel)",
            "radvd configuration written, validated and loaded by radvd",
        ),
        assumed=(
            "router advertisements are emitted on the LAN (not observable here)",
            "the server still honours the lease (lifetimes are counted locally)",
        ),
    )


def _address_problem(
    item: Allocation,
    links: Mapping[str, dict[str, Any]],
    routes: pd_runtime.Routes,
    instant: int,
) -> str | None:
    actual = pd_runtime.find_address(item, links)
    if actual is None:
        return "waiting: delegated address not installed yet"
    if actual.get("dadfailed"):
        return "error: duplicate address detected"
    if not pd_runtime.owned_address(actual):
        return "error: address is not owned by Kavernis"
    if actual.get("tentative"):
        return "waiting: duplicate address detection in progress"
    if (item.device, str(IPv6Interface(item.address).network)) not in routes.connected:
        return "waiting: connected IPv6 route is missing"
    return None


def _ra_loaded(state: State, radvd: Mapping[str, str]) -> bool:
    """Whether radvd has read the last configuration written for it."""
    record = state.ra
    if record is None or radvd.get("ActiveState") != "active":
        return False
    pid = int(radvd.get("MainPID", "0") or 0)
    started = int(radvd.get("ExecMainStartTimestampMonotonic", "0") or 0) / 1e6
    return started >= record.written or (
        record.signalled_pid == pid
        and record.signalled is not None
        and record.signalled >= record.written
    )


def _ra_label(
    policy: Policy,
    radvd: Mapping[str, str],
    state: State,
    expected: set[tuple[str, str]],
    announced: set[tuple[str, str]],
    loaded: bool,
    routes: pd_runtime.Routes,
) -> str:
    if not policy.ra:
        return "disabled"
    if radvd.get("ActiveState") != "active":
        return "stopped (radvd is not running)"
    if state.ra is None:
        return "configuration pending (no configuration written yet)"
    if not expected:
        return "awaiting allocation"
    if not expected <= announced or not loaded:
        return "configuration pending (radvd has not loaded every prefix)"
    if state.ra.default_route != routes.upstream_default:
        return "configuration pending (default router advertisement out of date)"
    configured_lifetimes = dict(state.ra.router_lifetimes)
    delegated_lans = {device for device, _ in expected}
    overridden = any(
        item.device in delegated_lans and item.router_lifetime is not None
        for item in policy.advertisements
    )
    if not routes.forwarding:
        default = "not a default router: IPv6 forwarding is disabled"
    elif overridden and configured_lifetimes:
        default_devices = sorted(
            name for name in delegated_lans if configured_lifetimes.get(name, 0)
        )
        default = (
            f"default router configured on {', '.join(default_devices)}"
            if default_devices
            else "no positive router lifetime under the applied RA policy"
        )
    else:
        default = (
            "default router advertised"
            if routes.upstream_default
            else "not a default router: no upstream IPv6 default route"
        )
    return f"configured and loaded; {default}"
