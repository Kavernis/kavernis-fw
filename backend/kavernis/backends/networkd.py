"""Deterministic systemd-networkd configuration generation for network devices."""

import hashlib
import json
import os
import re
import stat
import subprocess
import tempfile
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict, dataclass, field, replace
from ipaddress import ip_address, ip_interface, ip_network
from itertools import dropwhile
from math import isfinite
from pathlib import Path
from typing import Any, Protocol

from kavernis.backends.network_links import (
    LINK_FILENAME,
    MAC_PATTERN,
    PATH_PATTERN,
    EthernetIdentity,
    binds_hardware,
    check_link_ownership,
    recorded_links,
    render_link,
    validate_link,
)
from kavernis.backends.network_runtime import effective_onlink
from kavernis.core.network_transition import (
    LinkIdentity,
    NetworkTransitionPlan,
    TransitionOperation,
    TransitionOperationKind,
    link_identity,
)
from kavernis.models.device import (
    MAX_MTU,
    MIN_MTU,
    BridgeSettings,
    DeviceKind,
    NetworkDevice,
    PhysicalSettings,
    VLANSettings,
)
from kavernis.models.interface import (
    InterfaceAddressing,
    IPv4AddressMode,
    IPv6AddressMode,
)
from kavernis.models.network import NetworkModel
from kavernis.rendering import render_template
from kavernis.state.models import (
    ApplyCommit,
    ArtifactDrift,
    ArtifactDriftKind,
    CommitPhase,
)

NETWORKD_FILE_MODE = 0o644
MANAGED_FILENAME = re.compile(r"10-kavernis-[a-z][a-z0-9-]*\.(network|netdev)")


class NetworkdValidationError(ValueError):
    """Raised when generated networkd configuration is unsafe or malformed."""


class NetworkdApplyError(RuntimeError):
    """Raised when a generated networkd candidate cannot be activated."""


class NativeNetworkdOperations:
    """The only production boundary that executes networkd/netlink commands.

    iproute2 addresses links by name, so every detach and delete first re-reads
    the named link and requires the identity recorded for it. Forward deletes
    target only managed virtual devices bound by a validated transition plan;
    recovery deletes only candidate links created after the candidate reload.
    Physical links are never removed or recreated.

    The identity check and the following command are separate steps. The check
    narrows, but cannot close, the window in which another privileged process
    replaces the link behind a name.
    """

    def __init__(self, timeout: float) -> None:
        self.timeout = timeout

    def reload(self, *, check: bool) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["networkctl", "reload"],
            check=check,
            capture_output=True,
            text=True,
            timeout=self.timeout,
        )

    def reconfigure(self, ifindex: int) -> None:
        subprocess.run(
            ["networkctl", "reconfigure", str(ifindex)],
            check=True,
            capture_output=True,
            text=True,
            timeout=self.timeout,
        )

    def execute_lifecycle(
        self,
        plan: NetworkTransitionPlan,
        model: NetworkModel,
        progress: "NativeLifecycleProgress",
    ) -> None:
        for operation in plan.operations:
            if operation.kind is TransitionOperationKind.RELOAD:
                break
            if operation.kind is TransitionOperationKind.DETACH:
                self._detach(operation, progress)
            elif operation.kind is TransitionOperationKind.DELETE:
                # Deleting a bridge releases its ports. Only ports this plan
                # detaches from that bridge may still, or again, be attached.
                released = frozenset(
                    detach.device_name
                    for detach in plan.operations
                    if detach.kind is TransitionOperationKind.DETACH
                    and detach.previous_master == operation.device_name
                )
                self._delete(operation, progress, released)

        # v257 creates independent bridges at reload and stacked VLANs when
        # configuring their parents. A link already present here is a collision.
        devices = {device.id: device for device in model.devices}
        for operation in plan.operations:
            if operation.kind is not TransitionOperationKind.CREATE:
                continue
            if self.link_exists(operation.device_name):
                raise NetworkdApplyError(
                    f"target link {operation.device_name} appeared before reload"
                )
            device = devices[operation.device_id]
            progress.candidates[device.name] = CandidateLink(
                device,
                link_identity(devices, device),
                frozenset(devices[member].name for member in device.settings.members)
                if isinstance(device.settings, BridgeSettings)
                else frozenset(),
            )
        if progress.candidates:
            self._record_baseline(progress)

    def _record_baseline(self, progress: "NativeLifecycleProgress") -> None:
        # Every kernel object listed here predates the candidate reload, so
        # recovery can never mistake it for a link this transaction created.
        links = self._links()
        for link in links:
            for name in sorted({link["ifname"], *link.get("altnames", [])}):
                if name in progress.candidates:
                    raise NetworkdApplyError(
                        f"target link {name} appeared before reload"
                    )
        progress.baseline_ifindexes = frozenset(link["ifindex"] for link in links)

    def register_candidates(self, progress: "NativeLifecycleProgress") -> None:
        """Bind each requested link to the kernel object networkd created.

        A recorded interface index lets recovery require identity continuity
        instead of trusting whichever link later carries the candidate name.
        """
        pending = sorted(
            name
            for name, candidate in progress.candidates.items()
            if candidate.ifindex is None
        )
        if not pending:
            return
        baseline = progress.baseline_ifindexes
        if baseline is None:
            raise NetworkdApplyError("candidate links have no pre-reload baseline")
        deadline = time.monotonic() + self.timeout
        while True:
            mismatches: list[str] = []
            for name in list(pending):
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                link = self._observe(name, timeout=remaining)
                if link is None:
                    continue
                candidate = progress.candidates[name]
                issues = _identity_issues(link, candidate.identity)
                if link["ifindex"] in baseline:
                    issues.append(
                        f"interface index {link['ifindex']} predates the reload"
                    )
                if issues:
                    mismatches.append(f"{name}: {'; '.join(issues)}")
                    continue
                candidate.ifindex = link["ifindex"]
                pending.remove(name)
            if mismatches:
                raise NetworkdApplyError(
                    "observed link is not the device this transaction requested: "
                    + " | ".join(mismatches)
                )
            if not pending:
                return
            if time.monotonic() >= deadline:
                raise NetworkdApplyError(
                    "timed out waiting for networkd to create " + ", ".join(pending)
                )
            time.sleep(min(0.05, max(0, deadline - time.monotonic())))

    def detach_standalone_ports(
        self, plan: NetworkTransitionPlan, progress: "NativeLifecycleProgress"
    ) -> None:
        # The loaded definition no longer requests the former master.
        after_reload = dropwhile(
            lambda operation: operation.kind is not TransitionOperationKind.RELOAD,
            plan.operations,
        )
        for operation in after_reload:
            if operation.kind is TransitionOperationKind.DETACH:
                self._detach(operation, progress)

    def _verified_target(self, operation: TransitionOperation) -> dict[str, Any]:
        """Re-read a detach/delete target and require its planned identity."""
        action, name = operation.kind.value, operation.device_name
        if operation.identity is None:
            raise NetworkdApplyError(
                f"refusing to {action} {name}: the plan records no link identity"
            )
        link = self._observe(name)
        if link is None:
            raise NetworkdApplyError(
                f"refusing to {action} {name}: link disappeared after planning"
            )
        issues = _identity_issues(link, operation.identity)
        if issues:
            raise NetworkdApplyError(
                f"refusing to {action} {name}: observed link is not the planned "
                f"device ({'; '.join(issues)})"
            )
        return link

    def _detach(
        self, operation: TransitionOperation, progress: "NativeLifecycleProgress"
    ) -> None:
        name = operation.device_name
        master = self._verified_target(operation).get("master")
        if master is not None and master != operation.previous_master:
            raise NetworkdApplyError(
                f"cannot detach {name} from unexpected master {master}"
            )
        progress.refresh_files.add(f"10-kavernis-{operation.device_id}.network")
        if master is None:
            return  # already converged: the port has no master any more
        self._ip(["link", "set", "dev", name, "nomaster"])

    def _delete(
        self,
        operation: TransitionOperation,
        progress: "NativeLifecycleProgress",
        released_ports: frozenset[str] = frozenset(),
    ) -> None:
        name = operation.device_name
        if operation.identity is not None and (
            operation.identity.kind is DeviceKind.PHYSICAL
        ):
            raise NetworkdApplyError(f"refusing to delete physical device {name}")
        self._verified_target(operation)
        self._require_no_dependants(name, released_ports)
        progress.refresh_files.add(f"10-kavernis-{operation.device_id}.netdev")
        self._ip(["link", "delete", "dev", name])
        progress.deleted_names.add(name)
        self.wait_for_removal(name)

    def remove_candidate_links(
        self, progress: "NativeLifecycleProgress"
    ) -> tuple[list[str], list[str]]:
        """Delete candidate links this transaction created; keep all others.

        Returns the removed names and one reason per link left in place. A
        failure for one link never prevents the attempt for the next.
        """
        removed: list[str] = []
        failures: list[str] = []
        # A candidate VLAN can be a port of a candidate bridge: remove it first.
        ordered = sorted(
            progress.candidates.items(),
            key=lambda item: (
                isinstance(item[1].device.settings, BridgeSettings),
                item[0],
            ),
        )
        for name, candidate in ordered:
            try:
                if self._remove_candidate(name, candidate, progress):
                    removed.append(name)
            except subprocess.CalledProcessError as error:
                failures.append(f"{name}: {error}: {str(error.stderr).strip()}")
            except (
                OSError,
                subprocess.SubprocessError,
                NetworkdApplyError,
                AttributeError,
                KeyError,
                TypeError,
                ValueError,
            ) as error:
                failures.append(f"{name}: {error}")
        return removed, failures

    def _remove_candidate(
        self,
        name: str,
        candidate: "CandidateLink",
        progress: "NativeLifecycleProgress",
    ) -> bool:
        link = self._observe(name)
        if link is None:
            return False  # never created, or already gone
        # A name is not ownership: require the requested immutable identity
        # and a kernel object that did not exist before the candidate reload.
        issues = _identity_issues(
            link, replace(candidate.identity, ifindex=candidate.ifindex)
        )
        if candidate.ifindex is None:
            baseline = progress.baseline_ifindexes
            if baseline is None or link["ifindex"] in baseline:
                issues.append(f"interface index {link['ifindex']} predates the reload")
            settings = candidate.device.settings
            if isinstance(settings, BridgeSettings) and not issues:
                state = link["linkinfo"].get("info_data", {}).get("stp_state")
                if state != int(settings.stp):
                    issues.append(f"STP state {state} instead of {int(settings.stp)}")
        if issues:
            raise NetworkdApplyError(
                "left in place, not proven to be created by this transaction: "
                + "; ".join(issues)
            )
        self._require_no_dependants(name, candidate.members)
        self._ip(["link", "delete", "dev", name])
        self.wait_for_removal(name)
        return True

    def surviving_candidates(self, progress: "NativeLifecycleProgress") -> list[str]:
        """Candidate names still occupied once the previous files are loaded."""
        remaining = []
        for name, candidate in sorted(progress.candidates.items()):
            link = self._observe(name)
            if link is None:
                continue
            if name in progress.deleted_names and link["ifindex"] != candidate.ifindex:
                continue  # the previous device of that name; verification decides
            remaining.append(name)
        return remaining

    def _require_no_dependants(
        self, name: str, expected_ports: frozenset[str] = frozenset()
    ) -> None:
        """Refuse a delete that would release or destroy links outside its scope."""
        links = self._links()
        ports = {link["ifname"] for link in links if link.get("master") == name}
        stacked = {
            link["ifname"]
            for link in links
            if link.get("link") == name and "link_netnsid" not in link
        }
        issues = []
        if ports - expected_ports:
            issues.append(
                "unexpected ports " + ", ".join(sorted(ports - expected_ports))
            )
        if stacked:
            issues.append("links stacked on it " + ", ".join(sorted(stacked)))
        if issues:
            raise NetworkdApplyError(
                f"deleting {name} would affect other links: {'; '.join(issues)}"
            )

    def wait_for_removal(self, name: str) -> None:
        # Reload copies ifindices from networkd's old netdev objects. Wait for
        # its RTM_DELLINK processing too, before reusing a retired name.
        deadline = time.monotonic() + self.timeout
        while (remaining := deadline - time.monotonic()) > 0:
            if not self.link_exists(name, timeout=remaining):
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                result = subprocess.run(
                    ["networkctl", "--json=short", "status", "--all"],
                    check=True,
                    capture_output=True,
                    text=True,
                    timeout=remaining,
                )
                try:
                    links = json.loads(result.stdout)["Interfaces"]
                    if all(link["Name"] != name for link in links):
                        return
                except (KeyError, TypeError, ValueError) as error:
                    raise NetworkdApplyError(
                        "cannot read networkd link identities"
                    ) from error
            time.sleep(min(0.05, max(0, deadline - time.monotonic())))
        raise NetworkdApplyError(
            f"timed out waiting for {name} removal from Linux and networkd"
        )

    def link_exists(self, name: str, *, timeout: float | None = None) -> bool:
        result = self._inspect_link(name, timeout=timeout)
        if result.returncode == 0:
            return True
        if _missing_link(result.stderr):
            return False
        raise NetworkdApplyError(
            f"cannot inspect link {name}: {result.stderr.strip() or result.returncode}"
        )

    def _observe(
        self, name: str, *, timeout: float | None = None
    ) -> dict[str, Any] | None:
        """Return the kernel's description of the link named ``name``, if any."""
        result = self._inspect_link(name, timeout=timeout)
        if result.returncode:
            if _missing_link(result.stderr):
                return None
            raise NetworkdApplyError(
                f"cannot inspect link {name}: "
                f"{result.stderr.strip() or result.returncode}"
            )
        try:
            (link,) = json.loads(result.stdout)
            _require_link_fields(link)
        except (KeyError, TypeError, ValueError) as error:
            raise NetworkdApplyError(f"cannot read link identity of {name}") from error
        if link["ifname"] != name:
            # ``ip link show dev`` also resolves alternative names.
            raise NetworkdApplyError(
                f"{name} is an alternative name of {link['ifname']}, not a link name"
            )
        return dict(link)

    def _links(self) -> list[dict[str, Any]]:
        result = subprocess.run(
            ["ip", "-j", "-d", "link", "show"],
            check=True,
            capture_output=True,
            text=True,
            timeout=self.timeout,
        )
        try:
            links = json.loads(result.stdout)
            if not isinstance(links, list):
                raise TypeError("expected a JSON array of links")
            for link in links:
                _require_link_fields(link)
        except (KeyError, TypeError, ValueError) as error:
            raise NetworkdApplyError("cannot read Linux link identities") from error
        return links

    def _inspect_link(
        self, name: str, *, timeout: float | None = None
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["ip", "-j", "-d", "link", "show", "dev", name],
            check=False,
            capture_output=True,
            text=True,
            timeout=self.timeout if timeout is None else timeout,
        )

    def _ip(self, arguments: list[str]) -> None:
        subprocess.run(
            ["ip", *arguments],
            check=True,
            capture_output=True,
            text=True,
            timeout=self.timeout,
        )


def _missing_link(stderr: str) -> bool:
    return "Cannot find device" in stderr or "does not exist" in stderr


def _require_link_fields(link: Any) -> None:
    if (
        not isinstance(link, dict)
        or not isinstance(link["ifname"], str)
        or type(link["ifindex"]) is not int
        or not isinstance(link.get("linkinfo", {}), dict)
        or not isinstance(link.get("altnames", []), list)
    ):
        raise TypeError("unexpected iproute2 link JSON")


def _identity_issues(link: Mapping[str, Any], identity: LinkIdentity) -> list[str]:
    """Explain how an observed link differs from the identity it must have."""
    issues = []
    if identity.ifindex is not None and link["ifindex"] != identity.ifindex:
        issues.append(
            f"interface index {link['ifindex']} instead of {identity.ifindex}"
        )
    info = link.get("linkinfo", {})
    kind = info.get("info_kind")
    if identity.kind is DeviceKind.PHYSICAL:
        if kind in (DeviceKind.VLAN.value, DeviceKind.BRIDGE.value):
            issues.append(f"kind {kind} instead of a physical device")
    elif kind != identity.kind.value:
        issues.append(f"kind {kind} instead of {identity.kind.value}")
    elif identity.kind is DeviceKind.VLAN:
        data = info.get("info_data")
        tag = data.get("id") if isinstance(data, dict) else None
        if "link_netnsid" in link:
            issues.append("parent is in another network namespace")
        elif link.get("link") != identity.parent:
            issues.append(f"parent {link.get('link')} instead of {identity.parent}")
        if tag != identity.vlan_id:
            issues.append(f"VLAN ID {tag} instead of {identity.vlan_id}")
    return issues


@dataclass
class CandidateLink:
    """A virtual link the candidate asks networkd to create in this transaction."""

    device: NetworkDevice
    identity: LinkIdentity  # requested kind and VLAN parent/tag
    members: frozenset[str]  # Linux names of declared bridge members
    ifindex: int | None = None  # bound once observed after the candidate reload


@dataclass
class NativeLifecycleProgress:
    """Facts established by this invocation, used to scope recovery cleanup.

    A candidate name is only a place to look. Recovery deletes the link behind
    it only if that kernel object is absent from ``baseline_ifindexes`` and has
    the requested identity; once registered, its interface index must not
    change either.
    """

    deleted_names: set[str] = field(default_factory=set)
    refresh_files: set[str] = field(default_factory=set)
    candidates: dict[str, CandidateLink] = field(default_factory=dict)
    baseline_ifindexes: frozenset[int] | None = None
    reload_attempted: bool = False


@dataclass(frozen=True)
class NetworkdConfiguration:
    """Generated files, kept in memory until a future safe apply operation."""

    files: Mapping[str, str]


class NetworkBackend(Protocol):
    """Minimal boundary used by network-state orchestration.

    The sole implementation is Debian 13's systemd-networkd backend. Keeping
    this protocol small prevents native command details from leaking into the
    domain/state layer without creating a runtime plugin framework.
    """

    def artifact_hashes(self, candidate: NetworkdConfiguration) -> dict[str, str]: ...

    def inspect_artifact_drift(
        self, expected_hashes: Mapping[str, str], directory: Path
    ) -> tuple[ArtifactDrift, ...]: ...

    def installed_artifacts(self, directory: Path) -> dict[str, bytes]: ...

    def reconfigure_link(self, ifindex: int, timeout: float) -> None: ...

    def activate(
        self,
        candidate: NetworkdConfiguration,
        directory: Path,
        *,
        model: NetworkModel,
        verify: Callable[[], None] | None,
        verify_recovery: Callable[[], None] | None,
        record: Callable[[], None] | None,
        commit: ApplyCommit | None,
        reload_timeout: float,
        transition_plan: NetworkTransitionPlan | None,
    ) -> None: ...


class SystemdNetworkdBackend:
    """Small production backend facade for Debian 13 systemd-networkd.

    The domain and transition planner pass backend-neutral models/plans here;
    this implementation alone owns networkd rendering, artifact activation, and
    the scoped netlink lifecycle commands.
    """

    def __init__(self, activation: Callable[..., None] | None = None) -> None:
        # The optional composition hook keeps the public low-level ``apply``
        # primitive independently testable without adding a second backend.
        self._activation = activation

    def render(
        self,
        model: NetworkModel,
        ethernet_identities: Mapping[str, EthernetIdentity] | None = None,
    ) -> NetworkdConfiguration:
        return generate(model, ethernet_identities)

    def validate(self, candidate: NetworkdConfiguration) -> None:
        validate(candidate)

    def artifact_hashes(self, candidate: NetworkdConfiguration) -> dict[str, str]:
        return artifact_hashes(candidate)

    def inspect_artifact_drift(
        self, expected_hashes: Mapping[str, str], directory: Path
    ) -> tuple[ArtifactDrift, ...]:
        return inspect_artifact_drift(expected_hashes, directory)

    def installed_artifacts(self, directory: Path) -> dict[str, bytes]:
        return installed_artifacts(directory)

    def reconfigure_link(self, ifindex: int, timeout: float) -> None:
        NativeNetworkdOperations(timeout).reconfigure(ifindex)

    def activate(
        self,
        candidate: NetworkdConfiguration,
        directory: Path,
        *,
        model: NetworkModel,
        verify: Callable[[], None] | None,
        verify_recovery: Callable[[], None] | None,
        record: Callable[[], None] | None,
        commit: ApplyCommit | None,
        reload_timeout: float,
        transition_plan: NetworkTransitionPlan | None,
    ) -> None:
        activation = self._activation or apply
        activation(
            candidate,
            directory,
            model=model,
            verify=verify,
            verify_recovery=verify_recovery,
            record=record,
            commit=commit,
            reload_timeout=reload_timeout,
            transition_plan=transition_plan,
        )


@dataclass(frozen=True)
class NetworkTemplateContext:
    """Fully resolved values needed to render one systemd-networkd file."""

    device: str
    path: str | None
    permanent_mac: str | None
    mtu: int | None
    activation_policy: str | None
    addresses: tuple[str, ...]
    dhcp: str | None
    dhcp_v4: "DHCPv4TemplateContext | None"
    ipv6_accept_ra: str | None
    pd_upstream: bool
    pd_link: bool
    ra_link: bool
    link_local_addressing: str | None
    vlans: tuple[str, ...]
    bridge: str | None
    routes: tuple["RouteTemplateContext", ...]


@dataclass(frozen=True)
class RouteTemplateContext:
    """Native syntax values for one fully resolved static route."""

    destination: str
    gateway: str | None
    gateway_onlink: str | None


@dataclass(frozen=True)
class DHCPv4TemplateContext:
    """Explicit native DHCPv4 policy derived from Kavernis domain intent."""

    use_hostname: str
    send_hostname: str
    use_dns: str
    use_routes: str
    use_ntp: str
    route_metric: int | None


@dataclass(frozen=True)
class VlanNetdevTemplateContext:
    """Fully resolved values needed to render one VLAN .netdev file."""

    device: str
    tag: int


@dataclass(frozen=True)
class BridgeNetdevTemplateContext:
    """Fully resolved values needed to render one bridge .netdev file."""

    device: str
    stp: str


def generate(
    model: NetworkModel,
    ethernet_identities: Mapping[str, EthernetIdentity] | None = None,
) -> NetworkdConfiguration:
    """Render each device's topology and L3 configuration.

    KeepConfiguration=yes preserves foreign addresses during networkd reload.
    Networkd still retires its own static addresses omitted from the new file.
    """
    interfaces = {interface.device: interface for interface in model.interfaces}
    children: dict[str, list[str]] = {device.id: [] for device in model.devices}
    bridges: dict[str, str] = {}
    for device in model.devices:
        if isinstance(device.settings, VLANSettings):
            children[device.settings.parent].append(device.name)
        elif isinstance(device.settings, BridgeSettings):
            for member in device.settings.members:
                bridges[member] = device.name

    gateways = {gateway.id: gateway for gateway in model.routing.gateways}
    routes: dict[str, list[RouteTemplateContext]] = {
        interface.id: [] for interface in model.interfaces
    }
    for route in sorted(model.routing.routes, key=lambda item: item.id):
        gateway = gateways[route.gateway]
        routes[gateway.interface].append(
            RouteTemplateContext(
                destination=str(route.network),
                gateway=str(gateway.address) if gateway.address is not None else None,
                gateway_onlink=(
                    "yes"
                    if effective_onlink(
                        next(i for i in model.interfaces if i.id == gateway.interface),
                        gateway,
                    )
                    else None
                ),
            )
        )

    files: dict[str, str] = {}
    for device in sorted(model.devices, key=lambda item: item.id):
        interface = interfaces.get(device.id)
        stem = f"10-kavernis-{device.id}"
        settings = device.settings
        activation_policy = None
        identity = None
        if isinstance(settings, PhysicalSettings):
            if settings.enabled is not None:
                activation_policy = "up" if settings.enabled else "always-down"
            if binds_hardware(settings):
                # Hardware policy names the NIC itself. Only a link that is not
                # Ethernet hardware, such as veth, is matched by its name alone.
                identity = (ethernet_identities or {}).get(device.id)
            if settings.manages_link:
                if identity is None:
                    raise NetworkdValidationError(
                        f"{device.name}: missing Ethernet identity"
                    )
                filename, content = render_link(device.id, settings, identity)
                files[filename] = content
        files[f"{stem}.network"] = _render_network(
            device.name,
            interface.addressing if interface else InterfaceAddressing(),
            sorted(children[device.id]),
            bridges.get(device.id),
            tuple(routes[interface.id]) if interface else (),
            mtu=device.mtu,
            activation_policy=activation_policy,
            identity=identity,
        )
        if isinstance(device.settings, VLANSettings):
            files[f"{stem}.netdev"] = render_template(
                "network/vlan.netdev.j2",
                asdict(VlanNetdevTemplateContext(device.name, device.settings.tag)),
            )
        elif isinstance(device.settings, BridgeSettings):
            files[f"{stem}.netdev"] = render_template(
                "network/bridge.netdev.j2",
                asdict(
                    BridgeNetdevTemplateContext(
                        device.name,
                        "yes" if device.settings.stp else "no",
                    )
                ),
            )
    candidate = NetworkdConfiguration(files=files)
    validate(candidate)
    return candidate


def validate(candidate: NetworkdConfiguration) -> None:
    """Validate the generated networkd candidate before any future apply step.

    systemd-networkd has no standalone, side-effect-free syntax verifier for
    .network files. This validation therefore verifies the constrained native
    syntax generated by this backend. Native service validation belongs to the
    controlled integration/apply environment.
    """
    if not candidate.files:
        raise NetworkdValidationError(
            "networkd candidate must contain at least one file"
        )

    for filename, content in candidate.files.items():
        if not (
            MANAGED_FILENAME.fullmatch(filename) or LINK_FILENAME.fullmatch(filename)
        ):
            raise NetworkdValidationError(f"unsafe networkd filename: {filename}")
        if "/" in filename or "\\" in filename:
            raise NetworkdValidationError(f"unsafe networkd filename: {filename}")
        if filename.endswith(".link"):
            try:
                validate_link(filename, content)
            except ValueError as error:
                raise NetworkdValidationError(str(error)) from error
        elif filename.endswith(".netdev"):
            if "\nKind=bridge\n" in content:
                _validate_bridge_netdev(filename, content)
            else:
                _validate_vlan_netdev(filename, content)
        else:
            _validate_network(filename, content)
        if not content.endswith("\n"):
            raise NetworkdValidationError(
                f"networkd content must end with newline: {filename}"
            )


def apply(
    candidate: NetworkdConfiguration,
    directory: Path = Path("/etc/systemd/network"),
    *,
    model: NetworkModel | None = None,
    verify: Callable[[], None] | None = None,
    verify_recovery: Callable[[], None] | None = None,
    record: Callable[[], None] | None = None,
    commit: ApplyCommit | None = None,
    reload_timeout: float = 15.0,
    transition_plan: NetworkTransitionPlan | None = None,
) -> None:
    """Install/reload within a narrow recovery boundary, then verify and record.

    Without callbacks this is an artifact activation primitive, not evidence of
    runtime convergence. Core supplies verification and durable-record callbacks.
    """
    validate(candidate)
    if not isfinite(reload_timeout) or reload_timeout <= 0:
        raise ValueError("reload timeout must be positive")
    desired = {name: content.encode() for name, content in candidate.files.items()}
    try:
        previous = _managed_files_bytes(directory)
        desired_links = recorded_links(desired)
        if desired_links:
            check_link_ownership(
                directory,
                {key: identity for key, (_, identity) in desired_links.items()},
                {name for name in previous if LINK_FILENAME.fullmatch(name)},
                {name for name, _ in desired_links.values()},
            )
    except OSError as error:
        raise NetworkdApplyError(f"cannot read managed artifacts: {error}") from error
    except BaseException as error:
        error.add_note("apply interrupted before native mutation; recovery not needed")
        raise
    phase = "artifact mutation"
    operations = NativeNetworkdOperations(reload_timeout)
    lifecycle = NativeLifecycleProgress()
    try:
        directory.mkdir(parents=True, exist_ok=True)
        stale = sorted(set(previous) - set(candidate.files))
        # A superseded Ethernet generation goes first. An interruption may then
        # leave a NIC without Kavernis policy, which drift reports and the stock
        # policy tolerates, but never two competing generations for one NIC.
        for filename in stale:
            if LINK_FILENAME.fullmatch(filename):
                (directory / filename).unlink()
        _sync_directory(directory)
        for filename, content in desired.items():
            _install_artifact(directory / filename, content, previous.get(filename))
        for filename in stale:
            if not LINK_FILENAME.fullmatch(filename):
                (directory / filename).unlink()
        _sync_directory(directory)
        if transition_plan is not None and transition_plan.has_structural_operations:
            if model is None:
                raise ValueError(
                    "structural network transition requires a target model"
                )
            # Retire immutable identities before networkd sees the candidate.
            phase = "native device lifecycle"
            operations.execute_lifecycle(transition_plan, model, lifecycle)
        phase = "native reload"
        lifecycle.reload_attempted = True
        operations.reload(check=True)
        if transition_plan is not None:
            phase = "candidate link registration"
            operations.register_candidates(lifecycle)
            phase = "bridge member detachment"
            operations.detach_standalone_ports(transition_plan, lifecycle)
        phase = "runtime verification"
        if verify is not None:
            verify()
        phase = "applied-state recording"
        if record is not None:
            record()
    except BaseException as error:
        # Deliberately narrow: after persistent mutation starts, even cancellation
        # owes best-effort restoration. Never replace the original cancellation.
        if commit is not None and commit.phase is CommitPhase.COMMITTED:
            error.add_note(
                "interrupted after verified success was durably recorded; "
                "native configuration and successful outcome retained"
            )
            raise
        if commit is not None and commit.phase is CommitPhase.COMMIT_ATTEMPTED:
            error.add_note(
                "durable recording outcome is uncertain after commit was attempted; "
                "native recovery not attempted; inspect SQLite and Linux"
            )
            raise
        recovery = _recover(
            directory,
            previous,
            verify_recovery,
            operations,
            lifecycle,
        )
        if any(
            name.endswith(".link") and previous.get(name) != desired.get(name)
            for name in previous.keys() | desired.keys()
        ):
            recovery += (
                "; .link file recovery cannot undo an intervening udev activation"
            )
        detail = f"apply failed during {phase}: {error}; {recovery}"
        if isinstance(error, subprocess.CalledProcessError):
            detail += f"; {error.stderr}"
        if isinstance(error, (OSError, subprocess.SubprocessError)):
            raise NetworkdApplyError(detail) from error
        error.add_note(detail)
        raise


def _recover(
    directory: Path,
    previous: Mapping[str, bytes],
    verify: Callable[[], None] | None,
    operations: NativeNetworkdOperations,
    lifecycle: NativeLifecycleProgress,
) -> str:
    """Best effort cleanup, reporting each boundary without losing the cause."""
    try:
        _restore(directory, previous, lifecycle.refresh_files)
    except BaseException as error:
        return f"artifact recovery failed: {type(error).__name__}: {error}"
    details = ["previous files restored"]
    # Before the candidate reload networkd cannot have created any candidate.
    created = lifecycle.reload_attempted and bool(lifecycle.candidates)
    incomplete = False
    if created:
        # A surviving candidate can block its previous identity, for example a
        # renamed VLAN holding the parent/tag pair. Remove it before reloading.
        try:
            removed, failures = operations.remove_candidate_links(lifecycle)
            if removed:
                details.append(
                    "removed links created by this transaction: " + ", ".join(removed)
                )
            details.append(
                "scoped virtual cleanup failed: " + "; ".join(failures)
                if failures
                else "scoped virtual cleanup completed"
            )
        except BaseException as error:
            details.append(f"scoped virtual cleanup failed: {error}")
    try:
        recovery = operations.reload(check=False)
        if recovery.returncode:
            details.append(
                "recovery reload failed: "
                f"{recovery.stderr.strip() or recovery.returncode}"
            )
            return "; ".join(details)
        details.append("previous configuration reloaded")
    except BaseException as error:
        details.append(f"recovery reload failed: {error}")
        return "; ".join(details)
    if created:
        # Also catches a link that networkd created late, after the cleanup.
        try:
            remaining = operations.surviving_candidates(lifecycle)
            if remaining:
                incomplete = True
                details.append(
                    "links with candidate names remain after recovery: "
                    + ", ".join(remaining)
                    + "; inspect them before retrying"
                )
        except BaseException as error:
            incomplete = True
            details.append(f"cannot inspect candidate links after recovery: {error}")
    if verify is None:
        return "; ".join([*details, "runtime restoration unverified"])
    try:
        verify()
    except BaseException as error:
        return "; ".join(
            [*details, f"runtime recovery failed: {type(error).__name__}: {error}"]
        )
    if incomplete:
        return "; ".join([*details, "runtime recovery incomplete"])
    return "; ".join([*details, "required static runtime restoration verified"])


def installed_artifacts(directory: Path) -> dict[str, bytes]:
    """The Kavernis-owned networkd files currently on the host."""
    try:
        return _managed_files_bytes(directory)
    except OSError as error:
        raise NetworkdApplyError(f"cannot read managed artifacts: {error}") from error


def artifact_hashes(candidate: NetworkdConfiguration) -> dict[str, str]:
    """Return deterministic SHA-256 hashes for a validated managed candidate."""
    validate(candidate)
    return {
        filename: hashlib.sha256(content.encode("utf-8")).hexdigest()
        for filename, content in sorted(candidate.files.items())
    }


def inspect_artifact_drift(
    expected_hashes: Mapping[str, str],
    directory: Path = Path("/etc/systemd/network"),
) -> tuple[ArtifactDrift, ...]:
    """Compare only Kavernis-owned networkd artifacts with applied hashes."""
    try:
        actual = _managed_files_bytes(directory)
    except OSError as error:
        raise NetworkdApplyError(
            f"cannot inspect networkd artifacts: {error}"
        ) from error
    drift: list[ArtifactDrift] = []
    for filename, expected_hash in sorted(expected_hashes.items()):
        contents = actual.pop(filename, None)
        if contents is None:
            drift.append(ArtifactDrift(filename, ArtifactDriftKind.MISSING))
        elif hashlib.sha256(contents).hexdigest() != expected_hash:
            drift.append(ArtifactDrift(filename, ArtifactDriftKind.MODIFIED))
    drift.extend(
        ArtifactDrift(filename, ArtifactDriftKind.UNEXPECTED)
        for filename in sorted(actual)
    )
    return tuple(drift)


def _managed_files_bytes(directory: Path) -> dict[str, bytes]:
    """Read only regular owned artifacts, preserving exact bytes for recovery."""
    if not directory.exists():
        return {}
    result: dict[str, bytes] = {}
    for path in directory.iterdir():
        if MANAGED_FILENAME.fullmatch(path.name) or LINK_FILENAME.fullmatch(path.name):
            if path.is_symlink() or not path.is_file():
                raise OSError(f"managed artifact is not a regular file: {path}")
            result[path.name] = path.read_bytes()
    return result


def _write_atomically(path: Path, content: str | bytes) -> None:
    """Replace one native configuration file without exposing partial content.

    Native networkd artifacts must be world-readable irrespective of the
    process umask, tempfile defaults, or an existing artifact's mode.
    """
    descriptor, temporary_name = tempfile.mkstemp(prefix=".kavernis-", dir=path.parent)
    try:
        with os.fdopen(descriptor, "wb") as temporary:
            temporary.write(
                content.encode("utf-8") if isinstance(content, str) else content
            )
            temporary.flush()
            os.fsync(temporary.fileno())
        os.chmod(temporary_name, NETWORKD_FILE_MODE)
        os.replace(temporary_name, path)
    except BaseException as error:
        try:
            os.unlink(temporary_name)
        except FileNotFoundError:
            pass
        except OSError as cleanup_error:
            error.add_note(f"temporary-file cleanup failed: {cleanup_error}")
        raise


def _sync_directory(directory: Path) -> None:
    descriptor = os.open(directory, os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _install_artifact(path: Path, content: bytes, existing: bytes | None) -> None:
    if content != existing or stat.S_IMODE(path.stat().st_mode) != NETWORKD_FILE_MODE:
        _write_atomically(path, content)


def _restore(directory: Path, previous: Mapping[str, bytes], refresh: set[str]) -> None:
    """Atomically restore prior files, then remove newly introduced artifacts."""
    if not directory.exists():
        return
    current = _managed_files_bytes(directory)
    for filename, content in previous.items():
        # Even a failure before the target reload may have detached a port or
        # deleted a VLAN. A fresh old netdev invalidates its parent's cached
        # Network object in v257, causing stacked creation on recovery reload.
        existing = None if filename in refresh else current.get(filename)
        _install_artifact(directory / filename, content, existing)
    for filename in sorted(set(current) - set(previous)):
        (directory / filename).unlink()
    _sync_directory(directory)


def _validate_network(filename: str, content: str) -> None:
    """Accept only the constrained syntax emitted by the packaged template."""
    pattern = (
        r"\[Match\]\nName=[A-Za-z0-9_.:-]+\n"
        rf"(?:Path={PATH_PATTERN}\nPermanentMACAddress={MAC_PATTERN}\n)?\n"
        r"(?:\[Link\]\n(?:MTUBytes=[0-9]+\n)?"
        r"(?:ActivationPolicy=(?:up|always-down)\n)?\n)?\[Network\]\n"
        r"(?:KeepConfiguration=yes\n)?"
        r"(?:Address=[A-Za-z0-9_.:%/-]+\n)*"
        r"(?:IPv6AcceptRA=(?:yes|no)\n)?"
        r"(?:DHCP=(?:yes|no|ipv4|ipv6)\n)?"
        r"(?:LinkLocalAddressing=(?:no|ipv6)\n)?"
        r"(?:VLAN=[A-Za-z0-9_.-]{1,15}\n)*"
        r"(?:Bridge=[A-Za-z0-9_.-]{1,15}\n)?"
        r"(?:DHCPPrefixDelegation=no\n)?(?:IPv6SendRA=no\n)?(?:IPv6Forwarding=yes\n)?"
        r"(?:\n\[IPv6AcceptRA\]\nDHCPv6Client=no\n"
        r"UseAutonomousPrefix=no\nUseDNS=no\nUseDomains=no\n)?"
        r"(?:\n\[DHCPv4\]\nUseHostname=(?:yes|no)\n"
        r"SendHostname=(?:yes|no)\nUseDNS=(?:yes|no)\n"
        r"UseRoutes=(?:yes|no)\nUseNTP=(?:yes|no)\n(?:RouteMetric=[0-9]+\n)?)?"
        r"(?:\n\[Route\]\nDestination=[A-Za-z0-9_.:%/-]+\n"
        r"(?:Gateway=[A-Za-z0-9_.:%-]+\n)?(?:GatewayOnLink=yes\n)?)*"
    )
    if re.fullmatch(pattern, content) is None:
        raise NetworkdValidationError(f"invalid networkd content for {filename}")
    try:
        for line in content.splitlines():
            key, _, value = line.partition("=")
            if key == "MTUBytes" and not MIN_MTU <= int(value) <= MAX_MTU:
                raise ValueError("invalid link MTU")
            if key == "Address":
                ip_interface(value)
            elif key == "Destination":
                ip_network(value)
            elif key == "Gateway":
                ip_address(value)
            elif key == "RouteMetric" and not 0 <= int(value) <= 4294967295:
                raise ValueError("invalid DHCP route metric")
    except ValueError as error:
        raise NetworkdValidationError(
            f"invalid networkd content for {filename}: {error}"
        ) from error


def _validate_vlan_netdev(filename: str, content: str) -> None:
    match = re.fullmatch(
        r"\[NetDev\]\nName=([A-Za-z0-9_.-]{1,15})\nKind=vlan\n\n"
        r"\[VLAN\]\nId=([0-9]+)\n",
        content,
    )
    if match is None or match[1] in {".", ".."} or not 1 <= int(match[2]) <= 4094:
        raise NetworkdValidationError(f"invalid VLAN netdev content for {filename}")


def _validate_bridge_netdev(filename: str, content: str) -> None:
    match = re.fullmatch(
        r"\[NetDev\]\nName=([A-Za-z0-9_.-]{1,15})\nKind=bridge\n\n"
        r"\[Bridge\]\nSTP=(yes|no)\n",
        content,
    )
    if match is None or match[1] in {".", ".."}:
        raise NetworkdValidationError(f"invalid bridge netdev content for {filename}")


def _render_network(
    device_name: str,
    addressing: InterfaceAddressing,
    vlans: Sequence[str] = (),
    bridge: str | None = None,
    routes: tuple[RouteTemplateContext, ...] = (),
    *,
    mtu: int | None = None,
    activation_policy: str | None = None,
    identity: EthernetIdentity | None = None,
) -> str:
    """Resolve network intent into the limited context used by the template."""
    addresses = tuple(
        str(address)
        for family in (addressing.ipv4, addressing.ipv6)
        for address in family.addresses
    )
    ipv6_accept_ra: str | None = None
    if addressing.ipv6.mode is IPv6AddressMode.STATIC:
        ipv6_accept_ra = "no"
    elif addressing.ipv6.mode is IPv6AddressMode.SLAAC:
        ipv6_accept_ra = "yes"
    elif addressing.ipv6.mode is IPv6AddressMode.DISABLED:
        ipv6_accept_ra = "no"

    dhcp: str | None = "no"
    dhcp_v4: DHCPv4TemplateContext | None = None
    pd_upstream = addressing.ipv6.delegation is not None
    pd_downstream = addressing.ipv6.mode is IPv6AddressMode.DELEGATED
    if pd_upstream:
        ipv6_accept_ra = "yes"
    elif pd_downstream:
        ipv6_accept_ra = "no"
    networkd_dhcp6 = addressing.ipv6.mode is IPv6AddressMode.DHCP6 and not pd_upstream
    if addressing.ipv4.mode is IPv4AddressMode.DHCP and networkd_dhcp6:
        dhcp = "yes"
    elif addressing.ipv4.mode is IPv4AddressMode.DHCP:
        dhcp = "ipv4"
    elif networkd_dhcp6:
        dhcp = "ipv6"

    if addressing.ipv4.mode is IPv4AddressMode.DHCP:
        if addressing.ipv4.dhcp is None:
            raise NetworkdValidationError(
                f"DHCP IPv4 interface {device_name} has no DHCPv4 policy"
            )
        dhcp_v4 = DHCPv4TemplateContext(
            use_hostname="yes" if addressing.ipv4.dhcp.use_hostname else "no",
            send_hostname="yes" if addressing.ipv4.dhcp.send_hostname else "no",
            use_dns="yes" if addressing.ipv4.dhcp.use_dns else "no",
            use_routes="yes" if addressing.ipv4.dhcp.use_routes else "no",
            use_ntp="yes" if addressing.ipv4.dhcp.use_ntp else "no",
            route_metric=addressing.ipv4.dhcp.route_metric,
        )

    link_local_addressing = (
        "no" if addressing.ipv6.mode is IPv6AddressMode.DISABLED else "ipv6"
    )

    context = NetworkTemplateContext(
        device=device_name,
        path=identity.path if identity else None,
        permanent_mac=identity.permanent_mac if identity else None,
        mtu=mtu,
        activation_policy=activation_policy,
        addresses=addresses,
        dhcp=dhcp,
        dhcp_v4=dhcp_v4,
        ipv6_accept_ra=ipv6_accept_ra,
        pd_upstream=pd_upstream,
        pd_link=pd_upstream or pd_downstream,
        ra_link=addressing.ipv6.ra.enabled,
        link_local_addressing=link_local_addressing,
        vlans=tuple(vlans),
        bridge=bridge,
        routes=routes,
    )
    return render_template("network/network.j2", asdict(context))
