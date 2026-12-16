"""Deterministic, Debian-networkd structural transition planning.

The plan is deliberately backend-neutral: it describes only Kavernis device
identities and dependencies. The systemd-networkd backend owns the native
`ip` and `networkctl` operations used to implement it.
"""

from dataclasses import dataclass, replace
from enum import StrEnum

from kavernis.backends.network_runtime import NetworkRuntimeSnapshot, topology_issues
from kavernis.models.device import (
    BridgeSettings,
    DeviceKind,
    NetworkDevice,
    PhysicalSettings,
    VLANSettings,
)
from kavernis.models.interface import IPv6AddressMode
from kavernis.models.network import NetworkModel


class UnsupportedNetworkTransition(ValueError):
    """A transition would recreate, remove, or overwrite a physical device."""


class TransitionKind(StrEnum):
    NEW = "new"
    UNCHANGED = "unchanged"
    RELOAD = "reload"
    REPLACE = "replacement required"
    REMOVE = "removal required"


class TransitionOperationKind(StrEnum):
    DETACH = "detach"
    DELETE = "delete"
    RELOAD = "reload"
    CREATE = "create"
    UPDATE = "update"
    ATTACH = "attach"
    VERIFY = "verify"


@dataclass(frozen=True)
class DeviceTransition:
    device_id: str
    kind: TransitionKind
    detail: str


@dataclass(frozen=True)
class LinkIdentity:
    """Immutable kernel properties a link must still have when it is mutated.

    Detach and delete operations carry the applied identity of their target.
    ``ifindex`` is bound by :func:`plan_transition` from the observation that
    validated the applied topology; a draft plan has none.
    """

    kind: DeviceKind
    parent: str | None = None  # Linux name of a VLAN's parent
    vlan_id: int | None = None
    ifindex: int | None = None


@dataclass(frozen=True)
class TransitionOperation:
    """One ordered, backend-neutral action shown in a live transition plan."""

    kind: TransitionOperationKind
    device_id: str
    device_name: str
    detail: str
    previous_master: str | None = None
    identity: LinkIdentity | None = None


@dataclass(frozen=True)
class MtuChange:
    device_id: str
    device_name: str
    before: int | None
    after: int | None


@dataclass(frozen=True)
class PhysicalChange:
    device_id: str
    device_name: str
    property: str
    before: str | bool | int | None
    after: str | bool | int | None
    affected: tuple[str, ...]


@dataclass(frozen=True)
class NetworkTransitionPlan:
    """Validated operations and identities scoped to one apply transaction."""

    transitions: tuple[DeviceTransition, ...]
    operations: tuple[TransitionOperation, ...]
    previous_virtual_names: tuple[str, ...]
    candidate_virtual_names: tuple[str, ...]
    recovery_virtual_names: tuple[str, ...]
    mtu_changes: tuple[MtuChange, ...] = ()
    physical_changes: tuple[PhysicalChange, ...] = ()
    physical_ifindices: tuple[tuple[str, int], ...] = ()

    @property
    def requires_lifecycle(self) -> bool:
        return any(
            operation.kind
            in (TransitionOperationKind.DETACH, TransitionOperationKind.DELETE)
            for operation in self.operations
        )

    @property
    def has_structural_operations(self) -> bool:
        """Whether this change needs device-level, rather than L3-only, work."""
        return bool(self.operations)

    @property
    def recovery_delete_names(self) -> tuple[str, ...]:
        """Only owned identities that recovery may safely delete."""
        return self.recovery_virtual_names


def classify_transitions(
    previous: NetworkModel | None,
    desired: NetworkModel,
) -> tuple[DeviceTransition, ...]:
    old = {device.id: device for device in previous.devices} if previous else {}
    new = {device.id: device for device in desired.devices}
    result = []
    for identifier in sorted(old.keys() | new.keys()):
        before, after = old.get(identifier), new.get(identifier)
        if before is None:
            kind, detail = TransitionKind.NEW, f"create/adopt {after}"
        elif after is None:
            kind, detail = TransitionKind.REMOVE, f"remove {before}"
        elif (
            before.name == after.name
            and before.settings == after.settings
            and (before.mtu != after.mtu)
        ):
            kind, detail = TransitionKind.RELOAD, "update link MTU configuration"
        elif (
            before != after
            and before.name == after.name
            and isinstance(before.settings, (BridgeSettings, PhysicalSettings))
            and type(before.settings) is type(after.settings)
        ):
            kind, detail = (
                TransitionKind.RELOAD,
                f"update {after.kind.value} settings in place",
            )
        elif before != after:
            kind, detail = TransitionKind.REPLACE, f"change {before} to {after}"
        elif previous == desired:
            kind, detail = TransitionKind.UNCHANGED, "unchanged intent"
        else:
            kind, detail = TransitionKind.RELOAD, "same topology; reload L3 intent"
        result.append(DeviceTransition(identifier, kind, detail))
    return tuple(result)


def plan_transition(
    previous: NetworkModel | None,
    desired: NetworkModel,
    observed: NetworkRuntimeSnapshot,
) -> NetworkTransitionPlan:
    """Validate ownership and produce safe, dependency-ordered live operations."""
    draft = draft_transition(previous, desired)
    old = {device.id: device for device in previous.devices} if previous else {}
    new = {device.id: device for device in desired.devices}

    if previous:
        retired = _absent_retirements(previous, desired, observed)
        issues = topology_issues(_without_retired(previous, retired), observed)
        if issues:
            raise UnsupportedNetworkTransition(
                "Applied topology does not match Linux; cannot safely plan a "
                "structural transition: " + "; ".join(issues)
            )

    links = {link.name: link for link in observed.links}
    physical_ifindices = []
    for name in sorted({change.device_name for change in draft.physical_changes}):
        target = links.get(name)
        if target is None or target.ifindex is None or target.ifindex <= 0:
            raise UnsupportedNetworkTransition(
                f"cannot identify physical device {name}"
            )
        physical_ifindices.append((name, target.ifindex))
    for device in new.values():
        link = links.get(device.name)
        if (
            not isinstance(device.settings, PhysicalSettings)
            or link is None
            or device.mtu is None
        ):
            continue
        if (link.min_mtu and device.mtu < link.min_mtu) or (
            link.max_mtu and device.mtu > link.max_mtu
        ):
            raise UnsupportedNetworkTransition(
                f"physical device {device.name}: requested MTU {device.mtu} is outside "
                f"the reported driver limits "
                f"({link.min_mtu or 'unknown'}–{link.max_mtu or 'unknown'})"
            )
    previous_virtual_by_name = {
        device.name: device
        for device in old.values()
        if not isinstance(device.settings, PhysicalSettings)
    }
    for identifier in sorted(old.keys() | new.keys()):
        before, after = old.get(identifier), new.get(identifier)
        if before is None and after is not None:
            link = links.get(after.name)
            if isinstance(after.settings, PhysicalSettings):
                if link is None:
                    raise UnsupportedNetworkTransition(
                        f"physical device {after.name} is missing before apply"
                    )
                if link.kind in ("bridge", "vlan") or link.master is not None:
                    raise UnsupportedNetworkTransition(
                        f"physical device {after.name} has conflicting type/bridge "
                        "membership before adoption"
                    )
            elif link is not None:
                raise UnsupportedNetworkTransition(
                    f"new virtual device {after.name} already exists without an "
                    "applied identity; ownership cannot be established"
                )
        elif (
            before is not None
            and after is not None
            and not isinstance(after.settings, PhysicalSettings)
        ):
            link = links.get(after.name)
            established = previous_virtual_by_name.get(after.name)
            if link is not None and established is not before:
                raise UnsupportedNetworkTransition(
                    f"candidate virtual device {after.name} conflicts with an "
                    "existing link whose ownership cannot be established"
                )

    # Bind each detach/delete target to the kernel object that was just checked
    # against the applied topology. The backend re-verifies it before mutating.
    operations = tuple(
        replace(
            operation,
            identity=replace(
                operation.identity, ifindex=links[operation.device_name].ifindex
            ),
        )
        if operation.identity is not None and operation.device_name in links
        else operation
        for operation in draft.operations
    )

    # Apply reaches this point only after every candidate identity was checked
    # against the pre-mutation snapshot. Recovery may therefore clean up only
    # names that were either applied identities or confirmed absent candidates.
    return replace(
        draft,
        operations=operations,
        recovery_virtual_names=_recovery_names(draft, old, new),
        physical_ifindices=tuple(physical_ifindices),
    )


def _absent_retirements(
    previous: NetworkModel, desired: NetworkModel, observed: NetworkRuntimeSnapshot
) -> frozenset[str]:
    """Physical declarations that may be dropped because their NIC is gone.

    A declaration of hardware that still exists is never retired: its settings
    are removed instead. Nothing here touches Linux; the declaration only stops
    being managed. Devices layered on the missing NIC would also be gone, so
    they must be dealt with first.
    """
    remaining = {device.id for device in desired.devices}
    present = {link.name for link in observed.links}
    retired = set()
    for device in previous.devices:
        if not isinstance(device.settings, PhysicalSettings):
            continue
        if device.id in remaining:
            continue
        if device.name in present:
            raise UnsupportedNetworkTransition(
                f"physical device '{device.id}' still exists as {device.name} and "
                "cannot be retired; keep its declaration and remove its settings"
            )
        layered = sorted(
            other.id
            for other in previous.devices
            if (
                isinstance(other.settings, VLANSettings)
                and other.settings.parent == device.id
            )
            or (
                isinstance(other.settings, BridgeSettings)
                and device.id in other.settings.members
            )
        )
        if layered:
            raise UnsupportedNetworkTransition(
                f"physical device '{device.id}' is absent and cannot be retired "
                f"while {', '.join(layered)} depend on it"
            )
        retired.add(device.id)
    return frozenset(retired)


def _without_retired(model: NetworkModel, retired: frozenset[str]) -> NetworkModel:
    return replace(
        model,
        devices=tuple(item for item in model.devices if item.id not in retired),
        interfaces=tuple(
            item for item in model.interfaces if item.device not in retired
        ),
    )


def draft_transition(
    previous: NetworkModel | None,
    desired: NetworkModel,
) -> NetworkTransitionPlan:
    """Build a side-effect-free plan without claiming runtime applicability.

    This powers ``kavernis plan network`` before an appliance has an applied
    baseline.  Live apply always calls :func:`plan_transition`, which adds the
    observed-topology ownership checks before native mutation.
    """
    transitions = classify_transitions(previous, desired)
    old = {device.id: device for device in previous.devices} if previous else {}
    new = {device.id: device for device in desired.devices}

    for identifier in sorted(old.keys() | new.keys()):
        before, after = old.get(identifier), new.get(identifier)
        if before is not None and after is not None and before.kind is not after.kind:
            raise UnsupportedNetworkTransition(
                f"device '{identifier}' cannot change kind from "
                f"{before.kind.value} to {after.kind.value}"
            )
        if before is not None and isinstance(before.settings, PhysicalSettings):
            # Retirement needs the runtime: see _absent_retirements().
            if after is not None and after.name != before.name:
                raise UnsupportedNetworkTransition(
                    f"physical device '{identifier}' cannot be renamed or recreated"
                )

    operations = _structural_operations(old, new)
    mtu_changes = []
    physical_changes: list[PhysicalChange] = []
    for identifier, device in sorted(new.items()):
        before = old.get(identifier)
        previous_mtu = before.mtu if before and before.name == device.name else None
        if previous_mtu != device.mtu:
            mtu_changes.append(
                MtuChange(identifier, device.name, previous_mtu, device.mtu)
            )
        if isinstance(device.settings, PhysicalSettings):
            old_settings = (
                before.settings
                if before and isinstance(before.settings, PhysicalSettings)
                else PhysicalSettings()
            )
            changes = [
                (key, old_value, new_value)
                for (key, old_value), (_, new_value) in zip(
                    physical_properties(old_settings),
                    physical_properties(device.settings),
                    strict=True,
                )
                if old_value != new_value
            ]
            if changes:
                affected = set(affected_resources(desired, identifier))
                if previous is not None:
                    affected.update(affected_resources(previous, identifier))
                physical_changes.extend(
                    PhysicalChange(
                        identifier,
                        device.name,
                        key,
                        old_value,
                        new_value,
                        tuple(sorted(affected)),
                    )
                    for key, old_value, new_value in changes
                )
    previous_virtual_names = tuple(
        sorted(
            device.name
            for device in old.values()
            if not isinstance(device.settings, PhysicalSettings)
        )
    )
    candidate_virtual_names = tuple(
        sorted(
            device.name
            for device in new.values()
            if not isinstance(device.settings, PhysicalSettings)
        )
    )
    return NetworkTransitionPlan(
        transitions,
        tuple(operations),
        previous_virtual_names,
        candidate_virtual_names,
        (),
        tuple(mtu_changes),
        tuple(physical_changes),
    )


def physical_properties(
    settings: PhysicalSettings,
) -> tuple[tuple[str, str | int | bool | None], ...]:
    ethernet = settings.ethernet
    return (
        ("enabled", settings.enabled),
        ("mac_address", settings.mac_address),
        ("ethernet.autonegotiation", ethernet.autonegotiation),
        ("ethernet.speed", ethernet.speed),
        ("ethernet.duplex", ethernet.duplex),
        ("ethernet.wake_on_lan", ethernet.wake_on_lan),
    )


def affected_resources(model: NetworkModel, identifier: str) -> tuple[str, ...]:
    affected = {identifier}
    for device in model.devices:
        if (
            isinstance(device.settings, VLANSettings)
            and device.settings.parent == identifier
        ):
            affected.add(device.id)
    for device in model.devices:
        if isinstance(device.settings, BridgeSettings) and affected.intersection(
            device.settings.members
        ):
            affected.add(device.id)
    interfaces = [
        interface for interface in model.interfaces if interface.device in affected
    ]
    resources = {
        f"device {device.id}"
        for device in model.devices
        if device.id in affected and device.id != identifier
    }
    resources.update(f"interface {interface.id}" for interface in interfaces)
    if any(
        interface.addressing.ipv6.delegation is not None
        or interface.addressing.ipv6.mode is IPv6AddressMode.DELEGATED
        for interface in interfaces
    ):
        resources.add("DHCPv6-PD")
    return tuple(sorted(resources))


def validate_transition(
    previous: NetworkModel | None,
    desired: NetworkModel,
    observed: NetworkRuntimeSnapshot,
) -> tuple[DeviceTransition, ...]:
    """Backward-compatible validation entry point for callers needing labels."""
    return plan_transition(previous, desired, observed).transitions


def _structural_operations(
    old: dict[str, NetworkDevice], new: dict[str, NetworkDevice]
) -> list[TransitionOperation]:
    """Order link retirement before reload and standalone port detachment after."""
    operations: list[TransitionOperation] = []
    affected_bridges = {
        identifier
        for identifier, device in old.items()
        if isinstance(device.settings, BridgeSettings)
        and (
            identifier not in new
            or not isinstance(new[identifier].settings, BridgeSettings)
            or device.name != new[identifier].name
        )
    }
    detached: set[str] = set()

    # A bridge owns its member attachment, so detach every old member first.
    for identifier in sorted(affected_bridges):
        bridge = old[identifier]
        assert isinstance(bridge.settings, BridgeSettings)
        for member_id in bridge.settings.members:
            member = old[member_id]
            operations.append(
                TransitionOperation(
                    TransitionOperationKind.DETACH,
                    member_id,
                    member.name,
                    f"detach from bridge {bridge.name}",
                    previous_master=bridge.name,
                    identity=link_identity(old, member),
                )
            )
            detached.add(member_id)
        operations.append(
            TransitionOperation(
                TransitionOperationKind.DELETE,
                identifier,
                bridge.name,
                "delete managed bridge before recreation/removal",
                identity=link_identity(old, bridge),
            )
        )

    affected_vlans = {
        identifier
        for identifier, device in old.items()
        if isinstance(device.settings, VLANSettings)
        and (
            identifier not in new
            or new[identifier].name != device.name
            or new[identifier].settings != device.settings
        )
    }
    retained_port_detachments = []
    for identifier, bridge in sorted(old.items()):
        candidate = new.get(identifier)
        if (
            candidate is None
            or not isinstance(bridge.settings, BridgeSettings)
            or not isinstance(candidate.settings, BridgeSettings)
            or identifier in affected_bridges
        ):
            continue
        assert isinstance(candidate.settings, BridgeSettings)
        old_members = set(bridge.settings.members)
        new_members = set(candidate.settings.members)
        for member_id in sorted(old_members - new_members):
            member = old[member_id]
            retained_as_standalone = (
                member_id not in affected_vlans
                and _bridge_owner(new, member_id) is None
            )
            operation = TransitionOperation(
                TransitionOperationKind.DETACH,
                member_id,
                member.name,
                f"detach from bridge {bridge.name}",
                previous_master=bridge.name,
                identity=link_identity(old, member),
            )
            if retained_as_standalone:
                retained_port_detachments.append(operation)
            else:
                operations.append(operation)
            detached.add(member_id)
    for identifier in sorted(affected_vlans):
        vlan = old[identifier]
        owner = _bridge_owner(old, identifier)
        if owner is not None and identifier not in detached:
            operations.append(
                TransitionOperation(
                    TransitionOperationKind.DETACH,
                    identifier,
                    vlan.name,
                    f"detach from bridge {owner.name}",
                    previous_master=owner.name,
                    identity=link_identity(old, vlan),
                )
            )
        operations.append(
            TransitionOperation(
                TransitionOperationKind.DELETE,
                identifier,
                vlan.name,
                "delete managed VLAN before recreation/removal",
                identity=link_identity(old, vlan),
            )
        )

    reload_at = len(operations)
    operations.extend(retained_port_detachments)
    for identifier, device in sorted(new.items()):
        before = old.get(identifier)
        if not isinstance(device.settings, PhysicalSettings) and (
            before is None
            or identifier in affected_bridges
            or identifier in affected_vlans
        ):
            operations.append(
                TransitionOperation(
                    TransitionOperationKind.CREATE,
                    identifier,
                    device.name,
                    "create managed virtual device with target settings",
                )
            )
    for identifier, bridge in sorted(new.items()):
        if not isinstance(bridge.settings, BridgeSettings):
            continue
        before = old.get(identifier)
        retained_members = set()
        if (
            before
            and isinstance(before.settings, BridgeSettings)
            and identifier not in affected_bridges
        ):
            if before.settings.stp != bridge.settings.stp:
                operations.append(
                    TransitionOperation(
                        TransitionOperationKind.UPDATE,
                        identifier,
                        bridge.name,
                        "apply STP setting to the existing bridge",
                    )
                )
            retained_members = set(before.settings.members) - affected_vlans
        for member_id in bridge.settings.members:
            if member_id not in retained_members:
                member = new[member_id]
                operations.append(
                    TransitionOperation(
                        TransitionOperationKind.ATTACH,
                        member_id,
                        member.name,
                        f"attach to bridge {bridge.name}",
                    )
                )
    if operations:
        operations.insert(
            reload_at,
            TransitionOperation(
                TransitionOperationKind.RELOAD,
                "networkd",
                "networkd",
                "load target definitions and configure affected links",
            ),
        )
        for identifier, device in sorted(new.items()):
            if not isinstance(device.settings, PhysicalSettings):
                operations.append(
                    TransitionOperation(
                        TransitionOperationKind.VERIFY,
                        identifier,
                        device.name,
                        "verify target virtual-device identity and topology",
                    )
                )
    return operations


def link_identity(
    devices: dict[str, NetworkDevice], device: NetworkDevice
) -> LinkIdentity:
    """Describe the immutable kernel identity a declared device must have."""
    if isinstance(device.settings, VLANSettings):
        return LinkIdentity(
            device.kind, devices[device.settings.parent].name, device.settings.tag
        )
    return LinkIdentity(device.kind)


def _bridge_owner(
    devices: dict[str, NetworkDevice], member_id: str
) -> NetworkDevice | None:
    return next(
        (
            device
            for device in devices.values()
            if isinstance(device.settings, BridgeSettings)
            and member_id in device.settings.members
        ),
        None,
    )


def _recovery_names(
    plan: NetworkTransitionPlan,
    old: dict[str, NetworkDevice],
    new: dict[str, NetworkDevice],
) -> tuple[str, ...]:
    """Only planned retirements and creations are eligible for cleanup."""
    affected = [
        (old if op.kind is TransitionOperationKind.DELETE else new)[op.device_id]
        for op in plan.operations
        if op.kind in (TransitionOperationKind.DELETE, TransitionOperationKind.CREATE)
    ]
    return tuple(
        dict.fromkeys(
            device.name
            for device in sorted(
                affected,
                key=lambda item: (
                    not isinstance(item.settings, BridgeSettings),
                    item.name,
                ),
            )
        )
    )
