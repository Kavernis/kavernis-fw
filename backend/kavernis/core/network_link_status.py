"""Compare desired Ethernet policy with the applied receipt and current Linux."""

from collections.abc import Collection, Mapping
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

from kavernis.backends.network_links import (
    LINK_FILENAME,
    STOCK_LINK_PATHS,
    EthernetIdentity,
    binds_hardware,
    recorded_identities,
    recorded_links,
)
from kavernis.backends.network_runtime import NetworkRuntimeSnapshot, RuntimeLink
from kavernis.core.network_transition import physical_properties
from kavernis.models.device import DeviceKind, PhysicalSettings
from kavernis.models.network import NetworkModel

Value = str | int | bool | None
ACTIVATION_ACTION = (
    "Reboot or reinitialize this NIC during a maintenance window, then check status"
)


class LinkSettingState(StrEnum):
    MATCHES = "matches"
    PENDING_APPLY = "pending configuration apply"
    PENDING_ACTIVATION = "pending udev activation"
    UNKNOWN = "unobservable"
    FAILED = "failed to converge"


@dataclass(frozen=True)
class LinkSettingStatus:
    property: str
    desired: Value
    applied: Value
    observed: Value
    state: LinkSettingState


@dataclass(frozen=True)
class DeviceStatus:
    id: str
    name: str
    kind: DeviceKind
    display_name: str | None
    observed: RuntimeLink | None
    settings: tuple[LinkSettingStatus, ...] = ()
    installed_link: str | None = None
    activation: LinkSettingState | None = None
    detail: str | None = None
    notes: tuple[str, ...] = ()


@dataclass(frozen=True)
class EthernetVerdict:
    """Transaction outcome: failures abort it, warnings are reported."""

    failures: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()


# Speed and duplex vary with ordinary carrier changes.
STABLE_PROPERTIES = ("mac_address", "ethernet.autonegotiation", "ethernet.wake_on_lan")


def observed_properties(link: RuntimeLink | None) -> dict[str, Value]:
    if link is None:
        return {}
    ethernet = link.ethernet
    return {
        "enabled": link.admin_up,
        "mac_address": link.mac_address,
        "ethernet.autonegotiation": ethernet.autonegotiation,
        "ethernet.speed": ethernet.speed if link.carrier else None,
        "ethernet.duplex": ethernet.duplex if link.carrier else None,
        "ethernet.wake_on_lan": (
            False
            if ethernet.wake_modes == "d"
            else True
            if ethernet.wake_modes == "g"
            else ethernet.wake_modes
        ),
    }


def changed_properties(
    before: RuntimeLink | None, after: RuntimeLink | None, keys: Collection[str]
) -> list[str]:
    """Properties observed on both sides with different values.

    An observation that is missing on either side is unknown, not a change.
    """
    old, new = observed_properties(before), observed_properties(after)
    return [
        key
        for key in keys
        if old.get(key) is not None
        and new.get(key) is not None
        and old[key] != new[key]
    ]


def managed_names(*models: NetworkModel | None) -> frozenset[str]:
    """Physical devices whose native policy names hardware, in any given model."""
    return frozenset(
        device.name
        for model in models
        if model is not None
        for device in model.devices
        if isinstance(device.settings, PhysicalSettings)
        and binds_hardware(device.settings)
    )


def declared_names(*models: NetworkModel | None) -> frozenset[str]:
    return frozenset(
        device.name
        for model in models
        if model is not None
        for device in model.devices
        if isinstance(device.settings, PhysicalSettings)
    )


def _activation(
    link: RuntimeLink | None,
    installed: tuple[str, EthernetIdentity] | None,
    bound: EthernetIdentity | None,
    directory: Path,
) -> tuple[LinkSettingState | None, str | None]:
    if link is None:
        return (
            (LinkSettingState.UNKNOWN, "device unavailable")
            if bound
            else (None, None)
        )
    if bound is not None:
        actual_identity = EthernetIdentity.observe(link)
        if actual_identity is None:
            return LinkSettingState.UNKNOWN, "Ethernet identity unavailable"
        if actual_identity != bound:
            return LinkSettingState.FAILED, "applied Ethernet identity mismatch"
    if installed is None:
        if link.link_file and LINK_FILENAME.fullmatch(Path(link.link_file).name):
            return (
                LinkSettingState.PENDING_ACTIVATION,
                "udev still reports a released .link policy",
            )
        return None, None
    name, _ = installed
    if link.link_dropins is None:
        return LinkSettingState.UNKNOWN, "selected .link drop-ins unobservable"
    if link.link_dropins:
        return LinkSettingState.FAILED, "selected .link has foreign drop-ins"
    if link.link_file == str(directory / name):
        return LinkSettingState.MATCHES, None
    if not link.link_file:
        return LinkSettingState.UNKNOWN, "selected .link unavailable"
    selected = Path(link.link_file)
    if str(selected) in STOCK_LINK_PATHS or (
        selected.parent == directory and LINK_FILENAME.fullmatch(selected.name)
    ):
        return (
            LinkSettingState.PENDING_ACTIVATION,
            "udev has yet to select the installed .link",
        )
    return LinkSettingState.FAILED, f"udev selected foreign policy {selected}"


def describe_devices(
    desired: NetworkModel,
    applied: NetworkModel | None,
    snapshot: NetworkRuntimeSnapshot,
    artifacts: Mapping[str, bytes],
    directory: Path,
) -> tuple[DeviceStatus, ...]:
    links = recorded_links(artifacts)
    identities = recorded_identities(artifacts)
    observed = {link.name: link for link in snapshot.links}
    old = {device.id: device for device in applied.devices} if applied else {}
    new = {device.id: device for device in desired.devices}
    display = {interface.device: interface.name for interface in desired.interfaces}
    result = []
    for identifier, device in sorted((old | new).items()):
        link = observed.get(device.name)
        installed = links.get(identifier)
        activation, detail = None, None
        reports = []
        notes: tuple[str, ...] = ()
        if isinstance(device.settings, PhysicalSettings):
            before, after = old.get(identifier), new.get(identifier)
            live = observed_properties(link)
            previous = dict(
                physical_properties(
                    before.settings
                    if before and isinstance(before.settings, PhysicalSettings)
                    else PhysicalSettings()
                )
            )
            requested = physical_properties(
                after.settings
                if after and isinstance(after.settings, PhysicalSettings)
                else PhysicalSettings()
            )
            activation, detail = _activation(
                link, installed, identities.get(identifier), directory
            )
            notes = _notes(link, requested)
            for key, value in requested:
                configured, actual = previous[key], live.get(key)
                if value is None and configured is None:
                    continue
                if value != configured:
                    state = LinkSettingState.PENDING_APPLY
                elif key != "enabled" and activation is not LinkSettingState.MATCHES:
                    state = activation or LinkSettingState.UNKNOWN
                elif actual is None:
                    state = LinkSettingState.UNKNOWN
                else:
                    state = (
                        LinkSettingState.MATCHES
                        if value == actual
                        else LinkSettingState.FAILED
                    )
                reports.append(LinkSettingStatus(key, value, configured, actual, state))
        result.append(
            DeviceStatus(
                identifier,
                device.name,
                device.kind,
                display.get(identifier),
                link,
                tuple(reports),
                installed[0] if installed else None,
                activation,
                detail,
                notes,
            )
        )
    return tuple(result)


def _notes(
    link: RuntimeLink | None, requested: tuple[tuple[str, Value], ...]
) -> tuple[str, ...]:
    """Observations that no Kavernis policy explains.

    A MAC released by Kavernis stays live until the NIC is reinitialized, and
    nothing records that it was once managed. The hardware address is the only
    default that is known, so a divergence from it is reported as a fact.
    """
    if link is None or dict(requested).get("mac_address") is not None:
        return ()
    permanent = link.ethernet.permanent_mac
    if permanent and link.mac_address and link.mac_address != permanent:
        return (
            f"effective MAC {link.mac_address} differs from the permanent address "
            f"{permanent} and is not set by Kavernis policy; a reboot restores the "
            "hardware address unless other policy applies",
        )
    return ()


def judge_ethernet(
    devices: tuple[DeviceStatus, ...], touched: Collection[str]
) -> EthernetVerdict:
    """Only a device this transaction changed can make the transaction fail.

    Other divergence stays visible as a warning and in status, but it must not
    stop an unrelated change such as a route.
    """
    failures, warnings = [], []
    for device in devices:
        states = {setting.state for setting in device.settings}
        failed = device.activation is LinkSettingState.FAILED or (
            LinkSettingState.FAILED in states
        )
        if failed:
            names = ", ".join(
                setting.property
                for setting in device.settings
                if setting.state is LinkSettingState.FAILED
            )
            reason = f"{device.name}: Ethernet verification failed " + (
                f"({device.detail or names})"
            )
            if device.id in touched:
                failures.append(reason)
            else:
                warnings.append(
                    f"{reason}; unrelated to this change and left as found"
                )
        elif device.activation is LinkSettingState.PENDING_ACTIVATION:
            warnings.append(f"{device.name}: {device.detail}. {ACTIVATION_ACTION}.")
        elif LinkSettingState.UNKNOWN in states:
            warnings.append(
                f"{device.name}: Ethernet convergence unverified. "
                "Check status and driver support."
            )
    return EthernetVerdict(tuple(failures), tuple(warnings))
