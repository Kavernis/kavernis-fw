"""Compare desired Ethernet policy with the applied receipt and current Linux."""

from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

from kavernis.backends.network_links import LINK_FILENAME, EthernetIdentity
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


def _activation(
    link: RuntimeLink | None,
    installed: tuple[str, EthernetIdentity] | None,
    directory: Path,
) -> tuple[LinkSettingState | None, str | None]:
    if link is None:
        return (
            (LinkSettingState.UNKNOWN, "device unavailable")
            if installed
            else (None, None)
        )
    if installed is None:
        if link.link_file and LINK_FILENAME.fullmatch(Path(link.link_file).name):
            return (
                LinkSettingState.PENDING_ACTIVATION,
                "udev still reports a released .link policy",
            )
        return None, None
    name, identity = installed
    actual_identity = EthernetIdentity.observe(link)
    if actual_identity is None:
        return LinkSettingState.UNKNOWN, "Ethernet identity unavailable"
    if actual_identity != identity:
        return LinkSettingState.FAILED, "applied Ethernet identity mismatch"
    if link.link_dropins:
        return LinkSettingState.FAILED, "selected .link has foreign drop-ins"
    if link.link_file == str(directory / name):
        return LinkSettingState.MATCHES, None
    if not link.link_file:
        return LinkSettingState.UNKNOWN, "selected .link unavailable"
    selected = Path(link.link_file)
    if selected in {
        Path("/usr/lib/systemd/network/99-default.link"),
        Path("/lib/systemd/network/99-default.link"),
    } or (selected.parent == directory and LINK_FILENAME.fullmatch(selected.name)):
        return (
            LinkSettingState.PENDING_ACTIVATION,
            "udev has yet to select the installed .link",
        )
    return LinkSettingState.FAILED, f"udev selected foreign policy {selected}"


def describe_devices(
    desired: NetworkModel,
    applied: NetworkModel | None,
    snapshot: NetworkRuntimeSnapshot,
    artifacts: Mapping[str, tuple[str, EthernetIdentity]],
    directory: Path,
) -> tuple[DeviceStatus, ...]:
    observed = {link.name: link for link in snapshot.links}
    old = {device.id: device for device in applied.devices} if applied else {}
    new = {device.id: device for device in desired.devices}
    display = {interface.device: interface.name for interface in desired.interfaces}
    result = []
    for identifier, device in sorted((old | new).items()):
        link = observed.get(device.name)
        installed = artifacts.get(identifier)
        activation, detail = None, None
        reports = []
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
            activation, detail = _activation(link, installed, directory)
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
            )
        )
    return tuple(result)
