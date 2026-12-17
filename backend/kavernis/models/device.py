"""Immutable L2 identity and topology, independent of native backends."""

from dataclasses import dataclass
from enum import Enum
from typing import Literal

# Ethernet link speeds start at 10 Mb/s, and the kernel reports speed as an
# unsigned 32-bit Mb/s value whose maximum means "unknown".
MIN_SPEED_MBPS = 10
MAX_SPEED_MBPS = 2**32 - 2

# Linux Ethernet minimum and signed net_device MTU limit. Individual drivers
# and virtual device types may expose narrower limits.
MIN_MTU = 68
MAX_MTU = 2**31 - 1
MAX_BRIDGE_MTU = 65535
MIN_IPV6_MTU = 1280


class DeviceKind(Enum):
    PHYSICAL = "physical"
    VLAN = "vlan"
    BRIDGE = "bridge"


@dataclass(frozen=True)
class EthernetSettings:
    autonegotiation: bool | None = None
    speed: int | None = None  # Mbit/s
    duplex: Literal["half", "full"] | None = None
    wake_on_lan: bool | None = None


@dataclass(frozen=True)
class PhysicalSettings:
    """Adopt an existing kernel device without creating it."""

    mac_address: str | None = None
    enabled: bool | None = None
    ethernet: EthernetSettings = EthernetSettings()

    @property
    def manages_link(self) -> bool:
        return self.mac_address is not None or self.ethernet != EthernetSettings()


@dataclass(frozen=True)
class VLANSettings:
    parent: str
    tag: int


@dataclass(frozen=True)
class BridgeSettings:
    members: tuple[str, ...]
    stp: bool = True


DeviceSettings = PhysicalSettings | VLANSettings | BridgeSettings


@dataclass(frozen=True)
class NetworkDevice:
    id: str
    name: str
    settings: DeviceSettings
    mtu: int | None = None

    def __post_init__(self) -> None:
        if self.mtu is None:
            return
        maximum = MAX_BRIDGE_MTU if self.kind is DeviceKind.BRIDGE else MAX_MTU
        if type(self.mtu) is not int or not MIN_MTU <= self.mtu <= maximum:
            raise ValueError(
                f"device {self.id}: MTU must be an integer {MIN_MTU}–{maximum}"
            )

    @property
    def kind(self) -> DeviceKind:
        if isinstance(self.settings, VLANSettings):
            return DeviceKind.VLAN
        if isinstance(self.settings, BridgeSettings):
            return DeviceKind.BRIDGE
        return DeviceKind.PHYSICAL
