from dataclasses import dataclass
from enum import Enum
from ipaddress import IPv4Interface, IPv6Interface

from kavernis.models.prefix_delegation import PrefixDelegation
from kavernis.models.router_advertisement import RouterAdvertisement


class IPv4AddressMode(Enum):
    STATIC = "static"
    DHCP = "dhcp"
    DISABLED = "disabled"


class IPv6AddressMode(Enum):
    STATIC = "static"
    DHCP6 = "dhcp6"
    DELEGATED = "delegated"
    SLAAC = "slaac"
    DISABLED = "disabled"


@dataclass(frozen=True)
class DHCPv4Settings:
    """Resolved, backend-independent DHCPv4 client policy."""

    use_hostname: bool
    send_hostname: bool
    use_dns: bool
    use_routes: bool
    use_ntp: bool
    route_metric: int | None

    def __post_init__(self) -> None:
        flags = (
            self.use_hostname,
            self.send_hostname,
            self.use_dns,
            self.use_routes,
            self.use_ntp,
        )
        if any(type(value) is not bool for value in flags):
            raise TypeError("DHCPv4 policy flags must be bool")
        if self.route_metric is not None and (
            type(self.route_metric) is not int
            or not 0 <= self.route_metric <= 4294967295
        ):
            raise ValueError("DHCPv4 route metric must be an unsigned 32-bit integer")


@dataclass(frozen=True)
class IPv4Settings:
    mode: IPv4AddressMode
    addresses: tuple[IPv4Interface, ...] = ()
    dhcp: DHCPv4Settings | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.mode, IPv4AddressMode):
            raise TypeError("IPv4 mode must be IPv4AddressMode")
        if not isinstance(self.addresses, tuple) or not all(
            isinstance(address, IPv4Interface) for address in self.addresses
        ):
            raise TypeError("IPv4 addresses must be a tuple of IPv4Interface values")
        if len({address.ip for address in self.addresses}) != len(self.addresses):
            raise ValueError("duplicate static IPv4 address")
        if self.dhcp is not None:
            if not isinstance(self.dhcp, DHCPv4Settings):
                raise TypeError("DHCP policy must be DHCPv4Settings")
        if self.mode is IPv4AddressMode.STATIC and (
            not self.addresses or self.dhcp is not None
        ):
            raise ValueError("static IPv4 requires addresses and forbids DHCP policy")
        if self.mode is IPv4AddressMode.DHCP and (
            bool(self.addresses) or self.dhcp is None
        ):
            raise ValueError("DHCP IPv4 forbids addresses and requires DHCP policy")
        if self.mode is IPv4AddressMode.DISABLED and (
            bool(self.addresses) or self.dhcp is not None
        ):
            raise ValueError("disabled IPv4 forbids addresses and DHCP policy")


@dataclass(frozen=True)
class IPv6Settings:
    mode: IPv6AddressMode
    addresses: tuple[IPv6Interface, ...] = ()
    delegation: PrefixDelegation | None = None
    router_advertisements: bool | RouterAdvertisement = False

    def __post_init__(self) -> None:
        if not isinstance(self.mode, IPv6AddressMode):
            raise TypeError("IPv6 mode must be IPv6AddressMode")
        if not isinstance(self.addresses, tuple) or not all(
            isinstance(address, IPv6Interface) for address in self.addresses
        ):
            raise TypeError("IPv6 addresses must be a tuple of IPv6Interface values")
        if len({address.ip for address in self.addresses}) != len(self.addresses):
            raise ValueError("duplicate static IPv6 address")
        if self.mode is IPv6AddressMode.STATIC and not self.addresses:
            raise ValueError("static IPv6 requires addresses")
        if self.addresses and self.mode not in (
            IPv6AddressMode.STATIC,
            IPv6AddressMode.DELEGATED,
        ):
            raise ValueError("IPv6 addresses require static or delegated mode")
        if self.delegation is not None and self.mode is not IPv6AddressMode.DHCP6:
            raise ValueError("IPv6 prefix delegation requests require dhcp6 mode")
        if self.ra.enabled:
            if self.mode not in (IPv6AddressMode.STATIC, IPv6AddressMode.DELEGATED):
                raise ValueError(
                    "IPv6 router advertisements require static or delegated mode"
                )
            self.ra.static_prefixes(
                self.addresses, delegated=self.mode is IPv6AddressMode.DELEGATED
            )

    @property
    def ra(self) -> RouterAdvertisement:
        value = self.router_advertisements
        return RouterAdvertisement(value) if isinstance(value, bool) else value


@dataclass(frozen=True)
class InterfaceAddressing:
    ipv4: IPv4Settings = IPv4Settings(IPv4AddressMode.DISABLED)
    ipv6: IPv6Settings = IPv6Settings(IPv6AddressMode.DISABLED)


@dataclass(frozen=True)
class NetworkInterface:
    id: str
    name: str
    device: str
    addressing: InterfaceAddressing
