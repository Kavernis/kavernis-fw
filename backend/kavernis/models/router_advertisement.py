"""IPv6 Router Advertisement intent, independent of the native provider."""

import re
from dataclasses import dataclass
from ipaddress import IPv6Address, IPv6Interface, IPv6Network
from typing import Literal

MAX_RA_INTERVAL = 600
DNS_LIFETIME = 3 * MAX_RA_INTERVAL
PREFERRED_LIFETIME = 3600
VALID_LIFETIME = 7200
MAX_FINITE_LIFETIME = 0xFFFFFFFE
MAX_STATIC_PREFIXES = 16
MAX_DNS_SERVERS = 8
MAX_SEARCH_DOMAINS = 8
MAX_SEARCH_BYTES = 480
RouterLifetime = int | Literal["auto"] | None

_PREFIX_RANGES = (IPv6Network("2000::/3"), IPv6Network("fc00::/7"))
_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


@dataclass(frozen=True)
class AdvertisedPrefix:
    prefix: IPv6Network
    on_link: bool = True
    autonomous: bool = True
    preferred_lifetime: int = PREFERRED_LIFETIME
    valid_lifetime: int = VALID_LIFETIME

    def __post_init__(self) -> None:
        if not any(self.prefix.subnet_of(space) for space in _PREFIX_RANGES):
            raise ValueError(f"{self.prefix}: advertise a global unicast or ULA prefix")
        if self.autonomous and self.prefix.prefixlen != 64:
            raise ValueError(f"{self.prefix}: autonomous IPv6 RA requires a /64")
        if not self.on_link and not self.autonomous:
            raise ValueError(f"{self.prefix}: enable on_link or autonomous")
        if not 0 <= self.preferred_lifetime <= self.valid_lifetime:
            raise ValueError(
                f"{self.prefix}: preferred lifetime exceeds valid lifetime"
            )
        if not MAX_RA_INTERVAL <= self.valid_lifetime <= MAX_FINITE_LIFETIME:
            raise ValueError(
                f"{self.prefix}: valid lifetime must be {MAX_RA_INTERVAL}–"
                f"{MAX_FINITE_LIFETIME} seconds"
            )


def canonical_domain(domain: str) -> str:
    name = domain.removesuffix(".").lower()
    if (
        not domain.isascii()
        or len(name) > 253
        or not all(_LABEL.fullmatch(label) for label in name.split("."))
    ):
        raise ValueError(f"invalid DNS search domain {domain!r}; use ASCII DNS labels")
    return name


@dataclass(frozen=True)
class AdvertisementDNS:
    servers: tuple[IPv6Address, ...] = ()
    search_domains: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if len(self.servers) > MAX_DNS_SERVERS or len(set(self.servers)) != len(
            self.servers
        ):
            raise ValueError("RDNSS requires at most eight unique IPv6 addresses")
        for server in self.servers:
            if (
                server.scope_id is not None
                or server.is_multicast
                or server.is_unspecified
                or server.is_loopback
                or server.ipv4_mapped is not None
            ):
                raise ValueError(
                    f"{server}: RDNSS requires an unscoped unicast address"
                )
        domains = tuple(canonical_domain(domain) for domain in self.search_domains)
        if (
            len(domains) > MAX_SEARCH_DOMAINS
            or len(domains) != len(set(domains))
            or sum(len(domain) + 2 for domain in domains) > MAX_SEARCH_BYTES
        ):
            raise ValueError(
                "DNSSL requires at most eight unique domains and 480 encoded bytes"
            )
        object.__setattr__(self, "search_domains", domains)


@dataclass(frozen=True)
class RouterAdvertisement:
    enabled: bool = True
    prefixes: tuple[AdvertisedPrefix, ...] | None = None
    router_lifetime: RouterLifetime = None
    dns: AdvertisementDNS = AdvertisementDNS()

    def __post_init__(self) -> None:
        lifetime = self.router_lifetime
        if lifetime not in (None, "auto", 0) and not (
            isinstance(lifetime, int) and MAX_RA_INTERVAL <= lifetime <= 9000
        ):
            raise ValueError(
                "router lifetime must be zero, 'auto', or "
                f"{MAX_RA_INTERVAL}–9000 seconds"
            )
        if not self.enabled and (
            self.prefixes is not None
            or lifetime is not None
            or self.dns != AdvertisementDNS()
        ):
            raise ValueError("disabled router advertisements cannot specify a policy")
        if self.prefixes is not None:
            _validate_prefixes(self.prefixes)

    def static_prefixes(
        self, addresses: tuple[IPv6Interface, ...], *, delegated: bool
    ) -> tuple[AdvertisedPrefix, ...]:
        networks = {address.network for address in addresses}
        prefixes = self.prefixes
        if prefixes is None:
            prefixes = tuple(AdvertisedPrefix(network) for network in sorted(networks))
        for item in prefixes:
            if item.prefix not in networks:
                raise ValueError(
                    f"{item.prefix}: RA prefix must match a network of a static IPv6 "
                    "address on this interface"
                )
        if not prefixes and not delegated:
            raise ValueError("static router advertisements require at least one prefix")
        _validate_prefixes(prefixes)
        return tuple(sorted(prefixes, key=lambda item: item.prefix))


def _validate_prefixes(prefixes: tuple[AdvertisedPrefix, ...]) -> None:
    if len(prefixes) > MAX_STATIC_PREFIXES:
        raise ValueError(
            f"at most {MAX_STATIC_PREFIXES} static RA prefixes per interface"
        )
    for index, item in enumerate(prefixes):
        if any(other.prefix.overlaps(item.prefix) for other in prefixes[:index]):
            raise ValueError(f"{item.prefix}: duplicate or overlapping RA prefixes")


@dataclass(frozen=True)
class PrefixAdvertisementStatus:
    network: str
    on_link: bool
    autonomous: bool
    preferred: int
    valid: int
    source: Literal["static", "delegated", "withdrawn"]
    supplied: bool


@dataclass(frozen=True)
class RouterAdvertisementStatus:
    interface: str
    device: str
    service: str
    state: str
    router_policy: str
    router_lifetime: int | None
    prefixes: tuple[PrefixAdvertisementStatus, ...]
    dns: AdvertisementDNS
    dns_supplied: bool
    warnings: tuple[str, ...]
