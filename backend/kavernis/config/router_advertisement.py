"""Strict YAML shape for IPv6 Router Advertisements."""

import re
from ipaddress import IPv6Address, IPv6Network
from typing import Annotated, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictStr,
    field_validator,
)

from kavernis.models.router_advertisement import (
    MAX_DNS_SERVERS,
    MAX_FINITE_LIFETIME,
    MAX_RA_INTERVAL,
    MAX_SEARCH_DOMAINS,
    MAX_STATIC_PREFIXES,
    PREFERRED_LIFETIME,
    VALID_LIFETIME,
    AdvertisedPrefix,
    AdvertisementDNS,
    RouterAdvertisement,
    canonical_domain,
)

_CIDR = r"^[^/%\s]+/[0-9]+$"
Lifetime = Literal[0, "auto"] | Annotated[int, Field(strict=True, ge=600, le=9000)]


class RAPrefixConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    prefix: IPv6Network = Field(json_schema_extra={"pattern": _CIDR})
    on_link: StrictBool = True
    autonomous: StrictBool = True
    preferred_lifetime: int = Field(
        default=PREFERRED_LIFETIME, strict=True, ge=0, le=MAX_FINITE_LIFETIME
    )
    valid_lifetime: int = Field(
        default=VALID_LIFETIME, strict=True, ge=MAX_RA_INTERVAL, le=MAX_FINITE_LIFETIME
    )

    @field_validator("prefix", mode="before")
    @classmethod
    def require_cidr(cls, value: object) -> str:
        if not isinstance(value, str) or re.fullmatch(_CIDR, value) is None:
            raise ValueError("expected an IPv6 network in CIDR notation")
        return value

    def resolve(self) -> AdvertisedPrefix:
        return AdvertisedPrefix(
            self.prefix,
            self.on_link,
            self.autonomous,
            self.preferred_lifetime,
            self.valid_lifetime,
        )


class RADNSConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    servers: tuple[IPv6Address, ...] = Field(default=(), max_length=MAX_DNS_SERVERS)
    search_domains: tuple[StrictStr, ...] = Field(
        default=(), max_length=MAX_SEARCH_DOMAINS
    )

    @field_validator("servers", mode="before")
    @classmethod
    def require_addresses(cls, values: object) -> object:
        if not isinstance(values, (tuple, list)) or not all(
            isinstance(value, str) for value in values
        ):
            raise ValueError("RDNSS requires a list of quoted or plain IPv6 addresses")
        return values

    @field_validator("search_domains")
    @classmethod
    def validate_domains(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(canonical_domain(value) for value in values)


class RouterAdvertisementConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    enabled: StrictBool = True
    prefixes: tuple[RAPrefixConfig, ...] | None = Field(
        default=None, max_length=MAX_STATIC_PREFIXES
    )
    router_lifetime: Lifetime | None = None
    dns: RADNSConfig = Field(default_factory=RADNSConfig)

    @field_validator("router_lifetime", mode="before")
    @classmethod
    def require_lifetime(cls, value: object) -> object:
        if value is not None and value != "auto" and type(value) is not int:
            raise ValueError("router lifetime must be an integer or 'auto'")
        return value

    def resolve(self) -> RouterAdvertisement:
        if not self.enabled and self.model_fields_set - {"enabled"}:
            raise ValueError("disabled router advertisements cannot specify a policy")
        return RouterAdvertisement(
            self.enabled,
            tuple(item.resolve() for item in self.prefixes)
            if self.prefixes is not None
            else None,
            self.router_lifetime,
            AdvertisementDNS(self.dns.servers, self.dns.search_domains),
        )


def resolve_ra(value: bool | RouterAdvertisementConfig) -> RouterAdvertisement:
    return (
        value.resolve()
        if isinstance(value, RouterAdvertisementConfig)
        else RouterAdvertisement(value)
    )
