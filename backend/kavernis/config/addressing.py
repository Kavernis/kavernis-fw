import re
from enum import StrEnum
from ipaddress import IPv4Interface, IPv6Interface
from typing import Annotated

from pydantic import (
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    JsonValue,
    StrictBool,
    WithJsonSchema,
    field_validator,
    model_validator,
)
from pydantic_core import PydanticCustomError

from kavernis.config.prefix_delegation import DuidConfig, PrefixAssociationConfig
from kavernis.config.router_advertisement import RouterAdvertisementConfig, resolve_ra


class IPv4Mode(StrEnum):
    STATIC = "static"
    DHCP = "dhcp"
    DISABLED = "disabled"


class IPv6Mode(StrEnum):
    STATIC = "static"
    DHCP6 = "dhcp6"
    DELEGATED = "delegated"
    SLAAC = "slaac"
    DISABLED = "disabled"


class DHCPv4Config(BaseModel):
    """Kavernis DHCPv4 policy, resolved independently of networkd defaults."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    use_hostname: bool = Field(default=False, strict=True)
    send_hostname: bool = Field(default=True, strict=True)
    use_dns: bool = Field(default=True, strict=True)
    use_routes: bool = Field(default=True, strict=True)
    use_ntp: bool = Field(default=True, strict=True)
    route_metric: int | None = Field(default=None, strict=True, ge=0, le=4294967295)


# ipaddress accepts bare addresses and IPv4 netmasks. Desired state uses an
# explicit numeric CIDR prefix, and link scope comes from the device reference.
CIDR_PATTERN = r"^[^/%\s]+/[0-9]+$"


def _require_cidr(value: object) -> str:
    if not isinstance(value, str) or re.fullmatch(CIDR_PATTERN, value) is None:
        raise ValueError("expected an IP address with a numeric CIDR prefix")
    return value


IPv4CIDR = Annotated[
    IPv4Interface,
    BeforeValidator(_require_cidr),
    WithJsonSchema(
        {"type": "string", "format": "ipv4interface", "pattern": CIDR_PATTERN}
    ),
]
IPv6CIDR = Annotated[
    IPv6Interface,
    BeforeValidator(_require_cidr),
    WithJsonSchema(
        {"type": "string", "format": "ipv6interface", "pattern": CIDR_PATTERN}
    ),
]

STATIC_ADDRESSES_SCHEMA: dict[str, JsonValue] = {
    "if": {"properties": {"mode": {"const": "static"}}, "required": ["mode"]},
    "then": {"required": ["addresses"]},
    "else": {"not": {"required": ["addresses"]}},
}


def _validate_static_mode(family: str, static: bool, fields: set[str]) -> None:
    if static and "addresses" not in fields:
        raise PydanticCustomError(
            "static_addresses_required",
            f"{family}.addresses is required when {family}.mode is 'static'",
        )
    if not static and "addresses" in fields:
        raise PydanticCustomError(
            "addresses_not_allowed",
            f"{family}.addresses is only allowed when {family}.mode is 'static'",
        )


def _require_ordered_addresses(value: object) -> object:
    if not isinstance(value, (list, tuple)):
        raise ValueError("addresses must be an ordered list")
    return value


def _reject_duplicate_addresses(
    addresses: tuple[IPv4Interface, ...] | tuple[IPv6Interface, ...],
) -> None:
    if len({address.ip for address in addresses}) != len(addresses):
        raise ValueError("duplicate static IP address")


class IPv4Config(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        json_schema_extra={
            "allOf": [
                STATIC_ADDRESSES_SCHEMA,
                {
                    "if": {
                        "properties": {"mode": {"const": "dhcp"}},
                        "required": ["mode"],
                    },
                    "else": {"not": {"required": ["dhcp"]}},
                },
            ]
        },
    )

    mode: IPv4Mode
    addresses: Annotated[
        tuple[IPv4CIDR, ...], BeforeValidator(_require_ordered_addresses)
    ] = Field(
        default_factory=tuple, min_length=1, json_schema_extra={"uniqueItems": True}
    )
    dhcp: DHCPv4Config = Field(default_factory=DHCPv4Config)

    @field_validator("addresses")
    @classmethod
    def validate_unique_addresses(
        cls, addresses: tuple[IPv4Interface, ...]
    ) -> tuple[IPv4Interface, ...]:
        _reject_duplicate_addresses(addresses)
        return addresses

    @model_validator(mode="after")
    def validate_address_for_mode(self) -> "IPv4Config":
        _validate_static_mode(
            "ipv4", self.mode is IPv4Mode.STATIC, self.model_fields_set
        )
        if self.mode is not IPv4Mode.DHCP and "dhcp" in self.model_fields_set:
            raise PydanticCustomError(
                "dhcp_not_allowed",
                "ipv4.dhcp is only allowed when ipv4.mode is 'dhcp'",
            )
        return self


class IPv6Config(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        json_schema_extra={
            "allOf": [
                {
                    "if": {"properties": {"mode": {"const": "static"}}},
                    "then": {"required": ["addresses"]},
                },
                {
                    "if": {"properties": {"mode": {"enum": ["static", "delegated"]}}},
                    "else": {"not": {"required": ["addresses"]}},
                },
                {
                    "if": {"properties": {"mode": {"const": "dhcp6"}}},
                    "else": {"not": {"required": ["delegations"]}},
                },
                {
                    "if": {"required": ["delegations"]},
                    "else": {
                        "not": {
                            "anyOf": [
                                {"required": ["duid"]},
                                {"required": ["prefix_only"]},
                            ]
                        }
                    },
                },
                {
                    "if": {"properties": {"mode": {"enum": ["static", "delegated"]}}},
                    "else": {"not": {"required": ["router_advertisements"]}},
                },
            ]
        },
    )

    mode: IPv6Mode
    addresses: Annotated[
        tuple[IPv6CIDR, ...], BeforeValidator(_require_ordered_addresses)
    ] = Field(
        default_factory=tuple, min_length=1, json_schema_extra={"uniqueItems": True}
    )

    delegations: tuple[PrefixAssociationConfig, ...] = Field(
        default_factory=tuple, min_length=1
    )
    duid: DuidConfig = Field(default_factory=DuidConfig)
    prefix_only: bool = Field(default=True, strict=True)
    router_advertisements: StrictBool | RouterAdvertisementConfig = False

    @field_validator("addresses")
    @classmethod
    def validate_unique_addresses(
        cls, addresses: tuple[IPv6Interface, ...]
    ) -> tuple[IPv6Interface, ...]:
        _reject_duplicate_addresses(addresses)
        return addresses

    @model_validator(mode="after")
    def validate_address_for_mode(self) -> "IPv6Config":
        lan_modes = (IPv6Mode.STATIC, IPv6Mode.DELEGATED)
        if self.mode is not IPv6Mode.DELEGATED:
            _validate_static_mode(
                "ipv6", self.mode is IPv6Mode.STATIC, self.model_fields_set
            )
        if self.delegations and self.mode is not IPv6Mode.DHCP6:
            raise ValueError("ipv6.delegations requires mode dhcp6")
        if not self.delegations and {"duid", "prefix_only"} & self.model_fields_set:
            raise ValueError("ipv6.duid and ipv6.prefix_only require delegations")
        if (
            "router_advertisements" in self.model_fields_set
            and self.mode not in lan_modes
        ):
            raise ValueError(
                "ipv6.router_advertisements requires mode static or delegated"
            )
        ra = resolve_ra(self.router_advertisements)
        if ra.enabled:
            ra.static_prefixes(
                self.addresses, delegated=self.mode is IPv6Mode.DELEGATED
            )
        return self
