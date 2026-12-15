"""Immutable DHCPv6 client identity and downstream allocation policy."""

from dataclasses import dataclass
from enum import StrEnum


class DuidType(StrEnum):
    AUTO = "auto"
    LL = "ll"
    LLT = "llt"
    UUID = "uuid"
    RAW = "raw"


@dataclass(frozen=True)
class Duid:
    type: DuidType = DuidType.AUTO
    value: bytes | None = None


@dataclass(frozen=True)
class DelegatedSubnet:
    interface: str
    sla_id: int
    prefix_length: int
    suffix: int


@dataclass(frozen=True)
class PrefixAssociation:
    iaid: int
    requested_prefix_length: int | None
    subnets: tuple[DelegatedSubnet, ...]


@dataclass(frozen=True)
class PrefixDelegation:
    prefix_only: bool
    duid: Duid
    associations: tuple[PrefixAssociation, ...]
