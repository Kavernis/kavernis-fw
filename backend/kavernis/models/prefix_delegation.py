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


@dataclass(frozen=True)
class AssociationStatus:
    """Observed state of one IA_PD and the downstream networks derived from it."""

    iaid: int
    state: str
    prefixes: tuple[str, ...] = ()
    allocations: tuple[str, ...] = ()
    issues: tuple[str, ...] = ()


@dataclass(frozen=True)
class DelegationStatus:
    """Observed DHCPv6-PD runtime, kept apart from the desired and applied state.

    ``verified`` lists what this report actually read from systemd and the
    kernel. ``assumed`` lists what Kavernis cannot observe and only presumes.
    """

    upstream: str
    device: str
    duid: str
    state: str
    ra: str
    associations: tuple[AssociationStatus, ...] = ()
    components: tuple[str, ...] = ()
    notes: tuple[str, ...] = ()
    verified: tuple[str, ...] = ()
    assumed: tuple[str, ...] = ()
