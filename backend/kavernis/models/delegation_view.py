"""Resolved DHCPv6 prefix-delegation intent joined with kernel link names.

The public model refers to logical interfaces by id. Consumers such as plan
presentation and the native backend need the kernel names and the router
advertisement choice of each delegated link, so this view performs that join
once, independent of any native syntax.
"""

from dataclasses import dataclass

from kavernis.models.network import NetworkModel
from kavernis.models.prefix_delegation import DuidType


@dataclass(frozen=True)
class ResolvedSubnet:
    interface: str
    device: str
    sla_id: int
    prefix_length: int
    suffix: int
    router_advertisements: bool


@dataclass(frozen=True)
class ResolvedAssociation:
    iaid: int
    requested_prefix_length: int | None
    subnets: tuple[ResolvedSubnet, ...]


@dataclass(frozen=True)
class ResolvedDelegation:
    upstream: str
    device: str
    duid: DuidType
    duid_value: bytes | None
    prefix_only: bool
    associations: tuple[ResolvedAssociation, ...]

    @property
    def advertising_devices(self) -> tuple[str, ...]:
        return tuple(
            sorted(
                {
                    subnet.device
                    for association in self.associations
                    for subnet in association.subnets
                    if subnet.router_advertisements
                }
            )
        )


def resolve_delegation(model: NetworkModel) -> ResolvedDelegation | None:
    """Join a validated model's delegation with device names, if it has one.

    Topology validation already guarantees one upstream and known references.
    """
    interfaces = {interface.id: interface for interface in model.interfaces}
    devices = {device.id: device.name for device in model.devices}
    for upstream in model.interfaces:
        delegation = upstream.addressing.ipv6.delegation
        if delegation is None:
            continue
        associations = []
        for association in delegation.associations:
            subnets = []
            for subnet in association.subnets:
                target = interfaces[subnet.interface]
                subnets.append(
                    ResolvedSubnet(
                        target.id,
                        devices[target.device],
                        subnet.sla_id,
                        subnet.prefix_length,
                        subnet.suffix,
                        target.addressing.ipv6.router_advertisements,
                    )
                )
            associations.append(
                ResolvedAssociation(
                    association.iaid,
                    association.requested_prefix_length,
                    tuple(subnets),
                )
            )
        return ResolvedDelegation(
            upstream.id,
            devices[upstream.device],
            delegation.duid.type,
            delegation.duid.value,
            delegation.prefix_only,
            tuple(associations),
        )
    return None
