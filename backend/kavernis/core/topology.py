"""Validate network references and produce deterministic dependency order."""

from dataclasses import replace
from graphlib import CycleError, TopologicalSorter
from ipaddress import IPv4Address, IPv4Network, IPv6Address

from kavernis.models.device import (
    MIN_IPV6_MTU,
    BridgeSettings,
    PhysicalSettings,
    VLANSettings,
)
from kavernis.models.interface import IPv4AddressMode, IPv6AddressMode
from kavernis.models.network import NetworkModel


def _validate_physical_mac_addresses(model: NetworkModel) -> None:
    """Two managed NICs must never be told to use the same Ethernet address."""
    owners: dict[str, str] = {}
    for device in model.devices:
        settings = device.settings
        if not isinstance(settings, PhysicalSettings) or settings.mac_address is None:
            continue
        mac = settings.mac_address.lower()
        if mac in owners:
            raise ValueError(
                f"device {device.id}: MAC address {mac} is already configured "
                f"for device {owners[mac]}"
            )
        owners[mac] = device.id


def resolve_topology(model: NetworkModel) -> NetworkModel:
    """Validate the whole intent, including callers constructing domain objects."""
    for label, values in (
        ("device id", [d.id for d in model.devices]),
        ("kernel device name", [d.name for d in model.devices]),
        ("interface id", [i.id for i in model.interfaces]),
        ("L3 assignment", [i.device for i in model.interfaces]),
        ("gateway id", [g.id for g in model.routing.gateways]),
        ("route id", [r.id for r in model.routing.routes]),
    ):
        if len(values) != len(set(values)):
            raise ValueError(f"duplicate {label}")
    _validate_physical_mac_addresses(model)
    devices = {d.id: d for d in model.devices}
    dependencies: dict[str, set[str]] = {}
    for device in model.devices:
        settings = device.settings
        refs = (
            {settings.parent}
            if isinstance(settings, VLANSettings)
            else set(settings.members)
            if isinstance(settings, BridgeSettings)
            else set()
        )
        for ref in refs:
            if ref not in devices:
                raise ValueError(
                    f"device {device.id}: dependency '{ref}' does not exist"
                )
        dependencies[device.id] = refs
    sorter = TopologicalSorter(dependencies)
    try:
        sorter.prepare()
    except CycleError as error:
        raise ValueError(f"device dependency cycle: {error.args[1]}") from error
    order: list[str] = []
    while sorter.is_active():
        ready = sorted(sorter.get_ready())
        order.extend(ready)
        sorter.done(*ready)

    pairs: set[tuple[str, int]] = set()
    parents = {
        d.settings.parent for d in model.devices if isinstance(d.settings, VLANSettings)
    }
    owners: dict[str, str] = {}
    for device in model.devices:
        settings = device.settings
        if isinstance(settings, VLANSettings):
            if not isinstance(devices[settings.parent].settings, PhysicalSettings):
                raise ValueError(f"device {device.id}: VLAN parent must be physical")
            parent_mtu = devices[settings.parent].mtu
            if (
                device.mtu is not None
                and parent_mtu is not None
                and device.mtu > parent_mtu
            ):
                raise ValueError(
                    f"VLAN {device.id}: MTU {device.mtu} exceeds "
                    f"parent {settings.parent} MTU {parent_mtu}"
                )
            pair = (settings.parent, settings.tag)
            if pair in pairs:
                raise ValueError(f"device {device.id}: duplicate VLAN parent/tag")
            if not 1 <= settings.tag <= 4094:
                raise ValueError(f"device {device.id}: invalid VLAN tag")
            pairs.add(pair)
        elif isinstance(settings, BridgeSettings):
            if not settings.members or len(settings.members) != len(
                set(settings.members)
            ):
                raise ValueError(f"device {device.id}: invalid bridge members")
            for member in settings.members:
                if isinstance(devices[member].settings, BridgeSettings):
                    raise ValueError(
                        f"device {device.id}: bridge member cannot be a bridge"
                    )
                if member in owners:
                    raise ValueError(f"device {member}: conflicting bridge ownership")
                if member in parents:
                    raise ValueError(
                        f"device {member}: VLAN parent cannot be a bridge member"
                    )
                owners[member] = device.id
    for interface in model.interfaces:
        if interface.device not in devices:
            raise ValueError(
                f"interface {interface.id}: device '{interface.device}' does not exist"
            )
        if interface.device in owners:
            raise ValueError(
                f"interface {interface.id}: bridge member cannot have an L3 assignment"
            )
        if interface.addressing.ipv6.mode is not IPv6AddressMode.DISABLED:
            device = devices[interface.device]
            mtu = device.mtu
            if mtu is None and isinstance(device.settings, VLANSettings):
                mtu = devices[device.settings.parent].mtu
            if mtu is not None and mtu < MIN_IPV6_MTU:
                raise ValueError(
                    f"interface {interface.id}: IPv6 requires an MTU "
                    f"of at least {MIN_IPV6_MTU}"
                )
    _validate_ra(model)
    _validate_delegation(model)
    _validate_routing(model)
    return replace(
        model,
        devices=tuple(devices[key] for key in order),
        interfaces=tuple(sorted(model.interfaces, key=lambda item: item.id)),
        routing=replace(
            model.routing,
            gateways=tuple(sorted(model.routing.gateways, key=lambda item: item.id)),
            routes=tuple(sorted(model.routing.routes, key=lambda item: item.id)),
        ),
    )


def _validate_ra(model: NetworkModel) -> None:
    for interface in model.interfaces:
        ipv6 = interface.addressing.ipv6
        if not ipv6.ra.enabled:
            continue
        prefixes = ipv6.ra.static_prefixes(
            ipv6.addresses,
            delegated=ipv6.mode is IPv6AddressMode.DELEGATED,
        )
        for other in model.interfaces:
            if other.id == interface.id:
                continue
            for prefix in prefixes:
                if any(
                    prefix.prefix.overlaps(address.network)
                    for address in other.addressing.ipv6.addresses
                ):
                    raise ValueError(
                        f"interface {interface.id}: RA prefix {prefix.prefix} "
                        f"overlaps static IPv6 addressing on {other.id}"
                    )


def _validate_delegation(model: NetworkModel) -> None:
    interfaces = {interface.id: interface for interface in model.interfaces}
    devices = {device.id: device for device in model.devices}
    upstreams = [
        interface
        for interface in model.interfaces
        if interface.addressing.ipv6.delegation is not None
    ]
    if len(upstreams) > 1:
        raise ValueError("DHCPv6-PD supports one upstream interface per appliance")
    assigned: set[str] = set()
    for upstream in upstreams:
        if not isinstance(devices[upstream.device].settings, PhysicalSettings):
            raise ValueError(
                f"interface {upstream.id}: DHCPv6-PD requires a physical WAN"
            )
        delegation = upstream.addressing.ipv6.delegation
        assert delegation is not None
        iaids: set[int] = set()
        for association in delegation.associations:
            label = f"interface {upstream.id} IA_PD {association.iaid}"
            if association.iaid in iaids:
                raise ValueError(f"{label}: duplicate IAID")
            iaids.add(association.iaid)
            sla_ids: set[int] = set()
            for subnet in association.subnets:
                target = interfaces.get(subnet.interface)
                if target is None:
                    raise ValueError(
                        f"{label}: downstream interface {subnet.interface} is unknown"
                    )
                if target.id == upstream.id:
                    raise ValueError(f"{label}: self-delegation is unsupported")
                if target.addressing.ipv6.mode is not IPv6AddressMode.DELEGATED:
                    raise ValueError(
                        f"{label}: downstream {target.id} requires ipv6.mode delegated"
                    )
                if target.id in assigned:
                    raise ValueError(
                        f"{label}: downstream {target.id} has multiple assignments"
                    )
                if subnet.sla_id in sla_ids:
                    raise ValueError(f"{label}: duplicate SLA ID {subnet.sla_id}")
                hint = association.requested_prefix_length
                if (
                    hint is not None
                    and subnet.sla_id.bit_length() > subnet.prefix_length - hint
                ):
                    raise ValueError(
                        f"{label}: SLA ID {subnet.sla_id} cannot fit the "
                        "requested prefix"
                    )
                assigned.add(target.id)
                sla_ids.add(subnet.sla_id)
    for interface in model.interfaces:
        if (
            interface.addressing.ipv6.mode is IPv6AddressMode.DELEGATED
            and interface.id not in assigned
        ):
            raise ValueError(
                f"interface {interface.id}: no upstream delegation "
                "assigns this interface"
            )


def _validate_routing(model: NetworkModel) -> None:
    interfaces = {i.id: i for i in model.interfaces}
    gateways = {g.id: g for g in model.routing.gateways}
    for gateway in model.routing.gateways:
        interface = interfaces.get(gateway.interface)
        if interface is None:
            raise ValueError(
                f"gateway {gateway.id}: interface '{gateway.interface}' does not exist"
            )
        if gateway.address is None:
            if gateway.onlink:
                raise ValueError(f"gateway {gateway.id}: onlink requires an address")
            continue
        family = (
            interface.addressing.ipv4
            if isinstance(gateway.address, IPv4Address)
            else interface.addressing.ipv6
        )
        if family.mode in (IPv4AddressMode.DISABLED, IPv6AddressMode.DISABLED):
            raise ValueError(
                f"gateway {gateway.id}: interface address family is disabled"
            )
        address = gateway.address
        if (
            address.is_unspecified
            or address.is_multicast
            or (
                isinstance(address, IPv4Address)
                and address == IPv4Address("255.255.255.255")
            )
        ):
            raise ValueError(f"gateway {gateway.id}: invalid next-hop address")
        if any(address == local.ip for local in family.addresses):
            raise ValueError(
                f"gateway {gateway.id}: gateway cannot be interface address"
            )
        if isinstance(address, IPv6Address) and address.is_link_local:
            # The generated [Route] already binds the link-local scope.
            continue
        subnets = tuple(
            local.network for local in family.addresses if address in local.network
        )
        if (
            isinstance(address, IPv4Address)
            and subnets
            and all(
                subnet.prefixlen <= 30
                and address in (subnet.network_address, subnet.broadcast_address)
                for subnet in subnets
            )
        ):
            # /31 peers are usable (RFC 3021). In overlapping subnets, a
            # usable endpoint in any one subnet suffices.
            raise ValueError(f"gateway {gateway.id}: invalid IPv4 subnet next hop")
        if not gateway.onlink and not subnets:
            raise ValueError(
                f"gateway {gateway.id}: address is not in a static subnet "
                f"on interface {interface.id}; set onlink: true to explicitly allow it"
            )
    for route in model.routing.routes:
        selected = gateways.get(route.gateway)
        if selected is None:
            raise ValueError(
                f"route {route.id}: gateway '{route.gateway}' does not exist"
            )
        if (
            selected.address is not None
            and selected.address.version != route.network.version
        ):
            raise ValueError(
                f"route {route.id}: network family does not match gateway family"
            )
        interface = interfaces[selected.interface]
        mode = (
            interface.addressing.ipv4.mode
            if isinstance(route.network, IPv4Network)
            else interface.addressing.ipv6.mode
        )
        if mode in (IPv4AddressMode.DISABLED, IPv6AddressMode.DISABLED):
            raise ValueError(
                f"route {route.id}: interface {interface.id} cannot route this family"
            )
