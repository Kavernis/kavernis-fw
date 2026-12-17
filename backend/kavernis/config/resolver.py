"""Convert typed configuration into immutable network intent."""

from hashlib import sha256

from kavernis.config.addressing import IPv4Config, IPv6Config
from kavernis.config.gateways import GatewayConfig
from kavernis.config.network import (
    BridgeDeviceConfig,
    DevicesConfig,
    LogicalInterfacesConfig,
    PhysicalDeviceConfig,
    RoutingConfig,
    VLANDeviceConfig,
)
from kavernis.config.router_advertisement import RouterAdvertisementConfig
from kavernis.config.routes import RouteConfig
from kavernis.models.device import (
    BridgeSettings,
    DeviceSettings,
    EthernetSettings,
    NetworkDevice,
    PhysicalSettings,
    VLANSettings,
)
from kavernis.models.interface import (
    DHCPv4Settings,
    InterfaceAddressing,
    IPv4AddressMode,
    IPv4Settings,
    IPv6AddressMode,
    IPv6Settings,
    NetworkInterface,
)
from kavernis.models.network import NetworkModel
from kavernis.models.prefix_delegation import (
    DelegatedSubnet,
    Duid,
    PrefixAssociation,
    PrefixDelegation,
)
from kavernis.models.routing import Gateway, Route, RoutingModel


def resolve_addressing(
    ipv4: IPv4Config, ipv6: IPv6Config, interface_id: str = ""
) -> InterfaceAddressing:
    return InterfaceAddressing(
        IPv4Settings(
            IPv4AddressMode(ipv4.mode.value),
            ipv4.addresses,
            DHCPv4Settings(
                ipv4.dhcp.use_hostname,
                ipv4.dhcp.send_hostname,
                ipv4.dhcp.use_dns,
                ipv4.dhcp.use_routes,
                ipv4.dhcp.use_ntp,
                ipv4.dhcp.route_metric,
            )
            if ipv4.mode.value == "dhcp"
            else None,
        ),
        IPv6Settings(
            IPv6AddressMode(ipv6.mode.value),
            ipv6.addresses,
            _resolve_delegation(ipv6, interface_id) if ipv6.delegations else None,
            ipv6.router_advertisements.resolve()
            if isinstance(ipv6.router_advertisements, RouterAdvertisementConfig)
            else ipv6.router_advertisements,
        ),
    )


def _resolve_delegation(ipv6: IPv6Config, interface_id: str) -> PrefixDelegation:
    if sum(ia.iaid is None for ia in ipv6.delegations) > 1:
        raise ValueError(f"interface {interface_id}: specify IAIDs for additional IAs")
    automatic = int.from_bytes(sha256(interface_id.encode()).digest()[:4], "big")
    associations = [
        PrefixAssociation(
            ia.iaid if ia.iaid is not None else automatic,
            ia.requested_prefix_length,
            tuple(
                DelegatedSubnet(
                    sub.interface, sub.sla_id, sub.prefix_length, sub.suffix
                )
                for sub in sorted(ia.subnets, key=lambda value: value.interface)
            ),
        )
        for ia in ipv6.delegations
    ]
    return PrefixDelegation(
        ipv6.prefix_only,
        Duid(
            ipv6.duid.type,
            bytes.fromhex(ipv6.duid.value.replace(":", ""))
            if ipv6.duid.value
            else None,
        ),
        tuple(sorted(associations, key=lambda ia: ia.iaid)),
    )


def resolve_routing(
    gateways: tuple[GatewayConfig, ...],
    routes: tuple[RouteConfig, ...],
) -> RoutingModel:
    return RoutingModel(
        tuple(Gateway(g.id, g.interface, g.address, g.onlink) for g in gateways),
        tuple(Route(r.id, r.network, r.gateway) for r in routes),
    )


def resolve_network(
    devices: DevicesConfig, interfaces: LogicalInterfacesConfig, routing: RoutingConfig
) -> NetworkModel:
    resolved: list[NetworkDevice] = []
    for device in devices.devices:
        settings: DeviceSettings = PhysicalSettings()
        if isinstance(device, PhysicalDeviceConfig):
            ethernet = device.ethernet
            settings = PhysicalSettings(
                device.mac_address,
                device.enabled,
                EthernetSettings(
                    ethernet.autonegotiation,
                    ethernet.speed,
                    ethernet.duplex,
                    ethernet.wake_on_lan,
                )
                if ethernet is not None
                else EthernetSettings(),
            )
        elif isinstance(device, VLANDeviceConfig):
            settings = VLANSettings(device.vlan.parent, device.vlan.tag)
        elif isinstance(device, BridgeDeviceConfig):
            settings = BridgeSettings(
                tuple(sorted(device.bridge.members)), device.bridge.stp
            )
        resolved.append(NetworkDevice(device.id, device.name, settings, device.mtu))
    return NetworkModel(
        tuple(resolved),
        tuple(
            NetworkInterface(
                i.id, i.name, i.device, resolve_addressing(i.ipv4, i.ipv6, i.id)
            )
            for i in interfaces.interfaces
        ),
        resolve_routing(routing.gateways, routing.routes),
    )
