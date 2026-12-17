"""Typed Linux observations and bounded networkd activation verification.

No observation is desired configuration. Extra kernel/dynamic state is allowed;
only explicitly expected static properties and retired static values are checked.
"""

import json
import os
import subprocess
import time
from collections.abc import Callable, Collection
from dataclasses import dataclass, field, replace
from ipaddress import ip_address, ip_interface, ip_network
from math import isfinite
from pathlib import Path
from typing import Any, Protocol

from kavernis.backends.ethernet import (
    EthernetObservation,
    ethernet_mac,
    observe_ethernet,
)
from kavernis.models.device import BridgeSettings, PhysicalSettings, VLANSettings
from kavernis.models.interface import IPv4AddressMode, IPv6AddressMode
from kavernis.models.network import NetworkModel

DEFAULT_VERIFICATION_TIMEOUT = 15.0


class RuntimeVerificationError(RuntimeError):
    """Runtime inspection failed or required static properties did not converge."""


@dataclass(frozen=True)
class LinkStatistics:
    rx_bytes: int | None = None
    tx_bytes: int | None = None
    rx_packets: int | None = None
    tx_packets: int | None = None
    rx_errors: int | None = None
    tx_errors: int | None = None
    rx_dropped: int | None = None
    tx_dropped: int | None = None


@dataclass(frozen=True)
class RuntimeLink:
    name: str
    kind: str | None = None
    parent: str | None = None
    vlan_id: int | None = None
    master: str | None = None
    stp: bool | None = None
    addresses: frozenset[str] = frozenset()
    network_file: str | None = None
    setup_state: str | None = None
    dropins: tuple[str, ...] = ()
    dynamic_addresses: frozenset[str] = frozenset()
    configured_static_addresses: frozenset[str] = frozenset()
    carrier: bool | None = None
    bridge_forward_delay: float | None = None  # Seconds per STP stage
    bridge_port_state: str | None = None
    ifindex: int | None = None  # Kernel object identity while the link exists
    mtu: int | None = None
    min_mtu: int | None = None
    max_mtu: int | None = None
    admin_up: bool | None = None
    kernel_operstate: str | None = None
    networkd_operstate: str | None = None
    mac_address: str | None = None
    driver: str | None = None
    path: str | None = None
    ethernet_device: bool = False
    link_file: str | None = None
    # None: networkd reported a value this parser does not understand.
    link_dropins: tuple[str, ...] | None = ()
    ethernet: EthernetObservation = EthernetObservation()
    statistics: LinkStatistics = LinkStatistics()


@dataclass(frozen=True)
class RuntimeRoute:
    destination: str
    gateway: str | None
    device: str
    onlink: bool = False
    source_prefix: str | None = None
    tos: int = 0
    table: int = 254
    route_type: str = "unicast"
    metric: int | None = None
    scope: int | None = None
    preference: str = "medium"
    family: int = field(init=False)

    def __post_init__(self) -> None:
        destination = ip_network(self.destination)
        object.__setattr__(self, "destination", str(destination))
        object.__setattr__(self, "family", destination.version)
        if self.gateway is not None:
            gateway = ip_address(self.gateway)
            if gateway.version != destination.version:
                raise ValueError("route gateway family does not match destination")
            object.__setattr__(self, "gateway", str(gateway))
        if self.source_prefix is not None:
            source = ip_network(self.source_prefix)
            if source.version != destination.version:
                raise ValueError("route source family does not match destination")
            object.__setattr__(
                self, "source_prefix", str(source) if source.prefixlen else None
            )
        if self.metric is None:
            # networkd's unspecified IPv6 priority is IP6_RT_PRIO_USER.
            object.__setattr__(self, "metric", 1024 if self.family == 6 else 0)
        if self.scope is None:
            object.__setattr__(
                self, "scope", 253 if self.family == 4 and self.gateway is None else 0
            )


@dataclass(frozen=True)
class NetworkRuntimeSnapshot:
    links: tuple[RuntimeLink, ...]
    routes: frozenset[RuntimeRoute] = frozenset()


class NetworkRuntimeInspector(Protocol):
    def inspect(
        self, timeout: float, ethernet: Collection[str] = ()
    ) -> NetworkRuntimeSnapshot:
        """Return observations within the supplied total command budget.

        Querying a NIC's driver with ethtool costs one subprocess per device, so
        it is limited to the named links. Other links keep their kernel and
        networkd observations with unknown Ethernet details.
        """
        ...


class LinuxNetworkRuntimeInspector:
    """Use iproute2 JSON and networkd's JSON status (systemd 257 baseline)."""

    def inspect(
        self, timeout: float, ethernet: Collection[str] = ()
    ) -> NetworkRuntimeSnapshot:
        deadline = time.monotonic() + timeout
        queried = frozenset(ethernet)

        def query(arguments: list[str]) -> Any:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise RuntimeVerificationError("runtime inspection timed out")
            result = subprocess.run(
                arguments,
                check=True,
                capture_output=True,
                text=True,
                timeout=remaining,
            )
            return json.loads(result.stdout)

        try:
            links = query(["ip", "-j", "-d", "-s", "link", "show"])
            addresses = query(["ip", "-j", "address", "show"])
            routes4 = query(["ip", "-j", "-4", "route", "show", "table", "main"])
            routes6 = query(["ip", "-j", "-6", "route", "show", "table", "main"])
            status = query(["networkctl", "--json=short", "status", "--all"])
            snapshot = parse_snapshot(links, addresses, routes4, routes6, status)
            observed = []
            for link in snapshot.links:
                remaining = deadline - time.monotonic()
                if (
                    link.name in queried
                    and link.ethernet_device
                    and link.ifindex is not None
                    and remaining > 0.05
                ):
                    link = replace(
                        link,
                        ethernet=observe_ethernet(
                            link.name,
                            link.ifindex,
                            link.ethernet.permanent_mac,
                            min(remaining, 1.0),
                        ),
                    )
                observed.append(link)
            return replace(snapshot, links=tuple(observed))
        except (
            OSError,
            subprocess.SubprocessError,
            ValueError,
            KeyError,
            TypeError,
            AttributeError,
        ) as error:
            raise RuntimeVerificationError(
                f"cannot inspect Linux/networkd runtime: {error}"
            ) from error


def _carrier(flags: Any) -> bool | None:
    """The kernel reports LOWER_UP only for administratively UP interfaces."""
    if not isinstance(flags, list) or "UP" not in flags:
        return None
    return "LOWER_UP" in flags


def _text(value: Any) -> str | None:
    return value if isinstance(value, str) and value else None


def _texts(value: Any) -> tuple[str, ...] | None:
    """An absent key means no entries; any other shape is not understood."""
    if value is None:
        return ()
    if isinstance(value, list) and all(isinstance(item, str) for item in value):
        return tuple(value)
    return None


def parse_snapshot(
    links: Any,
    addresses: Any,
    routes4: Any,
    routes6: Any,
    status: Any,
) -> NetworkRuntimeSnapshot:
    """Normalize tool-specific JSON once, at the backend boundary."""
    if not all(
        isinstance(value, list) for value in (links, addresses, routes4, routes6)
    ):
        raise ValueError("expected ip JSON arrays")
    statuses = {item["Index"]: item for item in status["Interfaces"]}
    names = {item["ifindex"]: item["ifname"] for item in links}
    assigned = {
        item["ifindex"]: frozenset(
            str(ip_interface(f"{addr['local']}/{addr['prefixlen']}"))
            for addr in item["addr_info"]
            if not addr.get("tentative") and not addr.get("dadfailed")
        )
        for item in addresses
    }
    dynamic = {
        item["ifindex"]: frozenset(
            str(ip_interface(f"{addr['local']}/{addr['prefixlen']}"))
            for addr in item["addr_info"]
            if addr.get("dynamic")
        )
        for item in addresses
    }
    observed = []
    for item in links:
        info = item.get("linkinfo", {})
        data = info.get("info_data", {})
        network = statuses.get(item["ifindex"], {})
        if network.get("Name", item["ifname"]) != item["ifname"]:
            network = {}
        flags = item.get("flags")
        counters = item.get("stats64", item.get("stats", {}))
        rx, tx = counters.get("rx", {}), counters.get("tx", {})
        observed.append(
            RuntimeLink(
                name=item["ifname"],
                kind=info.get("info_kind"),
                parent=(item.get("link") or names.get(item.get("link_index")))
                if "link_netnsid" not in item
                else None,
                vlan_id=data.get("id"),
                master=item.get("master"),
                stp=bool(data["stp_state"]) if "stp_state" in data else None,
                addresses=assigned.get(item["ifindex"], frozenset()),
                carrier=_carrier(flags),
                bridge_forward_delay=data["forward_delay"] / os.sysconf("SC_CLK_TCK")
                if info.get("info_kind") == "bridge" and "forward_delay" in data
                else None,
                bridge_port_state=info.get("info_slave_data", {}).get("state")
                if info.get("info_slave_kind") == "bridge"
                else None,
                network_file=network.get("NetworkFile"),
                setup_state=network.get("AdministrativeState"),
                dropins=tuple(network.get("NetworkFileDropins", [])),
                dynamic_addresses=dynamic.get(item["ifindex"], frozenset()),
                configured_static_addresses=_configured_static_addresses(network),
                ifindex=item["ifindex"],
                mtu=item.get("mtu"),
                min_mtu=item.get("min_mtu"),
                max_mtu=item.get("max_mtu"),
                admin_up="UP" in flags if flags is not None else None,
                kernel_operstate=item.get("operstate"),
                networkd_operstate=network.get("OperationalState"),
                mac_address=ethernet_mac(item.get("address")),
                driver=network.get("Driver"),
                path=network.get("Path"),
                ethernet_device=(
                    item.get("link_type") == "ether"
                    and info.get("info_kind") is None
                    and network.get("Type") == "ether"
                ),
                link_file=_text(network.get("LinkFile")),
                link_dropins=_texts(network.get("LinkFileDropins")),
                ethernet=EthernetObservation(
                    permanent_mac=(
                        ethernet_mac(item.get("permaddr"))
                        or ethernet_mac(network.get("PermanentHardwareAddress"))
                    )
                ),
                statistics=LinkStatistics(
                    rx.get("bytes"),
                    tx.get("bytes"),
                    rx.get("packets"),
                    tx.get("packets"),
                    rx.get("errors"),
                    tx.get("errors"),
                    rx.get("dropped"),
                    tx.get("dropped"),
                ),
            )
        )
    routes = frozenset(
        normalized
        for family, entries in ((4, routes4), (6, routes6))
        for route in entries
        if (normalized := _static_route(family, route)) is not None
    )
    return NetworkRuntimeSnapshot(tuple(observed), routes)


def _configured_static_addresses(network: Any) -> frozenset[str]:
    """Only positive networkd per-address evidence counts; unknown is not static.

    ConfigState can be a comma-separated set. Accept configured alone, never
    requesting/configuring/marked/removing combined with an old configured bit.
    Kernel presence and DAD readiness are checked separately.
    """
    result = set()
    for address in network.get("Addresses", []):
        if (address.get("ConfigSource"), address.get("ConfigState")) != (
            "static",
            "configured",
        ):
            continue
        value = ip_address(bytes(address["Address"]))
        if address["Family"] != (2 if value.version == 4 else 10):
            raise ValueError("networkd address family does not match address")
        result.add(str(ip_interface(f"{value}/{address['PrefixLength']}")))
    return frozenset(result)


def _static_route(family: int, route: Any) -> RuntimeRoute | None:
    # Never collapse unsupported forwarding constructs onto a simple route.
    if route.get("protocol") not in ("static", 4, "4") or "dev" not in route:
        return None
    if any(
        key in route
        for key in (
            "multipath",
            "nexthops",
            "nhid",
            "encap",
            "via",
            "newdst",
            "to",
            "iif",
        )
    ):
        return None
    default = "0.0.0.0/0" if family == 4 else "::/0"
    destination = route["dst"]
    if destination == "default":
        destination = default
    if ip_network(destination).version != family:
        raise ValueError("route dump family does not match destination")
    # iproute2 emits RTA_SRC as 'from', or 'src' for a zero source prefix.
    # RTA_PREFSRC is 'prefsrc': it selects a local source, not matching traffic.
    source = route.get("from", route.get("src"))
    if source in ("all", "default"):
        source = default
    elif source and source.startswith("0/"):
        source = default.split("/")[0] + source[1:]
    tables = {"main": 254, "local": 255, "default": 253}
    scopes = {"global": 0, "universe": 0, "link": 253, "host": 254, "nowhere": 255}
    try:
        table = route.get("table", 254)
        table = tables[table] if table in tables else int(table)
        scope = route.get("scope")
        if scope is not None:
            scope = scopes[scope] if scope in scopes else int(scope)
        tos = route.get("tos", 0)
        tos = int(tos, 0) if isinstance(tos, str) else int(tos)
    except ValueError:
        # Custom symbolic table/TOS names cannot satisfy our unrestricted main
        # table routes. Do not guess or confuse them with defaults.
        return None
    route_type = route.get("type", "unicast")
    if source is not None and ip_network(source).version != family:
        return None
    return RuntimeRoute(
        destination,
        route.get("gateway"),
        route["dev"],
        "onlink" in route.get("flags", []),
        source,
        tos,
        table,
        "unicast" if route_type in (1, "1") else route_type,
        int(route["metric"]) if "metric" in route else None,
        scope,
        route.get("pref", "medium"),
    )


def static_addresses(model: NetworkModel) -> frozenset[tuple[str, str]]:
    names = {d.id: d.name for d in model.devices}
    return frozenset(
        (names[i.device], str(address))
        for i in model.interfaces
        for family in (i.addressing.ipv4, i.addressing.ipv6)
        for address in family.addresses
    )


def static_routes(model: NetworkModel) -> frozenset[RuntimeRoute]:
    names = {d.id: d.name for d in model.devices}
    interfaces = {i.id: names[i.device] for i in model.interfaces}
    gateways = {g.id: g for g in model.routing.gateways}
    interface_models = {i.id: i for i in model.interfaces}
    return frozenset(
        RuntimeRoute(
            str(r.network),
            str(g.address) if g.address is not None else None,
            interfaces[g.interface],
            effective_onlink(interface_models[g.interface], g),
        )
        for r in model.routing.routes
        for g in (gateways[r.gateway],)
    )


def effective_onlink(interface: Any, gateway: Any) -> bool:
    """networkd infers GatewayOnLink for gateways on interfaces without addresses."""
    return gateway.onlink or (
        gateway.address is not None
        and gateway.address.version == 6
        and gateway.address.is_link_local
        and not interface.addressing.ipv4.addresses
        and not interface.addressing.ipv6.addresses
    )


def topology_issues(
    model: NetworkModel,
    snapshot: NetworkRuntimeSnapshot,
) -> list[str]:
    links = {link.name: link for link in snapshot.links}
    names = {d.id: d.name for d in model.devices}
    masters = {
        names[member]: d.name
        for d in model.devices
        if isinstance(d.settings, BridgeSettings)
        for member in d.settings.members
    }
    issues = []
    for device in model.devices:
        link = links.get(device.name)
        if link is None:
            issues.append(f"device '{device.id}' ({device.name}) is missing")
            continue
        settings = device.settings
        if isinstance(settings, VLANSettings):
            if link.kind != "vlan":
                issues.append(
                    f"VLAN {device.name}: expected vlan, observed {link.kind}"
                )
            if link.vlan_id != settings.tag:
                issues.append(
                    f"VLAN {device.name}: expected VLAN ID {settings.tag}, "
                    f"observed {link.vlan_id}"
                )
            if link.parent != names[settings.parent]:
                issues.append(
                    f"VLAN {device.name}: expected parent "
                    f"{names[settings.parent]}, observed {link.parent}"
                )
        elif isinstance(settings, BridgeSettings):
            expected_members = {names[member] for member in settings.members}
            observed_members = {
                member.name for member in snapshot.links if member.master == device.name
            }
            for member in sorted(expected_members - observed_members):
                issues.append(f"bridge {device.name}: missing member {member}")
            for member in sorted(observed_members - expected_members):
                issues.append(f"bridge {device.name}: unexpected member {member}")
            if link.kind != "bridge":
                issues.append(f"bridge {device.name}: observed type {link.kind}")
            if link.stp != settings.stp:
                issues.append(
                    f"bridge {device.name}: expected STP {settings.stp}, "
                    f"observed {link.stp}"
                )
        elif link.kind in ("vlan", "bridge"):
            issues.append(f"physical device {device.name}: observed type {link.kind}")
        if link.master != masters.get(device.name):
            issues.append(
                f"device {device.name}: expected bridge "
                f"{masters.get(device.name)}, observed {link.master}"
            )
    return issues


def convergence_issues(
    model: NetworkModel,
    snapshot: NetworkRuntimeSnapshot,
    directory: Path,
    previous: NetworkModel | None = None,
) -> list[str]:
    issues = topology_issues(model, snapshot)
    links = {link.name: link for link in snapshot.links}
    old_settings = (
        {device.id: device.settings for device in previous.devices} if previous else {}
    )
    intentionally_unavailable = {
        device.id
        for device in model.devices
        if isinstance(device.settings, PhysicalSettings)
        and device.settings.enabled is False
    }
    intentionally_unavailable.update(
        device.id
        for device in model.devices
        if isinstance(device.settings, VLANSettings)
        and device.settings.parent in intentionally_unavailable
    )
    intentionally_unavailable.update(
        device.id
        for device in model.devices
        if isinstance(device.settings, BridgeSettings)
        and all(
            member in intentionally_unavailable for member in device.settings.members
        )
    )
    unavailable_names = {
        device.name
        for device in model.devices
        if device.id in intentionally_unavailable
    }
    dynamic = {
        i.device
        for i in model.interfaces
        if i.addressing.ipv4.mode is IPv4AddressMode.DHCP
        or i.addressing.ipv6.mode
        in (
            IPv6AddressMode.DHCP6,
            IPv6AddressMode.SLAAC,
            IPv6AddressMode.DELEGATED,
        )
    }
    for device in model.devices:
        link = links.get(device.name)
        if link is None:
            continue
        before = old_settings.get(device.id)
        # Administrative state is verified where this transaction changes it.
        # A hand-edited state elsewhere stays visible in status instead of
        # blocking an unrelated change.
        if (
            isinstance(device.settings, PhysicalSettings)
            and (
                device.settings.enabled is not None
                or isinstance(before, PhysicalSettings)
                and before.enabled is False
            )
            and (
                not isinstance(before, PhysicalSettings)
                or before.enabled != device.settings.enabled
            )
        ):
            expected_up = device.settings.enabled is not False
            if link.admin_up is not expected_up:
                expected_label = "UP" if expected_up else "DOWN"
                issues.append(
                    f"device {device.name}: expected administrative {expected_label}, "
                    f"observed {link.admin_up}"
                )
        if device.mtu is not None and link.mtu != device.mtu:
            observed = link.mtu if link.mtu is not None else "unknown"
            issues.append(
                f"device {device.name}: expected MTU {device.mtu}, observed {observed}"
            )
        expected = str(directory / f"10-kavernis-{device.id}.network")
        if link.network_file != expected:
            issues.append(
                f"device {device.name}: expected network file {expected}, "
                f"observed {link.network_file}"
            )
        if link.dropins:
            issues.append(
                f"device {device.name}: unverified networkd drop-ins {link.dropins}"
            )
        accepted = {"configured"}
        if device.id in dynamic or device.id in intentionally_unavailable:
            accepted.add("configuring")
        if link.setup_state not in accepted:
            detail = f"device {device.name}: networkd setup {link.setup_state}"
            if isinstance(device.settings, BridgeSettings) and device.settings.stp:
                ports = ", ".join(
                    f"{port.name}={port.bridge_port_state or 'unknown'}"
                    for port in snapshot.links
                    if port.master == device.name
                )
                delay = (
                    "unknown"
                    if link.bridge_forward_delay is None
                    else f"{link.bridge_forward_delay:g}s"
                )
                detail += (
                    f" (carrier={link.carrier}, forward delay={delay}, "
                    f"ports: {ports or 'none'})"
                )
            issues.append(detail)
    for name, address in sorted(static_addresses(model)):
        if name in unavailable_names:
            continue
        if name not in links or address not in links[name].addresses:
            issues.append(f"device {name}: missing static address {address}")
        elif (
            address in links[name].dynamic_addresses
            or address not in links[name].configured_static_addresses
        ):
            issues.append(
                f"device {name}: static address {address} lacks confirmed static "
                "networkd provenance/readiness (stale dynamic or pending configuration)"
            )
    for route in sorted(static_routes(model) - snapshot.routes, key=repr):
        if route.device not in unavailable_names:
            issues.append(f"missing static route {route}")
    if previous is not None:
        desired_names = {device.name for device in model.devices}
        for device in previous.devices:
            if (
                device.name not in desired_names
                and isinstance(device.settings, (VLANSettings, BridgeSettings))
                and device.name in links
            ):
                issues.append(f"retired managed virtual device remains: {device.name}")
        for name, address in sorted(
            static_addresses(previous) - static_addresses(model)
        ):
            if (
                name in links
                and address in links[name].addresses
                and address not in links[name].dynamic_addresses
            ):
                issues.append(
                    f"device {name}: retired static address remains: {address}"
                )
        for route in sorted(
            (static_routes(previous) - static_routes(model)) & snapshot.routes, key=repr
        ):
            issues.append(f"retired static route remains: {route}")
    return issues


def _stp_wait(model: NetworkModel, snapshot: NetworkRuntimeSnapshot) -> float:
    """Allow the two timed STP stages on a managed bridge awaiting carrier."""
    links = {link.name: link for link in snapshot.links}
    names = {device.id: device.name for device in model.devices}
    delay = 0.0
    for device in model.devices:
        if not isinstance(device.settings, BridgeSettings) or not device.settings.stp:
            continue
        bridge = links.get(device.name)
        # Networkd 257 can drop static addresses and routes on carrier loss
        # while leaving a retained bridge's setup state configured.
        if (
            not bridge
            or bridge.kind != "bridge"
            or not bridge.stp
            or bridge.carrier is not False
            or bridge.setup_state not in ("configuring", "configured")
            or bridge.bridge_forward_delay is None
            or not 2 <= bridge.bridge_forward_delay <= 30
        ):
            continue
        if any(
            (port := links.get(names[member])) is not None
            and port.master == device.name
            and port.bridge_port_state in ("listening", "learning")
            for member in device.settings.members
        ):
            delay = max(delay, 2 * bridge.bridge_forward_delay)
    return delay


def _virtual_mtu_retries(
    model: NetworkModel,
    snapshot: NetworkRuntimeSnapshot,
    directory: Path,
) -> set[int]:
    """Find matched virtual links whose dependencies can support another attempt."""
    if topology_issues(model, snapshot):
        return set()
    links = {link.name: link for link in snapshot.links}
    by_id = {device.id: device for device in model.devices}
    retries: set[int] = set()
    for device in model.devices:
        if device.mtu is None or not isinstance(
            device.settings, (BridgeSettings, VLANSettings)
        ):
            continue
        link = links[device.name]
        if (
            link.ifindex is None
            or link.ifindex <= 0
            or link.mtu is None
            or link.mtu == device.mtu
            or link.network_file != str(directory / f"10-kavernis-{device.id}.network")
            or link.dropins
            or link.setup_state not in ("configuring", "configured")
        ):
            continue
        if isinstance(device.settings, VLANSettings):
            parent = by_id[device.settings.parent]
            parent_mtu = links[parent.name].mtu
            if (
                parent_mtu is None
                or parent_mtu < device.mtu
                or (parent.mtu is not None and parent.mtu != parent_mtu)
            ):
                continue
        elif any(
            member.mtu is not None and links[member.name].mtu != member.mtu
            for member in (by_id[item] for item in device.settings.members)
        ):
            continue
        retries.add(link.ifindex)
    return retries


def verify_runtime(
    model: NetworkModel,
    inspector: NetworkRuntimeInspector,
    directory: Path,
    previous: NetworkModel | None = None,
    *,
    timeout: float | None = None,
    reconfigure: Callable[[int, float], None] | None = None,
    interval: float = 0.1,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
) -> NetworkRuntimeSnapshot:
    """Verify activation/static intent, never DHCP/SLAAC acquisition or reachability."""
    budget = DEFAULT_VERIFICATION_TIMEOUT if timeout is None else timeout
    if not all(isfinite(value) and value > 0 for value in (budget, interval)):
        raise ValueError("verification timeout and interval must be positive")
    base_deadline = clock() + budget
    deadline = base_deadline
    issues = ["no runtime snapshot obtained"]
    pending_retries: set[int] = set()
    retried: set[int] = set()
    while (remaining := deadline - clock()) > 0:
        snapshot = inspector.inspect(remaining)
        issues = convergence_issues(model, snapshot, directory, previous)
        if not issues and clock() <= deadline:
            return snapshot
        if timeout is None and issues and clock() < deadline:
            deadline = max(deadline, base_deadline + _stp_wait(model, snapshot))
        if reconfigure is not None:
            ready = _virtual_mtu_retries(model, snapshot, directory) - retried
            # Give networkd's first attempt time to settle. A bridge can track
            # its members until an actual MTU change pins it. A VLAN can see a
            # lower parent MTU when its initial request runs during reload.
            for ifindex in sorted(ready & pending_retries):
                if (remaining := deadline - clock()) <= 0:
                    break
                reconfigure(ifindex, remaining)
                retried.add(ifindex)
            pending_retries = ready
        sleep(min(interval, max(0, deadline - clock())))
    raise RuntimeVerificationError(
        "network convergence timed out: " + "; ".join(issues)
    )
