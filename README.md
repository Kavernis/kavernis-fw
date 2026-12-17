# Kavernis FW

Kavernis is an early-stage, declarative Linux network and firewall management
project for **Kavernis OS**. The official platform is Debian 13 (Trixie), using
its systemd 257 `systemd-networkd` package family and Debian-maintained kernel.
Kavernis is authoritative for appliance system networking; NetworkManager,
ifupdown and arbitrary-distribution coexistence are not supported. YAML
describes desired state; generated native configuration is an implementation
artifact.

**Declare the desired state. Validate it. Understand the change. Apply it safely.**

## Network architecture

The network model separates four responsibilities:

| Model | Responsibility |
| --- | --- |
| `NetworkDevice` | Stable device ID, kernel name, MTU, physical Ethernet policy and L2 topology |
| `NetworkInterface` | Logical L3 ID and display name, referencing one device ID |
| `InterfaceAddressing` | Independent IPv4 and IPv6 client/address settings |
| `RoutingModel` | Static gateways referencing L3 IDs; routes referencing gateways |
| `NetworkModel` | Immutable aggregate of devices, interfaces and routing |

Device IDs and logical interface IDs occupy separate namespaces. Device `name`
is the Linux kernel name; interface `name` is a display label. References always
use IDs. A device may have zero or one L3 assignment. A bridge member may have
none. A trunk needs no artificial L3 interface.

```text
YAML → strict Pydantic resources → immutable network model
     → topology/reference validation and dependency order
     → networkd rendering context → packaged Jinja2 templates
     → native candidate validation → safe apply → applied-state recording
```

Domain models do not depend on YAML, Pydantic, systemd, Jinja2, Git or SQLite.
See [the architecture documentation](docs/network-architecture.md) for topology
rules, state transitions and failure semantics.

## Desired configuration

Only this layout is supported; every document must declare integer `version: 2`:

```text
/etc/kavernis/network/
├── devices.yaml       # mandatory; at least one device
├── interfaces.yaml    # mandatory; interfaces: [] is valid
└── routing.yaml       # optional; absent means no static gateways or routes
```

Planning never creates an optional resource. DHCP-learned gateways and routes
are runtime state and require no static gateway declarations.

This complete example has a DHCP WAN, an unaddressed LAN trunk and two addressed
VLANs. It requires **no `routing.yaml`**.

`/etc/kavernis/network/devices.yaml`:

```yaml
version: 2

devices:
  - id: wan-nic
    type: physical
    name: enp1s0
  - id: lan-nic
    type: physical
    name: enp2s0
    mtu: 9000
  - id: users-vlan
    type: vlan
    name: vlan10
    mtu: 1500
    vlan:
      parent: lan-nic
      tag: 10
  - id: iot-vlan
    type: vlan
    name: vlan30
    vlan:
      parent: lan-nic
      tag: 30
```

`/etc/kavernis/network/interfaces.yaml`:

```yaml
version: 2

interfaces:
  - id: wan
    name: WAN
    device: wan-nic
    ipv4:
      mode: dhcp
  - id: users
    name: USERS
    device: users-vlan
    ipv4:
      mode: static
      addresses:
        - 192.168.10.1/24
        - 10.10.0.1/16
    ipv6:
      mode: static
      addresses:
        - 2001:db8:10::1/64
        - 2001:db8:10::2/64
  - id: iot
    name: IOT
    device: iot-vlan
    ipv4:
      mode: static
      addresses:
        - 192.168.30.1/24
```

Physical devices are adopted by kernel name. VLAN parents must be physical
devices; tags are integers from 1 to 4094, unique per parent. Bridges reference
physical or VLAN member IDs and default to STP enabled. Bridge nesting, VLANs on
bridges, and bridge membership of physical VLAN parents are unsupported.

IPv4 modes are `static`, `dhcp`, and `disabled`. IPv6 modes are `static`, `dhcp6`,
`slaac`, and `disabled`. Omitted family blocks mean disabled. Static mode requires
a nonempty `addresses` list of unique CIDRs of the matching family. The list
order is preserved within each family. Dynamic and disabled modes reject the
field. Devices without an L3 interface disable DHCP, router advertisements
and link-local addressing. Enabled IPv6 retains IPv6 link-local addressing.

**Breaking configuration change.** Static interface blocks that use
`address: 192.168.10.1/24` fail validation. Replace the field with
`addresses: [192.168.10.1/24]`, even for one address. Keep `version: 2` and
the `address` field on gateway declarations. Existing installations with
applied state from the old renderer require a controlled baseline reset
before applying again. See the [development upgrade procedure](docs/development-cleanup.md).

Optional device-level `mtu` is an integer in bytes for physical devices, VLANs
and bridges. Express jumbo MTUs as integers such as `9000`. The kernel and NIC
may enforce narrower limits. A declared VLAN MTU must fit its declared parent
MTU, and enabled IPv6 requires at least 1280 bytes. A bridge can have an
explicit MTU independently of its members, whose limits still constrain
traffic. The [bridge example](configs/examples/bridge/network) sets a bridge MTU.

Adding, changing or removing an explicit MTU requires `--confirm`. Explicit
targets are checked against Linux after reload. Removing `mtu` releases that
target. The current value may persist until reinitialization or reboot, after
which kernel, driver, VLAN parent or bridge membership can determine a
different MTU. Plan and apply warn about this transition.

Physical Ethernet devices accept these optional v2 fields:

| Field | Explicit value | When omitted |
| --- | --- | --- |
| `mac_address` | Colon-delimited unicast MAC, canonicalized to lowercase, unique among devices and not used by another NIC. Zero, multicast and broadcast addresses are rejected. | Operating MAC is unmanaged. |
| `enabled` | `false` keeps the kernel interface administratively down. `true` brings it up on networkd reconfiguration. | Normal networkd activation. |
| `ethernet.autonegotiation` | Boolean. `false` is a forced mode and requires both `speed` and `duplex`. | Driver controls negotiation. |
| `ethernet.speed` | Integer in Mbit/s, 10 to 4294967294. Requires `autonegotiation: false` and `duplex`. | No explicit speed target. |
| `ethernet.duplex` | `half` or `full`. Requires `autonegotiation: false` and `speed`. | No explicit duplex target. |
| `ethernet.wake_on_lan` | `true` selects magic-packet wake. `false` disables wake triggers. | Wake policy is unmanaged. |

Use the [physical Ethernet example](configs/examples/physical-ethernet/network)
as a starting point. Select a forced mode supported by the NIC, driver and
peer. Many multi-gigabit copper modes depend on autonegotiation. Additions,
changes and removals require `--confirm`. Disabling an uplink can immediately
disconnect associated VLANs, bridges, logical interfaces and DHCPv6-PD.

Native policy for `enabled`, `mac_address` and `ethernet` is bound to the NIC's
udev path and permanent MAC, so a different NIC at the same kernel name never
receives it. To replace a NIC, remove these settings, apply, then declare them
again; see [replacing a NIC](docs/network-application-safety.md#replacing-a-nic).

MAC and Ethernet settings are installed as udev `.link` policy. Schedule a
reboot or controlled device reinitialization to activate them, then check
`kavernis status network`. Removing a property releases it, and its previous
runtime value may persist. Status reports desired and applied settings,
selection and convergence, administrative state, carrier, kernel and networkd
states, current and permanent MAC, speed, duplex, MTU, driver and cumulative
counters. VLAN and bridge observations include their applicable link details
and counters. Install Debian's `ethtool` package for the fullest Ethernet
observations. See [network application safety](docs/network-application-safety.md#physical-ethernet-activation).

DHCPv4 policy is optional and renders explicit values:

```yaml
ipv4:
  mode: dhcp
  dhcp:
    use_hostname: false
    send_hostname: true
    use_dns: true
    use_routes: true
    use_ntp: true
    # route_metric: 200  # optional integer, 0 through 4294967295
```

Static routing can be added independently:

```yaml
# /etc/kavernis/network/routing.yaml
version: 2
gateways:
  - id: main-router
    interface: users
    address: 192.168.10.254
routes:
  - id: other-network
    network: 10.100.0.0/16
    gateway: main-router
```

An addressed gateway must be reachable through at least one static subnet on its interface,
unless `onlink: true` explicitly asserts reachability. Family validation still
applies. Omit the gateway address for direct-interface routes; `onlink` then must
be false. Static default routes use `0.0.0.0/0` or `::/0`. `use_routes: false`
affects DHCP-learned routes, not explicitly declared static routes.

Complete independent examples:

- [DHCP WAN](configs/examples/dhcp/network)
- [DHCP policy overrides](configs/examples/dhcp-options/network)
- [WAN and two VLANs](configs/examples/vlans/network)
- [Bridge](configs/examples/bridge/network)
- [Static routing](configs/examples/routing/network)
- [DHCPv6 and SLAAC](configs/examples/dual-stack/network)

Schemas live in [schemas/network](schemas/network). Pydantic validates resource
fields; core validates topology and cross-resource relationships.

## CLI workflow

Install with Python 3.11 or newer:

```bash
python3 -m venv .venv
.venv/bin/pip install -e '.[dev]'
```

For a new installation, provision both mandatory YAML documents under
`/etc/kavernis/network/`, using an example and the correct host device names.
Then use the resource editor for interactive changes:

```bash
kavernis edit devices
kavernis edit interfaces
kavernis edit routing
kavernis plan network
sudo kavernis apply network --confirm
```

Use `kavernis apply network` for changes that leave native configuration and
topology intact, such as a logical interface display-name edit. The first apply,
address, route and MTU changes, DHCP or SLAAC policy changes, VLAN and bridge changes,
and repairs to changed managed artifact contents can interrupt connectivity.
`plan network` warns when these changes require acknowledgement. Applying without
`--confirm` in that case reports the affected resources on standard error and
exits with status 1 before making changes.

Scripts can pass `--confirm` after the operator has accepted the risk of losing
remote access. The option works without a terminal, prompt or timeout. All
validation, ownership and activation checks still run.

`edit` selects `$VISUAL`, then `$EDITOR`, then `nano`. It edits a secure temporary
copy, validates that resource, offers correction or abort, and replaces the live
file atomically. References to other resources are checked by plan/apply, allowing
related resources to be edited in sequence. An absent routing resource is created
only if a valid change is saved. Editing never applies native configuration.

All state-changing network operations share `/run/kavernis/network.lock`.
Fingerprints cover bytes and presence of all three paths, including their version
fields. External changes during editing cause a conflict instead of an overwrite.
Configuration management tools can provision YAML, but must coordinate writes
with this same lock; arbitrary unlocked writes cannot be made transactional.

`plan` validates and prints the candidate plus a structural transition preview
without changing the host. `apply` validates before writing, atomically replaces
each owned artifact with mode `0644`, removes obsolete owned artifacts, and
runs scoped `networkctl`/`ip` lifecycle actions when a managed VLAN or bridge
must be recreated. Normal supported VLAN and bridge transitions do not require
a reboot, but may interrupt traffic on the affected interfaces.
Artifact names are `10-kavernis-<device-id>.network` and, for VLANs and bridges,
`10-kavernis-<device-id>.netdev`. Unrelated networkd files are left untouched.
Apply checks SQLite readiness and the last applied Git topology before native
mutation, then verifies required static Linux state after native convergence
and any explicit MTUs before recording success. DHCP/SLAAC acquisition and external connectivity are
separate from this activation guarantee. Physical device removal/recreation and
ambiguous ownership are rejected before mutation, including during rollback.
Every detach and delete first re-reads the link and requires the identity the
plan recorded for it, not just its name. A failed or interrupted native
transaction restores artifacts, removes only the virtual links it can prove it
created, reloads the previous topology and performs bounded runtime
verification where a known baseline exists. A link whose ownership cannot be
proven is left in place and recovery is reported as incomplete. This does not
guarantee live connectivity recovery. See
[network application safety](docs/network-application-safety.md) for exact checks,
recovery limits, [recovery troubleshooting](docs/network-application-safety.md#recovery-troubleshooting)
and integration-test instructions.

## State and recovery

| State | Storage |
| --- | --- |
| Current desired state | `/etc/kavernis/network/*.yaml` |
| Desired revision history | Internal Git repository `/var/lib/kavernis/history/` |
| Successful applied revision and artifact hashes | `/var/lib/kavernis/state.db` |
| Observed configuration | Linux and native service artifacts |

```bash
kavernis status network
kavernis history network
kavernis diff network
kavernis diff network <revision>
sudo kavernis rollback network <revision> --confirm
```

History captures the actual resource bytes and optional file presence. The public
configuration directory is not made into a Kavernis-owned Git repository.
SQLite stores operational metadata, never a second desired-state configuration.
`status` reports not yet applied, pending changes, in sync, or artifact drift.
Drift covers missing, modified and unexpected owned artifacts. DHCPv6-PD status
also shows live allocations separately from artifact drift.

Rollback uses the same acknowledgement rule as apply. Omit `--confirm` for a
rollback that leaves native configuration and topology intact. An acknowledged
rollback restores a desired revision, records the new desired transition and
regenerates native configuration through the normal validation/apply pipeline.
It preserves IDs and history. Native apply failure keeps the previous successful
SQLite revision; the attempted rollback YAML remains current and auditable.
State-store errors are reported and never treated as successful recording.
Transactional recovery handles technical failures during activation. If an
apply succeeds but cuts off remote access, there is no timed rollback. An
administrator with console access can request a manual rollback.

This is a breaking architecture change for development installations. There is
no compatibility adapter, migration command, version detection or cross-version
rollback. Follow the [development upgrade procedure](docs/development-cleanup.md)
before using an existing installation with this layout.

## DHCPv6 Prefix Delegation

A physical WAN can request one or more DHCPv6 prefix associations with
dhcpcd while networkd continues to manage IPv4 and link configuration.
Kavernis maps each returned prefix to configured LAN `/64` networks and
can advertise them with radvd. The delegation survives carrier loss, a dhcpcd
crash and a LAN flap, converges by itself (links, DAD, link-local addresses) and
reports what it verified separately from what it presumes. Delegated prefixes
are globally routable: apply a filtering policy suited to your network, as
Kavernis does not configure one yet. See the [DHCPv6-PD guide](docs/dhcpv6-prefix-delegation.md)
for package and forwarding requirements, the services it refuses to share a WAN
with, complete single-`/64` and multi-VLAN examples, status and recovery.

## Independent IPv6 Router Advertisements

A static IPv6 LAN can provide SLAAC with `ipv6.router_advertisements: true`
and a configured `/64` address. Debian's `radvd` package is the only additional
daemon required for static RA. The shorthand advertises the on-link prefix
with a router lifetime of zero. Use the typed policy for routing, prefix
flags and lifetimes, or RDNSS/DNSSL. A delegated LAN can also advertise its own
static ULA through the same radvd instance. See the
[IPv6 Router Advertisements guide](docs/ipv6-router-advertisements.md).


## Development and scope

```bash
.venv/bin/pytest
.venv/bin/ruff check .
.venv/bin/mypy
PYTHONPATH=backend .venv/bin/python scripts/generate_network_schemas.py
```

Unit tests use temporary configuration, native, history and database paths,
mocked reloads and explicit runtime observations. They cannot start host
network-management commands: a suite-wide guard rejects every subprocess that
is not explicitly allowed. Opt-in integration tests require an isolated network
namespace or an explicitly designated disposable VM; they are skipped in the
normal test suite.

For the automated Debian 13 KVM/libvirt networkd campaign, golden-image setup,
safety gates and report handling, see [Debian 13 integration testing](docs/debian13-integration-testing.md).

The implementation covers physical/VLAN/bridge devices, logical L3 interfaces,
existing IP client/addressing modes, static routing, editing, history, state and
rollback. DHCP and DNS servers, firewall/NAT, VPN, bonding,
advanced routing and high availability are future
work. No service placeholders are part of this model.

Development rules are in [AGENTS.md](AGENTS.md) and [CLAUDE.md](CLAUDE.md).
Use feature branches and reviewed pull requests; `main` is protected. Commits
follow Conventional Commits, with `!` or a `BREAKING CHANGE` footer for breaking
changes. The project is licensed under [AGPL-3.0](LICENSE).
