# Network architecture

Kavernis implements a local desired-state controller. The single network layout
contains `network/devices.yaml`, `network/interfaces.yaml`, and optional
`network/routing.yaml`, all at strict integer version 2.

## Boundaries

`config/network.py` defines frozen Pydantic resource schemas and parses YAML.
`config/addressing.py` retains independent family validation and DHCPv4 defaults.
Static families require ordered, nonempty lists of CIDRs with unique host
addresses. Static lists are forbidden for dynamic and disabled modes. Both
families resolve to immutable tuples. The scalar interface field `address`
fails validation in version 2. Gateway declarations retain their `address` field.
Routing value schemas validate static gateway and route fields. `config/resolver.py`
creates domain values without Git, SQLite or backend knowledge.

`models/device.py` defines `NetworkDevice`, `DeviceKind`, and distinct immutable
physical, VLAN and bridge settings. The settings determine the kind, so there
cannot be conflicting kind/settings values. The optional MTU belongs to the
device and leaves its kind, identity and dependency edges intact. Bridge member
collections are tuples.
`models/interface.py` defines `NetworkInterface`, `InterfaceAddressing`, and typed
IPv4/IPv6 settings. `models/routing.py` defines `Gateway`, `Route` and
`RoutingModel`. `models/network.py` aggregates tuples of these frozen values.
No domain object contains a mutable collection, rendering context or persistence
handle.

Core resolves topology before backend generation. The backend consumes this
validated aggregate and joins device identities, logical interfaces and gateways
into typed rendering contexts. Jinja2 only writes native syntax and runs with
`StrictUndefined` from packaged `templates/network/` files.

## Dependency and reference validation

Device dependencies form an explicit directed graph. A VLAN depends on its
physical parent; a bridge depends on its physical or VLAN members. Missing
references and cycles fail before generation. Each ready graph layer is sorted
by ID to produce deterministic dependency order.

Validation rejects duplicate device IDs, kernel names, L3 IDs, L3 assignments,
gateway IDs and route IDs. VLAN parent/tag pairs must be unique. Bridge members
must be unique and have only one owner. A physical VLAN parent cannot also be a
bridge member; bridge its VLAN devices instead. Neither nested VLANs nor nested
bridges nor VLANs on a bridge are supported. Any L3 assignment on a bridge member
is rejected, including an assignment with disabled families.

Gateways reference logical interfaces, not devices. Addressed gateways require
a matching enabled family and reachability through any suitable static subnet
in that family, or an explicit `onlink` assertion. An address of the interface
itself remains invalid as a next hop. IPv4 network and broadcast addresses
require another overlapping subnet in which the next hop is usable. Direct gateways have no address. Routes reference gateway IDs, have
canonical network destinations and must match the gateway/interface family.
No gateway, static route or default route is mandatory.

Device MTUs are strict integers with a minimum of 68 bytes and Linux's signed
integer ceiling of 2,147,483,647 bytes. Linux bridges cap the MTU at 65,535.
A VLAN's explicit MTU must fit an explicitly configured parent MTU. Enabled
IPv6 requires 1280 bytes or more when the device has an explicit target or
the VLAN's explicit parent target constrains it. Live planning checks the
driver-reported limits of adopted physical devices when supplied. The kernel
can reject additional device-dependent constraints at activation. An explicit
bridge MTU can exceed a port's MTU. A port's own limit still applies to
forwarded traffic.

## Native generation and ownership

Each managed device receives a `.network` file named by device ID. Virtual VLAN
and bridge devices also receive `.netdev` files. Physical devices are adopted
and never created. L3 assignment contributes addresses, DHCP policy and routes
to its device file. VLAN attachments and bridge attachments belong to L2 and
are rendered even when the device has no logical interface.

Unassigned devices use `DHCP=no`, `IPv6AcceptRA=no`, and
`LinkLocalAddressing=no`. Disabled IPv6 also suppresses link-local addressing;
enabled IPv6 permits IPv6 link-local addressing. DHCPv4 policy always renders
all five explicit boolean defaults; the metric is rendered only if configured.
Basic DHCPv6 and SLAAC preserve their existing behavior. Each static CIDR
renders as an `Address=` directive in input order within its family.
`KeepConfiguration=yes` preserves foreign addresses and routes through a
reload while networkd reconciles its own changed static configuration.
Ownership of an identical value configured by two agents is ambiguous.
[systemd 257 networkd address reconciliation](https://github.com/systemd/systemd/blob/v257/src/network/networkd-address.c)

All three device types render an explicit `mtu` as `MTUBytes=` in the
`.network` file's `[Link]` section. Networkd can set it on each live link,
including virtual links created from their corresponding `.netdev` files.
Without a target the template omits the directive. MTU-only changes use
reload and the existing runtime inspector. During a device transition
Kavernis can retry an explicit virtual MTU through a scoped
`networkctl reconfigure` after its dependencies converge.
[systemd.network 257](https://www.freedesktop.org/software/systemd/man/257/systemd.network.html) · [systemd.netdev 257](https://www.freedesktop.org/software/systemd/man/257/systemd.netdev.html)

Device files, child attachments and routes have stable ordering. Display names,
source document order and timestamps do not affect artifacts. Validation checks
the owned filename pattern and the constrained generated native syntax and IP
values. This is an in-process validator for the supported subset, not a full
systemd parser or a live connectivity test.

Ownership is the exact filename pattern
`10-kavernis-[a-z][a-z0-9-]*\.(network|netdev)` for networkd files and
`10-kavernis-<device-id>-<24 hex digits>.link` for Ethernet policy. The same rules drive apply,
recovery and drift inspection. Non-regular owned paths are rejected. Unrelated
files are neither removed nor treated as desired state. Obsolete owned files
are removed on apply. Recovery restores the previous artifact bytes with atomic
per-file replacement and removes newly introduced files. Native files have
explicit mode `0644`; writes and directory changes are flushed before reload.

Physical Ethernet settings render to `.link` only when explicitly managed.
The host-specific rendering input consists of the exact udev path and
permanent hardware MAC of the Ethernet device currently using the desired
kernel name. Both match conditions are required and type is constrained to
Ethernet. A mutable MAC is never used for identity. There is no `Name=`
directive and the stock default naming policies are retained. The kernel name
still identifies the device in YAML.

The `.network` file of a device with `enabled` or `.link` settings carries the
same hardware identity: `Path=` and `PermanentMACAddress=` follow `Name=` in
`[Match]`, and every key must match. `ActivationPolicy=always-down` therefore
cannot reach another NIC that enumerates under the same kernel name after a
reboot or a hardware change; that NIC is simply not configured, and
verification fails. A link that is not Ethernet hardware, such as a veth,
is matched by name alone. [systemd.network 257](https://www.freedesktop.org/software/systemd/man/257/systemd.network.html)

Replacing a device with different hardware at the same name is detected
against the identity recorded in the applied `.link` or `.network`. The policy
is never transferred: while the device still declares `mac_address`, `enabled`
or `ethernet`, plan and apply refuse with the recorded and observed identities.
Removing those settings needs no identity, so the old policy is withdrawn and
the settings can then be declared again, which binds the new hardware under
`--confirm`. A physical declaration whose NIC no longer exists may be retired
when nothing is layered on it. A NIC that still exists is never retired.

Configured MACs are validated as a set. Two devices cannot declare the same
address, and an address held, as permanent or current MAC, by another observed
Ethernet NIC is refused. A neighbour whose addresses cannot be observed is
reported as an advisory instead of being assumed unique. The effective MAC of
the same NIC is never a conflict.

A forced mode names `autonegotiation: false`, `speed` and `duplex` together;
with autonegotiation off and either one missing, the result would depend on the
driver's current link state. Speed is limited to the range the kernel can
express, 10 Mb/s to 2^32-2 Mb/s. Driver-reported modes are checked when
observable. When they are not, the plan carries an advisory instead of implying
support, and so does a BASE-T speed of 1 Gb/s or more, which IEEE 802.3 does not
allow to be forced.

udev selects the first matching `.link` in lexical order. The Kavernis prefix
precedes the stock `99-default.link`. Any other potentially matching file or
drop-in causes a preflight conflict, even if it would otherwise be shadowed.
Rules known to target unrelated paths, permanent addresses or kernel netdev
kinds can coexist. This is intentionally conservative about rules whose
disjointness cannot be proven. The filename includes a digest of the complete
file, so udev's selected filename identifies the policy generation even if
an earlier generation is still active. A refusal names the foreign file and
why it may match, for example the unproven `[Match]` keys, quoting that is not
analysed, drop-ins, or how a modified packaged `99-default.link` differs from
the Debian 13 default. A superseded generation is deleted before its successor
is installed, so an interruption can leave a NIC without Kavernis policy,
which drift reports, but never two competing generations.
[systemd.link 257](https://www.freedesktop.org/software/systemd/man/257/systemd.link.html)

udev rules are outside this analysis. A rule that rewrites the MAC, the name or
Ethernet settings cannot be judged by a reliable parser, so the effect is
observed instead: a selected policy whose properties differ in Linux is
reported as failed to converge, and a renamed NIC as unavailable. This is the
trust boundary for administrator-owned udev rules.

`enabled` uses the `.network` artifact, matched to the hardware as above. `false` renders
`ActivationPolicy=always-down` and `true` renders `up`. Omission uses
networkd's default `up` at reconfiguration. A deliberate disable preserves
dependent YAML and rendered L3 policy. Static readiness checks skip addresses
and routes that depend entirely on the disabled path. Selected networkd
configuration, topology and the physical administrative state are still
checked. DHCPv6-PD service and lease observations retain their existing
status and lifecycle.

## IPv6 prefix delegation and Router Advertisements

IP family settings can carry a DHCPv6 client identity and immutable IA and
LAN allocation policies. Topology resolves the logical references and rejects
ambiguous IPv6 ownership before any backend renders. `models/delegation_view.py`
joins those references with kernel link names once, independently of native
syntax; the CLI presents it and the service backend renders from it.

One network revision therefore has two native artifact owners. The networkd
backend owns `10-kavernis-*` files. The DHCPv6-PD service backend owns the
`dhcpv6-pd/` artifacts: the typed policy, the lifecycle script and the required
units. The dhcpcd configuration and client unit belong only to delegations.
Static RA uses the same runtime policy, worker and radvd unit. They share the revision, the recorded hashes and bytes,
drift inspection and one transaction, whose order core alone decides
(`core/network_activation.py`, described in
[network application safety](network-application-safety.md)). Neither backend
knows the other and networkd does not orchestrate services: a future DHCP, DNS
or firewall backend joins the same way.

At run time the dhcpcd lifecycle hook, a reconciler daemon and radvd turn the
server's lease into addresses and advertisements. Dynamic values live in the
lease file and in `/run/kavernis-pd`; renewals never touch desired YAML, Git or
the applied receipts. The worker also consumes static PIO, DNS and default-router
policy generated from logical interfaces. Under one runtime lock it resolves
usable static addresses, connected routes, and any leased allocations into a
single radvd configuration. The candidate records stable policy and unit bytes;
effective lifetimes and radvd observation remain runtime data. The
[RA guide](ipv6-router-advertisements.md) covers defaults and validation. The
[DHCPv6-PD guide](dhcpv6-prefix-delegation.md)
documents the lifecycle, the ownership boundary and the status.

## The applied baseline

Desired state is YAML (Git history). Applied state is SQLite. Generated
artifacts are implementation output. The baseline that `plan`, `apply`, `status`
and recovery compare against is the third thing: **the exact bytes recorded when
an operation succeeded**, together with the model parsed from that revision's
YAML.

```text
applied revision (Git)  → immutable model of what was applied
applied artifacts (SQLite, one row per file: name, sha256, bytes)
installed artifacts (host)  → drift = installed bytes vs recorded hash
candidate (current generators) → plan = candidate vs recorded bytes
```

Nothing re-renders the old revision with the current generators. A Kavernis
update that changes a template, the PD script or a unit file therefore cannot
invalidate the baseline. With unchanged YAML, `status` reports
`reconciliation pending`, `plan` lists the artifact changes like any other
change, and `apply --confirm` installs them and records the new bytes. Drift
stays what it always was: the host differs from what was applied. After a
failed apply, recovery restores the bytes that were installed (captured from the
host before mutation), not a regeneration.

Rollback is unchanged and still never restores historical native files: it
restores the desired YAML and runs the normal pipeline, so its artifacts are the
current generators' output for the older intent.

AGENTS.md advises against keeping generated contents in SQLite unless a concrete
requirement needs them. This is that requirement: without the bytes the only
alternative was to regenerate the baseline, which ties every apply to the exact
generator that produced the last one. The table stays small (the PD script is
about sixty kilobytes) and is replaced atomically with the applied record.

Schema 3 adds the `content` column. The migration cannot invent bytes it never
stored, so rows written by schema 2 are adopted from the host: only when every
installed artifact still matches its recorded hash, and persisted only inside the
network lock (`apply` or `rollback`). If any file differs, Kavernis refuses and
says why; it does not guess. The YAML schema remains versioned by its own
`version:` field; the baseline model is parsed from history by the current
parser, so a YAML schema change is a deliberate, documented break (see
[development cleanup](development-cleanup.md)), whereas a generator change is not.

## Desired editing and transactions

One advisory network lock covers editing, apply and rollback. Editors receive a
mode `0600` temporary copy. The correction loop keeps the same candidate and lock.
Resource validation runs before atomic replacement, preserving existing file
permissions and ownership. Fingerprints include every fixed layout path, exact
bytes and absent-file markers; document version fields are therefore covered.
There is no alternate runtime layout to select or fingerprint.

The editor deliberately checks only the edited resource. Device topology and
relationships to other documents are checked during plan/apply. This lets an
operator repair documents and update related objects across multiple edits.
Configuration-management writers must honor the same advisory lock.

## State transitions

```text
load and validate desired resources
  → resolve graph and routing
  → generate and validate native candidate
  → SQLite preflight; applied baseline (Git model, recorded artifact bytes)
  → classify transition and check observed topology
  → require explicit acknowledgement of disruptive changes
  → identify/snapshot desired Git revision
  → quiesce the previous services; install the networkd candidate and reload
  → bounded verification of static Linux state, explicit MTU and networkd association
  → install and start the service artifacts (only after networkd verified)
  → record successful revision, artifact hashes and bytes in SQLite
```

A failed native transaction restores prior managed artifacts where possible,
removes the virtual links it can prove it created, attempts a reload and
verifies the prior required static state when a matching applied baseline
exists. Failure information is recorded separately. Cancellation
is re-raised with recovery details. Runtime verification precedes SQLite success
recording; a later database failure still triggers recovery and is reported.
Git, SQLite and Linux are not one atomic transaction. The exact checks and
remaining commit/crash windows are documented in
[network application safety](network-application-safety.md).

Core assesses connectivity risk from structural operations, differences between
the candidate and the rendered applied revision, and managed artifact drift.
The CLI displays the affected resources and passes `--confirm` to core as an
explicit acknowledgement. The service checks it while holding the network lock,
before history snapshots, native mutation, or outcome recording. MTU changes
show the old and new targets. Removing a target warns that the live MTU can
persist until reinitialization or reboot and can differ afterwards. A refused
first apply leaves the state database uninitialized.

History contains only the three permitted desired resource paths. Snapshots
preserve optional routing absence and exact bytes, including line endings.
Revision identifiers are validated before Git execution; Git uses explicit
argument arrays. Matching content reuses the current revision. No normal
operation rewrites history.

Rollback reads and validates the requested desired snapshot and performs SQLite
and structural-transition preflight. It checks acknowledgement against the
applied baseline before replacing live YAML or preserving the outgoing state in
history, then restores the requested resource set and uses the normal activation
path to record the new applied revision.
A pre-activation YAML write or history failure attempts to restore the prior
desired resource set. It does not restore historical native files. Native failure
leaves the attempted
rollback desired state current and retains the previous successful applied
revision. Optional routing removal is reflected in both disk and history.

Status compares desired file contents with the applied revision, then compares
observed owned artifact hashes with applied hashes. Pending changes take
precedence over artifact drift. When both match but the current generators
would produce other artifacts, the category is `reconciliation pending`.
Failure details are recorded separately in SQLite.

Status also samples rtnetlink through iproute2, systemd-networkd JSON and
read-only Ethernet queries via `ethtool`, with sysfs fallback for speed and
duplex. It shows desired values, the applied policy and observed link values
independently. A driver can reject a setting even after udev selected the
file, so selection and property verification are separate checks. Runtime
samples and counters are never stored in history or the applied receipt.
Counters are cumulative from the kernel's last initialization or reset.

`ethtool` costs one subprocess per NIC, so an inspection queries only the links
it is asked for: declared devices for status, managed devices for planning, and
one inspection of the converged state for verification. Verification polling
reads kernel and networkd data only. Carrier is unknown while an interface is
administratively down, because the kernel reports `LOWER_UP` only for an
interface that is up. Unexpected shapes in networkd's JSON, such as drop-ins
that are not a list, are unknown rather than reinterpreted. An interface name
that `ethtool` could read as an option is never passed to it, because `ethtool`
has no `--` separator.

A transaction fails on an Ethernet divergence only for devices it changed.
Divergence elsewhere is reported as a warning and stays in status, so a route
change is not blocked by an unrelated hand-edited Wake-on-LAN flag. Unknown
observations are never convergence. Recovery compares only values observed on
both sides.

Kavernis does not remember what it once managed. After a release, the live
value remains. Status reports the effective MAC when it differs from the
permanent address, the one default that is known, and udev's selection of a
released file. No default is invented for speed, duplex, autonegotiation or
Wake-on-LAN.

## Operational limits

`SystemdNetworkdBackend` is the Debian 13/systemd 257 production activation
boundary. For planned VLAN/bridge changes it installs changed files, performs
scoped teardown, rechecks target names and then runs `networkctl reload`.
Ports becoming standalone on a retained bridge are detached after reload if
they still belong to that bridge. Networkd creates virtual links and attaches members as
it processes changed definitions and their dependencies. The backend
observes Linux and networkd through a typed runtime inspector and core requires
static verification before success recording.

The transition plan carries a backend-neutral `LinkIdentity` (device kind, VLAN
parent and tag, observed interface index) on every detach and delete. The
backend re-reads the link and requires that identity immediately before the
command, and in recovery deletes only links created after its own reload.
These are userspace checks followed by name-based commands, not atomic
operations.

The sequence is unit-tested. Its lifecycle and recovery scenarios have passed
on Debian 13 with systemd-networkd 257 in the gated VM suite; the identity and
ownership checks added since are awaiting their first native run. The exact
status is kept in [Debian 13 integration testing](debian13-integration-testing.md#validation-status).
Dynamic acquisition, reachability and continued management connectivity are not
verified. Physical device recreation, ambiguous ownership and watchdog recovery
remain unsupported and fail closed.

Replacement is atomic per file, not a crash-atomic transaction spanning all YAML
files, native files, Git and SQLite. Advisory locking cannot protect against
writers that ignore it or guarantee recovery from power loss across all stores.

The model intentionally excludes network servers, firewall/NAT,
bonds, tunnels, advanced routing, bridge VLAN filtering and other advanced device
settings. There is no legacy parser, automatic migration or cross-version history
support. Existing development state must be archived/reset as documented in
[development cleanup](development-cleanup.md).
