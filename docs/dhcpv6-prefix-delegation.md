# DHCPv6 Prefix Delegation on Debian 13

Kavernis requests IPv6 prefixes on one physical Ethernet WAN and allocates
on-link `/64` networks to selected logical interfaces. The WAN can use
networkd for DHCPv4 while DHCPv6-PD runs independently. LANs retain their
networkd-managed topology, MTU and IPv4 configuration.

## Security

**Delegated prefixes are globally routable.** With forwarding enabled and the
delegated `/64` networks advertised to the LANs, devices on those LANs can be
reachable from external networks unless a filtering policy suited to your
network is in place. Kavernis does not configure packet filtering for them in
this release (the firewall domain is future work), and it does not block an
apply for that reason: `plan` and `apply` print a notice instead. Decide what
may reach the delegated networks before you connect them to the WAN, for example
with an `nftables` `forward` chain that you manage yourself. The absence of NAT
is how IPv6 normally works and is not itself the issue; the absence of a policy
is.

The management services of the appliance are unaffected by this feature, but
the same reasoning applies to anything listening on the delegated addresses.

## Setup

Install Debian's `dhcpcd-base` package. Install `radvd` if any LAN will
send Router Advertisements. The appliance needs persistent
`net.ipv6.conf.all.forwarding=1` (for example via `sysctl.d`).
Kavernis checks this global prerequisite because enabling it affects
forwarding outside the configured interfaces. Apply your existing IPv6
forwarding policy before connecting LANs to the WAN.

### Competing services

Kavernis runs its own dedicated units and never shares a WAN with another
DHCPv6 client or a LAN with another RA emitter. The preflight therefore refuses
an apply while any of these could compete, and says which:

| What | Refused when |
| --- | --- |
| `dhcpcd.service`, `dhcpcd@*.service`, `wide-dhcpv6-client.service` | running (`active`, `activating`, `reloading`, `deactivating`) **or** `enabled`, `enabled-runtime`, `linked` or `linked-runtime`, so a service that is stopped now but starts at the next boot is caught |
| `radvd.service` | the same, and only if a LAN advertises |
| a `dhcpcd` process, or a `radvd` process if a LAN advertises | it runs in this network namespace outside the dedicated units' cgroups (started by hand, by `ifupdown`, ...). A process in another network namespace, such as a container, cannot compete on these interfaces and is ignored |
| the `radvd` user | missing, when a LAN advertises |

`disabled`, `masked`, `static` and `indirect` units cannot start by themselves
and are accepted. Kavernis does not stop, disable or mask a service it does not
own. Run `systemctl disable --now radvd.service` (or `systemctl mask ...`),
stop any hand-started daemon, then apply again. Debian's `radvd` package enables
its service on installation.

The dedicated units are `kavernis-dhcpv6-pd.service` (dhcpcd, retried forever: a WAN that appears late is picked up),
`kavernis-dhcpv6-pd-reconciler.service` and `kavernis-dhcpv6-pd-ra.service`.
Their configuration lives in `/etc/systemd/kavernis-pd/` and `/etc/systemd/system/`.
Unit drop-ins for them, a symbolic link, a hard link, a file owned by another
user, or a group- or world-writable file or directory are refused.

Each example includes complete device and interface YAML.

- [Single /64 to one VLAN](../configs/examples/pd-single-64/network) uses a
  Bbox-style request with DUID-LL, IAID 0, SLA ID 0 and a router address
  derived from its LAN link-local IID. Adapt the kernel names and VLAN tag.
- [Multiple IA_PD associations across three VLANs](../configs/examples/pd-multiple/network)
  requests a `/56` for Users and IoT and a separate `/60` for Servers.
  An ISP can grant a subset of the requested associations. For a provider
  with one large delegation, place all three LANs under one association with
  distinct SLA IDs.

## Configuration

Set the upstream IPv6 mode to `dhcp6` and supply a nonempty `delegations`
list. `prefix_only: true` (the PD default) sends IA_PD without IA_NA.
`prefix_only: false` adds IA_NA with IAID 0 for WAN address acquisition.
The protocol has separate IAID namespaces for IA_NA and IA_PD. The WAN
uses link-local DHCPv6 and can receive its IPv6 default and on-link routes
from upstream Router Advertisements.

Set downstream IPv6 mode to `delegated`. Static `addresses` remain optional
and can supply a ULA on the same LAN. Set `router_advertisements: true`
on LANs where clients should learn a router and SLAAC prefixes. The
upstream `subnets[].interface` reference is the sole assignment authority.
Each delegated logical interface must appear exactly once. RA defaults off.
Use [the RA policy](ipv6-router-advertisements.md) to add static prefixes,
DNS, or a deliberate default-router policy on the same LAN.

| Field | Meaning |
| --- | --- |
| `duid.type` | `auto` and `uuid` use a DUID-UUID derived from the appliance's stable machine ID. `ll` uses the physical WAN Ethernet MAC. `llt` uses the WAN MAC and a persisted first-use timestamp. `raw` takes the explicit DUID in `value`, such as `"00:03:00:01:aa:bb:cc:dd:ee:ff"`. |
| `iaid` | Unsigned 32-bit association ID. Within IA_PD it must be unique. At most one association can omit its ID. Kavernis then uses the first four bytes of SHA-256 of the UTF-8 logical WAN ID, interpreted as big-endian. A collision requires an explicit IAID. |
| `requested_prefix_length` | Optional `/8` through `/64` hint. The server chooses the actual allocation. |
| `sla_id` | Unsigned 32-bit subnet selector unique within the association. It must fit between the received prefix and bit 64. A `/56` offers SLA IDs 0–255. A `/64` fits only ID 0 and one LAN. |
| `prefix_length` | Defaults to `64`. The current release accepts only on-link `/64` LANs. |
| `suffix` | Low 64 bits of the router's LAN address. Defaults to 1. Zero selects the low 64 bits of the usable downstream link-local address, matching dhcpcd's non-private SLAAC-derived behavior. |

When an IA_PD returns several valid prefixes, each receives the same
configured SLA mapping. Several prefixes can therefore appear on the
same LAN. If an actual prefix is too small to fit all mappings, Kavernis
rejects that prefix and reports the allocation error. Overlapping
delegated prefixes are rejected. Unaffected associations and disjoint
prefixes remain usable. A hint that cannot fit the requested mappings is
rejected at plan time. Self-delegation, multiple PD WANs and server-side
DHCPv6-PD are outside this implementation.

## DHCPv6 identity

dhcpcd 10.1.0 (Debian's `dhcpcd-base`) and what Kavernis relies on, checked in its
source and by running the 10.1.0 binary:

* An explicit `--duid=<hex>` is used as given and **overrides** a cached `duid`
  file, which it neither reads nor rewrites. Kavernis always passes the DUID
  explicitly, so the identity follows the configuration and never a stale cache.
  A value dhcpcd cannot parse is silently ignored in favor of the cache; Kavernis
  validates the format before starting the client and refuses to start otherwise.
* On start dhcpcd reuses its stored lease and, for a stored delegation, sends a
  Rebind for it **without checking which DUID obtained it**. Kavernis therefore
  records the DUID next to the leases (`kavernis-duid`) and removes the stored
  lease files whenever the DUID about to be used differs. A replaced WAN NIC under
  `ll` otherwise keeps rebinding a lease the server holds for another client.
  Only `*.lease6` files are removed.

| `duid.type` | Identity | Changes when |
| --- | --- | --- |
| `auto`, `uuid` | UUIDv5 of the machine ID | the machine ID changes (reinstall, image cloning); **not** when the NIC is replaced |
| `ll` | WAN Ethernet MAC | the WAN NIC or its MAC changes |
| `llt` | WAN MAC and the time it was first used, stored in `/var/lib/kavernis-pd/duid-llt-<mac>` for that hardware | the WAN NIC changes; the timestamp survives configuration changes, removal and rollback |
| `raw` | the value you configured | you edit it |

Changing `duid.type` or the raw value, or the WAN logical interface `id`, starts a
new lease scope. Operators that give one `/64` per client identity (the Bouygues
Bbox case that motivated this feature) may then hand out another prefix or refuse
until the previous binding expires. Keep the identity unchanged across upgrades,
and choose `raw` when it must also survive a NIC replacement or a reinstall.

## Runtime

Three units cooperate. dhcpcd owns DHCPv6 and the lease file; `noconfigure` keeps it
away from the kernel. The reconciler owns the addresses and the radvd
configuration. radvd advertises. Static prefixes, where configured, share this
instance with the delegated prefixes and retain their independent lifetimes.

The lifecycle hook learns the lease when dhcpcd confirms it (`BOUND6`, `RENEW6`,
`REBIND6`, `REBOOT6`) and anchors its lifetimes to the boot clock. The reconciler
daemon then keeps addresses and advertisements consistent with the lease, the
links, the DAD state and the routes. It wakes on rtnetlink events (links, IPv6
addresses and routes) and on the next deadline, with a thirty-second audit as a
safety net, and retries a transient failure with a bounded backoff. Every pass is
idempotent: with nothing to change it runs no command, rewrites nothing and sends
no signal.

| Event | What happens |
| --- | --- |
| lease acquired, renewed, rebound | lifetimes are refreshed in the kernel (`proto 196`, only when they changed); radvd is reloaded only if a deadline, a prefix or the default route changed |
| WAN carrier lost, dhcpcd stopped, restarted or killed | **nothing is withdrawn.** The server granted the lifetimes; the kernel and radvd keep counting them down and dhcpcd rebinds the stored lease. Kavernis never extends a lifetime |
| dhcpcd reports `EXPIRE6`, `STOP6` or `NOCARRIER` | advisory. dhcpcd emits `EXPIRE6` for a mere carrier loss while it keeps its lease file. The lease ends only when its validity ends, when dhcpcd **deletes its lease file**, or when a newer Reply replaces it |
| the server hands out another prefix | the old addresses are removed and the new ones installed. On every LAN that had the old prefix, radvd announces it with preferred and valid lifetime 0 for at most the lower of its remaining validity and two hours (RFC 7084 L-13), by reloading, never by restarting. LANs on other associations are not touched |
| one LAN link disappears and returns | its address is kept while the link is absent and installed again on the new link; no other LAN changes and nothing is deprecated if the prefix is the same |
| LAN carrier lost | nothing: an address does not need carrier, and radvd follows the link itself |
| LAN link-local address not ready | only when `suffix: 0` derives the address from it. The allocation completes by itself when it appears |
| duplicate address detection pending | the prefix is announced once DAD finishes, without waiting for a renewal |
| upstream IPv6 default route lost or restored | the default delegated RA policy reloads radvd and advertises a default only with a usable delegated prefix and a WAN default route (RFC 7084 G-4, G-5, L-4) |
| lease expires | the kernel removes the addresses at the granted time even if nothing runs; the reconciler then retires the state |
| radvd stopped or crashed | systemd restarts it; the reconciler daemon (and only it, never a dhcpcd hook, which would undo a deliberate stop) also restarts it if it stays down. Its configuration is regenerated with the time left, so an old countdown is never replayed. A reload is held back for two seconds after radvd starts: it installs its SIGHUP handler late and an early signal would kill it |
| a lease file dated in the future | not trusted: the clock went backwards and its age cannot be told, so it would otherwise look freshly granted. It is used once dhcpcd writes a Reply under a sane clock |
| runtime state lost or corrupt | the unreadable file is kept once as `state.json.corrupt`, the state is rebuilt, and a lease dhcpcd wrote during this boot is adopted. Addresses carrying our protocol that match are adopted; others are listed in `status`, never deleted |

A stop retires nothing, so changing the configuration restarts the services
without renumbering. Removing the configuration for good withdraws the delegated
addresses first (through the installed script), then deletes the files. Radvd
shutting down sends its last advertisements once, for every LAN it served; that
is why Kavernis never restarts it for a change that concerns one interface.

Reconciliation is serialized by one inter-process lock under `/run/kavernis-pd`
(hook, reconciler and radvd's `ExecStartPre` all take it), so a read-modify-write
of the runtime state cannot lose an update. Nothing waits for a unit job while
holding it (`systemctl --no-block` and `kill`), so no deadlock is possible. The
wait is bounded (thirty seconds).

### Router advertisement parameters

* `MinRtrAdvInterval 200` and `MaxRtrAdvInterval 600`: the RFC 4861 defaults.
  radvd announces immediately on every interface each time it rereads its
  configuration (checked in radvd 2.20: the reload sets every interface up again
  and kicks off advertisements), so a short interval would only add noise.
  Router Solicitations are answered at once.
* `AdvDefaultLifetime 1800` (three times the maximum interval, RFC 4861) while the
  LAN has a usable prefix and the WAN has an upstream default route; `0` otherwise.
* `AdvOnLink on` and `AdvAutonomous on` (RFC 7084 L-6), `DecrementLifetimes on` and
  `DeprecatePrefix on`. radvd stops advertising a decrementing prefix when its
  preferred lifetime reaches zero, which is what its address in the kernel does.
* No RDNSS or DNSSL. Kavernis has no DNS domain yet, there is no field in the
  YAML for DNS servers, and advertising an address it does not know would be
  invented. Clients of the delegated LANs therefore learn no IPv6 resolver from
  Kavernis; a dual-stack client keeps its IPv4 resolver. This is a scope decision,
  not an omission: RDNSS belongs with the future DNS domain.

radvd runs as the unprivileged `radvd` user after opening its socket, rereads
`radvd.conf` as that user (so the file is world readable and holds only prefixes),
and receives its reload through `systemctl kill`.

### Protocol handling

The Reply dhcpcd stored is parsed strictly, with the narrowest possible blast
radius. A message that cannot be framed is unusable and keeps the previous lease.
Anything narrower is dropped on its own and reported, never silently:

* a prefix whose preferred lifetime exceeds its valid lifetime, an unusable prefix
  (multicast, link-local, unspecified) or one with a non-success status is
  discarded (RFC 8415 section 21.22); the other prefixes and associations of the
  reply stay in service;
* an association with a malformed option, or repeated, is dropped alone;
* **Prefix Exclude** (RFC 6603) is supported: the excluded subnet is decoded and a
  LAN whose `/64` falls inside it is not configured (and reported) while the other
  LANs are. A malformed Prefix Exclude drops that prefix, because what it excludes
  cannot be known.

## Status

```bash
sudo kavernis status network
```

Status reads systemd and the kernel and sets them against the policy; a recorded
marker is not proof. For every IA_PD it shows the leased prefixes with their
remaining lifetimes, the downstream networks, and each issue prefixed with
`waiting:` (transient, retried), `error:` or `protocol:`. States:

| State | Meaning |
| --- | --- |
| `bound` | every expected downstream network has its address, is out of DAD, has its connected route and, on an advertising LAN, is in the configuration radvd has loaded |
| `advertisement pending` | the addresses are fine; a prefix is not yet in the loaded radvd configuration |
| `partially delegated` | some downstream networks are operational |
| `converging` | waiting for a link, a link-local address or DAD |
| `allocation error` | a prefix is unusable (overlap, too small, excluded, owned by another agent) |
| `server declined delegation` | the Reply carried a failure status for the association |
| `awaiting prefix`, `expired` | no valid lease |
| `degraded` | otherwise fine, but the reconciler or radvd is not running |
| `service unavailable` | no lease and the client is not running |

A stopped dhcpcd with a valid lease keeps its state and adds a note. The report
separates what it **verified** (unit states, kernel addresses, DAD, lifetimes,
connected routes, and that radvd has read the last configuration written for it)
from what it **presumes** (that the advertisements really leave on the LAN, and
that the server still honors the lease). Only root can read the runtime state.

## Files and their lifecycle

| Path | Purpose | Lifecycle |
| --- | --- | --- |
| `/etc/systemd/kavernis-pd/{dhcpcd.conf,policy.json,event}` | configuration, typed policy, the lifecycle script (`0755`) | installed by apply, owned by root, never group or world writable; replaced atomically; removed with the configuration |
| `/etc/systemd/system/kavernis-dhcpv6-pd*.service` | the three units | the same |
| `/run/kavernis-pd/` | `state.json`, `radvd.conf`, the lock | volatile; the state is withdrawn with the configuration |
| `/var/lib/kavernis-pd/leases-<scope>/` | dhcpcd's lease files and `kavernis-duid`, bound to `/var/lib/dhcpcd` | kept across a stop, a restart, a reboot and a configuration change that keeps the identity, so a rollback or a failed apply can rebind; removed after a successful apply once no applied configuration refers to it, and only when its name and every file in it prove it is dhcpcd lease data |
| `/var/lib/kavernis-pd/duid-llt-<mac>` | DUID-LLT timestamp | kept: it is the identity of that hardware |

Files that are not Kavernis's are never replaced or deleted.

## Service hardening

The three units run with `NoNewPrivileges`, `ProtectSystem=strict` (writable only
where listed), `ProtectHome`, `PrivateTmp`, `ProtectKernelModules`, `ProtectKernelLogs`,
`ProtectControlGroups`, `ProtectClock`, `ProtectHostname`, `RestrictNamespaces`,
`RestrictRealtime`, `RestrictSUIDSGID`, `LockPersonality`, `SystemCallArchitectures=native`,
a `RestrictAddressFamilies` allow list and a `CapabilityBoundingSet` chosen per unit
from what each program uses (read in the dhcpcd 10.1.0 and radvd 2.20 sources):

* dhcpcd: `CAP_NET_RAW` and `CAP_NET_BIND_SERVICE` (ICMPv6 and UDP 546),
  `CAP_SETUID`, `CAP_SETGID` and `CAP_SYS_CHROOT` (its own privilege separation, which
  also sets `no_new_privs`), `CAP_NET_ADMIN` for the hook's addresses, and
  `CAP_CHOWN`, `CAP_FOWNER`, `CAP_DAC_OVERRIDE` for files in its chroot. No packet
  sockets (`AF_PACKET` is IPv4-only in dhcpcd and the client runs `ipv6only`).
* reconciler: `CAP_NET_ADMIN` only.
* radvd: `-u radvd`; `CAP_NET_RAW`, `CAP_NET_ADMIN`, `CAP_SETUID`, `CAP_SETGID`.

`systemd-analyze security` (systemd 255, offline) scores these units 4.8, 3.6 and
4.1, against 9.4 for the previous ones. `ProtectKernelTunables` is deliberately not
set on dhcpcd, and no system call filter is applied: not enough is known about
every sysctl dhcpcd may touch on Debian to take the risk blindly. The units were
checked with `systemd-analyze verify`; **they have not yet been run under systemd
with a real ISP**, see [Debian 13 integration testing](debian13-integration-testing.md).

## Debian component comparison and ownership

Debian's `dhcpcd-base` is the 10.1.0 package series. Its client supports
IA_NA and IA_PD, explicit IAIDs, prefix-length hints, multiple IA_PD
requests and multiple IAPREFIX options within an association. Its native
allocations support multiple interfaces per IA_PD with fixed SLA IDs and
numeric suffixes. A suffix of zero selects its SLAAC address generator.
dhcpcd can also add covering reject routes for unallocated space. Its
built-in DUID modes include LL, LLT, UUID and raw hex. Kavernis supplies an
explicit native DUID for all policies so policy changes have predictable
identity semantics.
[Debian dhcpcd.conf](https://manpages.debian.org/trixie/dhcpcd-base/dhcpcd.conf.5.en.html) ·
[Debian dhcpcd](https://manpages.debian.org/trixie/dhcpcd-base/dhcpcd.8.en.html) ·
[Debian package](https://packages.debian.org/trixie/dhcpcd-base)

Systemd-networkd 257 can also do native DHCPv6-PD, including a prefix hint,
prefix-only solicitation, subnet IDs and RA distribution. Its
`DHCPPrefixDelegation=` consumes leases operated by networkd and has
no documented import path for dhcpcd leases. The networkd client
configuration exposes one `IAID=` per link, so independent named IA_PD
requests are handled by dhcpcd here.
[Debian systemd.network](https://manpages.debian.org/trixie/systemd/systemd.network.5.en.html)

| Function | Owner |
| --- | --- |
| Devices, VLANs, bridges, MTU, IPv4, IPv6 link-local | networkd |
| WAN RA reception and RA-based default route | networkd with `IPv6AcceptRA=yes` and RA-triggered DHCPv6 and autonomous addresses disabled |
| WAN DHCPv6 requests, renewal, rebinding and lease persistence | Kavernis-scoped dhcpcd, restricted to the WAN, with `ipv6only`, `noipv6rs`, `noup` and `noconfigure` |
| Checked delegated addresses and optional IA_NA address | the reconciler (`proto 196`). Linux manages connected routes and address expiry |
| LAN RA emission | Kavernis-scoped radvd on the selected LANs only |

Networkd uses `DHCP=ipv4` or `DHCP=no` on PD links, with its own prefix delegation
and RA emission disabled, and keeps foreign addresses (`KeepConfiguration=yes`).
dhcpcd watches only the WAN; LAN links are followed through netlink.

## Administration

```bash
kavernis plan network
sudo kavernis apply network --confirm
sudo kavernis status network
sudo kavernis rollback network <revision> --confirm
```

The plan shows requested configuration and ownership. Switching identity,
associations, RA or allocation can interrupt traffic or cause renumbering.
Activation requires acknowledgement and verifies the native client has
started without waiting for the ISP. Configuration or boot service failures
are apply errors. A successful configuration with a silent ISP appears as
awaiting prefix.

Lease and address turnover stays in native runtime state. No renewal updates
desired YAML, Git history or SQLite applied receipts. A rollback restores the
requested delegation policy and reacquires whatever prefixes the server grants
under that policy. It cannot restore an ISP's previous lease. A Kavernis update
that changes the generated units or script (not the YAML) shows as
`reconciliation pending` and is applied like any other change.

No commercial ISP interoperability is implied by the examples or the
controlled DHCPv6 responder. In particular, relay policies, delegated
length, IAID acceptance and identity restrictions can differ between ISPs.
Only the on-link `/64` mapping and RA behavior described here are supported.
Unallocated space in a larger delegation has no generated aggregate reject
route. Apply any policy for unused portions through existing route or
firewall configuration.
