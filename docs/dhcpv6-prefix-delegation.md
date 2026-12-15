# DHCPv6 Prefix Delegation on Debian 13

Kavernis requests IPv6 prefixes on one physical Ethernet WAN and allocates
on-link `/64` networks to selected logical interfaces. The WAN can use
networkd for DHCPv4 while DHCPv6-PD runs independently. LANs retain their
networkd-managed topology, MTU and IPv4 configuration.

## Setup

Install Debian's `dhcpcd-base` package. Install `radvd` if any LAN will
send Router Advertisements. The appliance needs persistent
`net.ipv6.conf.all.forwarding=1` (for example via `sysctl.d`).
Kavernis checks this global prerequisite because enabling it affects
forwarding outside the configured interfaces. Apply your existing IPv6
forwarding policy before connecting LANs to the WAN.

Use the dedicated Kavernis services created by apply. Leave the generic
`dhcpcd.service`, `dhcpcd@.service` instances and `radvd.service` stopped
when they would compete. The backend refuses active generic system services.
Ensure there is no manually started DHCPv6 client on the WAN or RA emitter on
an advertising LAN. Debian's standard radvd service can be enabled by package
installation. Its configuration and state are administrator-owned.

Complete examples with `devices.yaml` and `interfaces.yaml`:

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
from upstream Router Advertisements. Prefix-only WAN connectivity does
not require a WAN global address.

Set downstream IPv6 mode to `delegated`. This declares dynamic ownership
without configuring static IPv6 addresses. Set `router_advertisements: true`
on LANs where clients should learn a router and SLAAC prefixes. The
upstream `subnets[].interface` reference is the sole assignment authority.
Each delegated logical interface must appear exactly once. RA defaults off.

| Field | Meaning |
| --- | --- |
| `duid.type` | `auto` and `uuid` use a DUID-UUID derived from the appliance's stable machine ID. `ll` uses the physical WAN Ethernet MAC. `llt` uses the WAN MAC and a persisted first-use timestamp. `raw` takes the explicit DUID in `value`, such as `"00:03:00:01:aa:bb:cc:dd:ee:ff"`. |
| `iaid` | Unsigned 32-bit association ID. Within IA_PD it must be unique. At most one association can omit its ID. Kavernis then uses the first four bytes of SHA-256 of the UTF-8 logical WAN ID, interpreted as big-endian. A collision requires an explicit IAID. |
| `requested_prefix_length` | Optional `/8` through `/64` hint. The server chooses the actual allocation. |
| `sla_id` | Unsigned 32-bit subnet selector unique within the association. It must fit between the received prefix and bit 64. A `/56` offers SLA IDs 0–255. A `/64` fits only ID 0 and one LAN. |
| `prefix_length` | Defaults to `64`. Other lengths are rejected. The platform does not yet allocate routed blocks to downstream routers. |
| `suffix` | Low 64 bits of the router's LAN address. Defaults to 1. Zero selects the low 64 bits of the usable downstream link-local address, matching dhcpcd's non-private SLAAC-derived behavior. |

DUID-UUID uses UUIDv5 with the standard OID namespace and the name
`kavernis-dhcpv6:<machine-id>`. Keep the machine ID stable and unique
between appliances. DUID-LL changes with WAN MAC changes. DUID-LLT has
the same MAC dependency and stores its timestamp in the dedicated native
lease directory. A raw DUID uses colon-separated hex, supports 3–130
octets, and must meet the size requirements of recognized DUID types.

When an IA_PD returns several valid prefixes, each receives the same
configured SLA mapping. Several prefixes can therefore appear on the
same LAN. If an actual prefix is too small to fit all mappings, Kavernis
rejects that prefix and reports the allocation error. Overlapping
delegated prefixes are rejected. Unaffected associations and disjoint
prefixes remain usable. A hint that cannot fit the requested mappings is
rejected at plan time. Prefix Exclude, self-delegation, multiple PD WANs,
and server-side DHCPv6-PD are outside this implementation.

## Debian component comparison and ownership

Debian's `dhcpcd-base` is the 10.1.0 package series. Its client supports
IA_NA and IA_PD, explicit IAIDs, prefix-length hints, multiple IA_PD
requests and multiple IAPREFIX options within an association. Its native
allocations support multiple interfaces per IA_PD with fixed SLA IDs and
numeric suffixes. A suffix of zero selects its SLAAC address generator.
dhcpcd can also add covering reject routes for unallocated space. Its
built-in DUID modes include LL, LLT, UUID and raw hex. Its cached DUID
takes precedence over the built-in type and UUID can fall back to LLT
when a machine UUID is unavailable. Kavernis supplies an explicit native
DUID for all policies so policy changes have predictable identity
semantics. The native client retains its leases in a private persistent
directory under `/var/lib/kavernis-pd/`.
[Debian dhcpcd.conf](https://manpages.debian.org/trixie/dhcpcd-base/dhcpcd.conf.5.en.html) ·
[Debian dhcpcd](https://manpages.debian.org/trixie/dhcpcd-base/dhcpcd.8.en.html) ·
[Debian package](https://packages.debian.org/trixie/dhcpcd-base)

Systemd-networkd 257 can also do native DHCPv6-PD, including a prefix hint,
prefix-only solicitation, subnet IDs and RA distribution. Its
`DHCPPrefixDelegation=` consumes leases operated by networkd and has
no documented import path for dhcpcd leases. Networkd's earlier
`DHCPv6PrefixDelegation=` name predates the generalized DHCPv4 6RD and DHCPv6
setting. Networkd 257 uses `DHCPPrefixDelegation=`. The networkd client
configuration exposes one `IAID=` per link, so independent named IA_PD
requests are handled by dhcpcd here.
[Debian systemd.network](https://manpages.debian.org/trixie/systemd/systemd.network.5.en.html)

| Function | Owner |
| --- | --- |
| Devices, VLANs, bridges, MTU, IPv4, IPv6 link-local | networkd |
| WAN RA reception and RA-based default route | networkd with `IPv6AcceptRA=yes` and RA-triggered DHCPv6 and autonomous addresses disabled |
| WAN DHCPv6 requests, renewal, rebinding and lease persistence | Kavernis-scoped dhcpcd with an explicit allowlist, `ipv6only`, `noipv6rs`, `noup` and `noconfigure` |
| Checked delegated addresses and optional IA_NA address | Kavernis's dhcpcd lease hook. Linux manages connected routes and address expiry. |
| LAN RA emission | Kavernis-scoped radvd on the selected LANs only |

Networkd uses `DHCP=ipv4` or `DHCP=no` on PD links, with its own
prefix delegation and RA emission disabled. The dhcpcd service uses its
private configuration, hooks, lease directory and control socket. Only the
WAN can start DHCPv6. It observes scoped LAN link events to reapply a
still-valid allocation when a LAN returns. The client supplies the
lease lifecycle events to the hook, which reads its saved DHCPv6 Reply.
Reading the serialized Reply preserves the IAID for each prefix on Trixie.
The client skips its built-in address and route configuration. This lets Kavernis check actual lengths and overlap before
installing any LAN addresses.

## Runtime and administration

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
are apply errors. Status reports the applied policy, observed IA_PD
prefixes, kernel-verified addresses, lifetimes and RA daemon state.
A successful configuration with a silent ISP appears as awaiting prefix.
Partial replies, invalid allocations, expiry and unavailable services are
reported separately.

Acquisition, renewal and rebind events update Linux and radvd without an
apply. Prefix lifetimes are measured against the boot clock, with the
remaining values passed to Linux and radvd. Replacement removes the old
router address and connected route. When a preferred allocation is
withdrawn, radvd sends its shutdown advertisements to deprecate the old
prefixes before publishing the replacement set. Retained prefixes can be
briefly deprecated during that transition. A LAN client applying RFC 4862 may retain
its prior address as deprecated for up to two hours. Avoid assuming a
renumbering is transparent to existing sessions. Expiry removes the
kernel address even when the DHCP server stops responding. The dedicated
service is enabled at boot and dhcpcd can rebind its persisted lease.
[Debian radvd.conf](https://manpages.debian.org/trixie/radvd/radvd.conf.5.en.html) ·
[RFC 8415](https://www.rfc-editor.org/rfc/rfc8415) ·
[RFC 4862](https://www.rfc-editor.org/rfc/rfc4862)

Lease and address turnover stays in native runtime state. No renewal
updates desired YAML, Git history or SQLite applied receipts. A rollback
restores the requested delegation policy and reacquires whatever prefixes
the server grants under that policy. It cannot restore an ISP's previous
lease.

No commercial ISP interoperability is implied by the examples or the
controlled DHCPv6 responder. In particular, relay policies, delegated
length, IAID acceptance and identity restrictions can differ between ISPs.
Only the on-link `/64` mapping and RA behavior described here are supported.
Unallocated space in a larger delegation has no generated aggregate reject
route. Apply any policy for unused portions through existing route or
firewall configuration.
