# IPv6 Router Advertisements on Debian 13

A static LAN can provide IPv6 SLAAC using radvd 2.20 and its Debian `radvd`
package. Its IPv6 addresses are configured by systemd-networkd 257. DHCPv6-PD
and dhcpcd are optional. A LAN with both a stable ULA and a delegated global
prefix uses the same radvd instance for both.

## Configure a LAN

In `/etc/kavernis/network/interfaces.yaml`, set `router_advertisements: true`
on the IPv6 settings of a logical interface. The operation requires
`kavernis apply network --confirm`.

```yaml
version: 2
interfaces:
  - id: users
    name: Users
    device: users-vlan
    ipv6:
      mode: static
      addresses: [2001:db8:10::1/64]
      router_advertisements: true
```

This advertises `2001:db8:10::/64` for SLAAC and on-link use with a router
lifetime of zero. Use a prefix assigned to your network in place of
`2001:db8::/32` documentation addresses. A ULA works the same way for an
isolated LAN.

For explicit policy, use the object form.

```yaml
ipv6:
  mode: static
  addresses: [fd12:3456:789a:10::1/64]
  router_advertisements:
    enabled: true
    prefixes:
      - prefix: fd12:3456:789a:10::/64
        on_link: true
        autonomous: true
        preferred_lifetime: 3600
        valid_lifetime: 7200
    router_lifetime: 0
    dns:
      servers: [fd12:3456:789a:10::53]
      search_domains: [lan.example]
```

| Field | Default and validation |
| --- | --- |
| `router_advertisements` | Omitted or `false` disables emission. Boolean `true` enables shorthand. The object form defaults `enabled` to `true`. With `enabled: false`, omit the other options. Only `static` and `delegated` IPv6 modes accept the field. |
| `prefixes` | Omit to derive each distinct static address network. Supply a list to select specific static networks and flags. Each listed prefix must exactly match a configured address network on that LAN, fall within global unicast `2000::/3` or ULA `fc00::/7`, and be unique and non-overlapping. Maximum 16 static prefixes per LAN. A static RA LAN must advertise at least one prefix. On a delegated LAN `prefixes: []` advertises only the delegation. |
| `on_link`, `autonomous` | Both default to `true`. Enable at least one. Autonomous advertisements require a `/64`. An explicit non-`/64` may be advertised on-link with `autonomous: false`. |
| `preferred_lifetime`, `valid_lifetime` | Static PIOs default to 3,600 and 7,200 seconds. Valid is 600 through 4,294,967,294 seconds. Preferred is zero through valid. Infinite static lifetimes are unsupported. Delegated lifetimes come from the lease. |
| `router_lifetime` | Omitted selects zero for a static-only LAN or the existing DHCPv6-PD policy on an advertising delegated LAN. Accepts zero, `auto`, or an explicit integer from 600 through 9,000 seconds. |
| `dns.servers` | Omit or leave empty for no RDNSS. Up to eight distinct unscoped unicast IPv6 addresses. Link-local servers are allowed and clients resolve them in the receiving link's zone. |
| `dns.search_domains` | Omit or leave empty for no DNSSL. Up to eight distinct ASCII DNS names, 253 characters per name and 480 bytes of combined DNS wire-format names. Use A-labels for internationalized names. Names are lowercased and a trailing root dot is removed. |

Advertisements use a 200–600 second periodic interval and can respond to
Router Solicitations. RDNSS and DNSSL lifetimes are 1,800 seconds, three times
the maximum interval. Supply a reachable resolver yourself. The DHCPv6
managed and other-configuration flags stay off.

Complete configurations are available for
[three static VLANs with distinct policies](../configs/examples/ra-static/network),
[PD alone](../configs/examples/pd-single-64/network), and
[mixed ULA and PD](../configs/examples/ra-mixed/network). A mixed LAN uses
`ipv6.mode: delegated` with its local static `addresses`; the WAN assigns
the same logical LAN in its usual `delegations[].subnets`. The two prefix
sources remain separate in the runtime and in `status network`.

## Default router and forwarding

- `0` advertises on-link/SLAAC information without offering this appliance as
  a default router. It works with global IPv6 forwarding disabled.
- `auto` offers a 1,800-second default only while an advertised prefix is
  usable and the kernel has an IPv6 unicast default route in the main table
  through a carrier-up interface outside the advertising LANs. A route entry
  gives local reachability evidence. Upstream packet delivery is not probed.
- An explicit positive lifetime is an operator decision. A usable advertised
  prefix and global forwarding are still required. This mode does not gate on
  a learned default route. Establish routing deliberately before using it.
- Omitted on a delegated LAN preserves DHCPv6-PD behavior: Kavernis advertises
  a default only with a usable delegated prefix and a suitable default route
  on the PD WAN. A usable static ULA can continue advertising when that default
  disappears or the lease expires.

`auto`, explicit positive lifetime and DHCPv6-PD require the administrator to
enable `net.ipv6.conf.all.forwarding=1` before application. Kavernis checks the
prerequisite and suppresses a positive lifetime if global forwarding is lost.
Networkd controls IPv6 RA reception separately from emission. On the PD WAN it
continues to accept upstream route advertisements with forwarding enabled.
Static RA leaves the host's forwarding settings alone. On Linux 6.12, global
IPv6 forwarding controls packet forwarding and also sets each interface's
host/router flag. The per-interface flag influences local behavior such as
default RA reception. It does not provide an interface firewall.

**Global addresses on a forwarding appliance can expose LAN hosts to
externally initiated IPv6 traffic.** Kavernis leaves the firewall policy to
the administrator. Allow the ICMPv6 traffic required for Neighbor Discovery
and apply a filtering policy appropriate to your network.

## Ownership and activation

Kavernis writes `IPv6SendRA=no` on managed advertising links so systemd-networkd
does not also advertise. The dedicated reconciler and radvd units retain their
existing names, `kavernis-dhcpv6-pd-reconciler.service` and
`kavernis-dhcpv6-pd-ra.service`. Static-only RA enables the reconciler directly
at boot. The client unit `kavernis-dhcpv6-pd.service` is installed only with
a delegation. The same worker composes the effective policy when links, static
addresses, routes, or leases change. dhcpcd can restart or fail while static
announcements continue.

On each advertising LAN the kernel must provide a working link-local address.
Static PIOs additionally require a configured address that passed DAD and its
connected route. Positive static lifetimes are renewed by periodic
advertisements. Delegated lifetimes count down from the lease deadlines; a
reload recalculates the remaining time. The existing PD timing and volatile
withdrawal journal are retained for compatibility. Shorter PD options and
persistent stale-prefix tracking across reboot are recommendations in RFC 9096.
An overlapping delegation is reported
and not installed alongside the configured static network.

Before applying, Kavernis checks unit ownership, stock and manually started
radvd processes in this network namespace, and native radvd syntax. If
`radvd.service` is active or enabled, disable it explicitly on the appliance
before using Kavernis RA. A competing networkd file or drop-in fails networkd
verification. RA senders on other hosts require separate LAN observation.
Kavernis neither stops foreign daemons nor suppresses their packets.

The network transaction owns the exact static policy, script and unit bytes.
The runtime lock under `/run/kavernis-pd/` serializes the worker, the optional
dhcpcd hook and radvd's startup configuration. The validated
`/run/kavernis-pd/radvd.conf` is atomically replaced and sent to radvd by SIGHUP
when possible. Changes that recreate links or replace the service implementation
can require a restart. No lease contents or live lifetimes enter Git or the
applied receipt. Status reports the desired change, the applied policy, and
whether the local service received a validated configuration. Capturing packets
on a LAN provides separate evidence of actual transmission and client receipt.

## Withdrawal and recovery

When an advertised static prefix is removed, Kavernis offers PIOs with preferred
and valid lifetime zero on the same live link. The deprecation record is kept
for at most the lower of its configured valid lifetime and two hours, within
the current boot. When the entire RA configuration is removed, Kavernis
attempts a final withdrawal on reachable links and stops radvd. A lost link,
reboot, or client that missed the update can retain the previously advertised
lifetimes. RFC 4862's two-hour rule can preserve an address after the zero-valid
PIO. Released DNS options expire according to their last advertised lifetime.

Apply refuses to record a required service activation failure. Transactional
recovery restores the previous owned native files and attempts to reactivate
them. Rollback restores the selected desired YAML revision and applies it as
a new revision. Packets and lifetimes already delivered to clients are outside
either operation's control.

Protocol and native references: [RFC 4861](https://www.rfc-editor.org/rfc/rfc4861.html),
[RFC 4862](https://www.rfc-editor.org/rfc/rfc4862.html),
[RFC 8106](https://www.rfc-editor.org/rfc/rfc8106.html),
[RFC 7084](https://www.rfc-editor.org/rfc/rfc7084.html),
[RFC 9096](https://www.rfc-editor.org/rfc/rfc9096.html),
[Debian Trixie radvd.conf(5)](https://manpages.debian.org/trixie/radvd/radvd.conf.5.en.html),
[systemd.network 257](https://www.freedesktop.org/software/systemd/man/257/systemd.network.html),
[Linux 6.12 IPv6 sysctls](https://docs.kernel.org/6.12/networking/ip-sysctl.html).
