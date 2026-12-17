# Network application safety

## Platform contract

Kavernis OS supports Debian 13 (Trixie), its systemd 257 package family and the
Debian-maintained kernel. `SystemdNetworkdBackend` is the single production
network backend. Its small backend boundary keeps the domain, transition plan,
Git history and SQLite receipts independent of command syntax; it is not a
multi-distribution compatibility layer. Kavernis owns appliance networking, but
never uses that authority to delete an unowned kernel interface.

## One transaction across networkd and the services

The networkd backend owns links and addressing. The DHCPv6-PD service backend
owns dhcpcd, the reconciler and radvd, which run on those links. Core orders
their steps (`core/network_activation.py`); neither backend knows the other.

```text
prepare   read-only: packages, forwarding, competing services, unit syntax,
          ownership and permissions of every owned file   → nothing changed yet
quiesce   pause producers when their artifacts or topology change. Keep a
          compatible radvd running for reload across nonstructural changes.
          Offer final static withdrawal before retiring the last RA policy.
networkd  install, reload, bounded verification of the static runtime
withdraw  only for a configuration being removed: its addresses and runtime
          state, through the installed script, once networkd is verified
install   service artifacts, then start or reload and verify required services
record    one SQLite transaction: revision, hashes and the exact bytes
cleanup   lease directories no applied configuration refers to (best effort)
```

A failure before the record is durable restores networkd first, because it owns
the links, then stops what the failed attempt started, puts the previous service
artifacts back and starts the previous services. Each step's failure is added to
the error and none is hidden. A durable or uncertain record is never reverted
(`COMMITTED` and `COMMIT_ATTEMPTED` skip recovery). A structural topology change
that can recreate the links also restarts the services.

Stopping a service does not retire its work: the lease, the delegated addresses
and radvd's countdown outlive a stop, a crash and a restart. Only removing the
configuration withdraws its addresses, through the installed script, after
networkd is verified and before the files are deleted. A networkd failure
therefore never leaves a delegation withdrawn for nothing; if the withdrawal
itself fails the apply is refused and the previous services come back. Recovery
from a first apply, which has nothing to go back to, withdraws whatever the
failed attempt installed. `plan` and `apply` require `--confirm` for any change of the service
artifacts, and both state that delegated prefixes can make LAN devices reachable
from external networks.

Static RA changes are covered by the same acknowledgement and rollback rules.
The radvd configuration is checked with the native parser before service
activation. An active link with its required static properties can be verified
locally, with radvd active and the validated configuration supplied. Client
state and wire receipt require an observation on the LAN. If application fails
after a withdrawal or reload, restored configuration can only influence future
advertisements. See [IPv6 Router Advertisements](ipv6-router-advertisements.md).

Recovery reinstalls the bytes captured from the host before mutation. It does
not regenerate them, so a Kavernis update between two operations cannot change
what a failed operation restores. See
[the applied baseline](network-architecture.md#the-applied-baseline).

## Success means verified static activation

The network-domain lock covers planning, preflight, native mutation, runtime
verification, recovery and operation-outcome recording. `plan` stays side-effect
free and does not promise that a live transition is supported.

Apply and rollback now follow these boundaries:

1. Load/validate YAML, resolve the v2 topology, generate/validate native syntax.
2. Preflight SQLite and take the last successfully applied model from its
   immutable Git revision and the exact artifact bytes recorded with it. No
   generator re-renders the baseline. Missing or incompatible history fails
   safely. SQLite holds the applied record and its artifact bytes, not a
   duplicate desired topology.
3. Classify transitions by device ID/settings/dependencies; check observed Linux
   topology before assuming a managed structural change is safe. Physical kernel
   devices are never deleted or recreated. Require risk acknowledgement before
   any potentially disruptive change.
4. Snapshot desired state, install changed managed artifacts and fsync. Perform
   teardown detaches, delete retired or replaced links and wait until both Linux
   and networkd report their disappearance. Immediately before each of those
   commands, re-read the named link and require the identity bound at planning
   (see [Link identity before destructive operations](#link-identity-before-destructive-operations)).
   Recheck that each planned creation name is free, by name and in one full
   link dump whose interface indices become the pre-reload baseline. Issue one
   `networkctl reload`. Networkd creates target bridges, requests VLANs on
   their configured parents, and attaches members through `Bridge=`. Bind each
   created link to its interface index; a link carrying a planned name with
   another kind, parent, VLAN ID or a pre-reload index fails the transaction.
   For a port becoming standalone on a retained bridge, check its identity and
   master after reload. If it still belongs to its former bridge, detach it
   explicitly. An unexpected master fails the transaction.
5. Inspect actual Linux/networkd state with bounded polling. Only after the
   required checks pass, record success and artifact hashes in SQLite.

On systemd 257, reload scans all network definitions. Bridges are independent
netdevs. VLAN creation is requested while configuring the parent that lists
`VLAN=`, and changing a live VLAN's tag requires replacement. Removing a
definition leaves the kernel device in place. A parent or bridge member can be
reconfigured even when its own file is unchanged if its referenced netdev
changed. Kavernis preserves unchanged files with the correct mode so networkd
can reuse their loaded objects. Concurrent external changes to networkd files
can also take effect at reload. [v257 networkctl manual](https://github.com/systemd/systemd/blob/v257/man/networkctl.xml#L369-L386) · [v257 network reload implementation](https://github.com/systemd/systemd/blob/v257/src/network/networkd-network.c#L570-L622)

`NetworkRuntimeInspector` returns immutable typed snapshots. The Linux adapter
uses `ip -j -d link show`, `ip -j address show`, IPv4/IPv6 main-table route JSON,
and `networkctl --json=short status --all`. JSON fields follow the systemd 257
baseline; unavailable tools, unsupported output or permission errors fail
explicitly. No localized human-readable CLI output is parsed. The field formats
were checked against upstream [systemd JSON construction](https://github.com/systemd/systemd/blob/v257/src/network/networkd-json.c)
and [iproute2 link output](https://github.com/iproute2/iproute2/blob/main/lib/utils.c).

| Required property | Verification |
| --- | --- |
| Physical devices | Present; not a VLAN/bridge substituted for an adopted device |
| VLANs | Present, VLAN kind, tag, local parent |
| Bridges | Present, bridge kind, STP setting; each expected member attached; no other link attached as a port |
| Managed device association | Exact generated `.network` path selected by networkd; no unverified network-file drop-ins |
| Setup state | `configured` for static-only devices; `configured` or `configuring` for devices delegating dynamic addressing |
| Static addresses | Every expected IPv4/IPv6 address and prefix has static networkd provenance and passed readiness checks |
| Explicit MTU | Each declared numeric target matches Linux's link MTU |
| Static routes | Canonical destination, gateway or direct route, output device and onlink flag; main table, static protocol, unicast |
| Retired static configuration | Addresses and complete route identities in the previous model but absent from the candidate must disappear |
| Retired managed virtual devices | A previous VLAN or bridge absent from target intent must no longer exist |

Additional kernel, link-local, dynamic and unrelated routes/addresses are allowed.
Generated files use `KeepConfiguration=yes` to preserve foreign addresses and
routes during in-place reconfiguration. Recreating a virtual device discards
the runtime configuration attached to the old kernel link. Route destination alone is never used as ownership. Route protocol alone also
cannot prove exclusive ownership; if an independently configured route exactly
matches a retired managed route, apply conservatively fails instead of deleting
it. The same ambiguity exists for an identical static address independently
maintained by another agent. Kernel addresses flagged dynamic are excluded from
retired-static checks, so reacquisition of the same address does not itself fail
a static-to-dynamic transition. This flag does not identify a DHCP server or
prove SLAAC acquisition. Use exclusive management of declared static values.

DHCPv4/DHCPv6 lease acquisition, SLAAC address acquisition, DNS availability,
carrier, gateway reachability and management connectivity are **not verified**.
A dynamic device can remain `configuring` with no lease/address while activation
passes, provided the selected network file and required static properties match.
This does not certify every DHCP policy option inside networkd or prove that a
server answered. The CLI makes no dynamic-acquisition claim. Static requirements
still have to be installed; if lack of carrier prevents installation, apply times
out and reports the missing property rather than declaring success.

The default reload timeout and ordinary verification budget are 15 s.
Verification polls at 100 ms intervals and shares the remaining monotonic budget
across each inspection. When a managed STP bridge in networkd setup state
`configuring` or `configured` is observed without carrier and one of its
intended, attached ports is listening or learning, the default deadline allows
two observed forward delays in addition to the base budget. The allowance is
measured from verification start and is shared across bridges. Linux accepts
2–30 s per stage, giving a maximum default deadline of 75 s. An explicit
`verification_timeout` remains a hard limit. Recovery has its
own bounded reload and verification budget. Filesystem I/O and the entire
multi-store operation are not guaranteed to finish within those subprocess
budgets. `status` retains its existing artifact-drift semantics; it is not a
continuous runtime monitor.

## Acknowledge connectivity risk

```bash
kavernis plan network
sudo kavernis apply network --confirm
sudo kavernis rollback network 9f2ab31 --confirm
```

`plan network` shows the candidate and lists potentially disruptive changes on
standard error. `apply network` and `rollback network <revision>` require
`--confirm` if there are planned live device operations, changes to generated
networkd files compared with the last successful revision, or managed artifact
drift to repair. This covers initial activation, static addresses and routes,
DHCP and SLAAC, VLAN and bridge operations, and additions, changes or removals of MTU targets. Changes to unfamiliar native
settings also require acknowledgement. No-op plans and changes such as logical
interface display names or YAML comments can proceed without the option when
managed artifacts are in sync.

An unacknowledged disruptive operation exits with status 1 and reports the
affected resources on standard error. The refusal precedes history snapshots,
rollback YAML replacement, native mutation and outcome recording. Pass
`--confirm` explicitly in automation when the operator accepts the risk. The
option works without a terminal, input prompt or confirmation deadline.

Classification covers managed artifacts and planned topology. Kavernis cannot
identify which interface carries an administrator's connection or predict
changes in live reachability. Existing networkd reloads can also pick up
configuration changes outside Kavernis. Keep console access available when
applying a change that may drop a remote session.

Acknowledgement leaves configuration validation, ownership checks, runtime
verification and transactional recovery in effect. Technical failures can
trigger recovery within the apply transaction. A successful apply that
interrupts remote access remains applied until an administrator changes it or
requests a manual rollback. Manual rollback validates and reapplies a previous
desired revision under the same ownership and acknowledgement rules.

## Physical Ethernet activation

Changing or removing an explicit MAC, enabled state, autonegotiation,
forced speed, duplex or Wake-on-LAN setting requires `--confirm`. The plan
identifies dependent devices, logical interfaces and DHCPv6-PD where present.
`ActivationPolicy=always-down` changes the kernel administrative state during
networkd reconfiguration and keeps it down afterwards. `true` or omission
restores normal activation. Kavernis verifies the resulting administrative
flag independently of carrier. Disabling the management link can drop the
session immediately.

udev processes Ethernet settings from `.link`. A successful
`networkctl reload` activates `.network` policy and can leave the prior
`.link` generation active. Kavernis installs the exact new `.link` bytes
transactionally and reports deferred activation. It never resets an in-use
NIC or sends udev events to force convergence. Reboot or reinitialize the
specific NIC during maintenance and verify `status network`. If early boot
uses network configuration embedded in an initramfs, include the updated
policy there according to the host's initramfs setup.

A forced mode sets `autonegotiation: false` with both `speed` and `duplex`;
with either missing, the driver's current link state would decide the result.
Plan and apply warn when the driver's modes or Wake-on-LAN support cannot be
observed, or when a BASE-T speed of 1 Gb/s or more would be forced. A forced
mode that the peer or hardware rejects is only seen at the next initialization,
and Kavernis cannot revert that for a host reached through the same NIC; keep
console or out-of-band access for such a change.

When available, reported link modes and Wake-on-LAN capabilities are checked
before installation. Advertised mode support does not establish that forcing
that mode works. After activation, a selected policy with an observable
mismatch is reported as failed to converge. Speed and duplex verification
needs carrier. Driver, tooling and permission limits may leave properties
unobservable. Diagnose selection, udev logs, the driver and the peer rather
than assuming a fallback mode. Magic-packet configuration can be observed
on supported drivers. Actual wake from suspend or power-off requires testing
on the specific NIC, firmware and platform. [systemd.link 257](https://www.freedesktop.org/software/systemd/man/257/systemd.link.html)

Removing a property releases its explicit management. Effective MAC or
driver settings may remain live until reinitialization or longer according to
the driver and remaining system policy. Kavernis does not set a replacement
value, and the apply output names each released property. Status reports a
released policy as selected by udev until the next initialization event, and
afterwards an effective MAC that differs from the permanent address. Other
released values have no known default and cannot be reported as retained.

A transaction fails on Ethernet verification only for devices whose properties
or `.link` it changed. A divergence elsewhere, such as a Wake-on-LAN flag
changed by hand, is reported as a warning and remains in status. Foreign udev
rules are not parsed; their effect on a selected policy is what status reports.

### Replacing a NIC

The applied `.link` and `.network` name the hardware by udev path and permanent
MAC. A different NIC at the same kernel name never inherits them. While the
device still declares `mac_address`, `enabled` or `ethernet`, plan, apply and
rollback stop with the recorded and observed identities. To replace the NIC:

1. Remove `mac_address`, `enabled` and `ethernet` from the device and apply with
   `--confirm`. This needs no identity, so it works for replaced hardware and
   deletes only Kavernis-owned `.link` files.
2. Declare the settings again and apply with `--confirm`. This binds the new
   hardware. Reboot or reinitialize it as usual.

If the NIC is gone and nothing else is layered on it, remove the whole physical
declaration, with its logical interfaces, and apply with `--confirm`. A
declaration that still has VLANs or bridge ports is not retired: remove those
first, or restore the hardware. If the NIC is present, its declaration is kept.

An interruption between the removal of a superseded `.link` and the installation
of its successor leaves no Kavernis policy for that NIC rather than two. Status
reports the missing file as drift, and the next apply installs it.

The applied receipt records durable installation and verified networkd
activation. It can coexist with pending or unobservable Ethernet runtime
activation. A detected activation failure during the transaction leaves the
prior receipt in place. Recovery restores exact pre-transaction files.
Rollback restores the requested YAML and runs the normal pipeline.
An intervening udev event may leave its live settings in place, and carrier,
leases or remote connectivity may take additional time to return.

## Supported and rejected transitions

Implemented structural lifecycle operations cover initial VLAN/bridge creation,
VLAN tag or parent change, virtual-device rename, VLAN/bridge removal, bridge
member addition/removal, bridge STP changes, and a VLAN attached to a bridge.
Virtual-to-physical, physical-to-virtual, and all other device-kind changes are
rejected. A bridge membership-only change uses scoped member detach/attach and
does not recreate the bridge. The planner destroys dependants before dependencies
only when a bridge netdev itself must be recreated. Static address/route changes
and DHCPv4/DHCPv6/SLAAC intent retain their normal reload path. All supported
transitions still have to pass runtime topology, static L3 and explicit MTU
verification before success is recorded.

### Live MTU changes

Networkd reads `[Link] MTUBytes=` from each managed `.network` file on reload.
The same in-place operation applies to physical links, VLANs and bridges.
Topology changes still use the existing lifecycle plan. On an MTU or structural
transition, Kavernis can reconfigure a verified virtual link once within the
verification budget after its dependencies settle. This handles cases like a
bridge that still follows a member's MTU because the bridge's explicit target
previously equaled the automatically selected value. The runtime inspector
reads the link's MTU from iproute2 and reports both the expected and observed
values if convergence fails. A driver's reported range is checked during
physical-device planning. Kernel constraints can take effect only at
activation, for example when a VLAN's `mtu` exceeds its parent's actual MTU.
An explicit bridge MTU may differ from its member MTUs. Successful
application verifies the link value, and forwarded frames still have to fit
the outgoing member and the rest of the path.
[systemd.network 257](https://www.freedesktop.org/software/systemd/man/257/systemd.network.html) · [Linux bridge MTU handling](https://github.com/torvalds/linux/blob/v6.12/net/bridge/br_device.c)

Removing `mtu` drops the native directive and releases the numeric target.
Kavernis reloads the files and verifies the remaining requirements. The live
link may retain its previous MTU. Reinitialization or reboot can result in a
different MTU chosen by the kernel, driver, VLAN parent or bridge membership.
Plan, apply and rollback warn about this when they release a target, and
apply or rollback requires `--confirm`. Kavernis leaves the link in place
when removing only its MTU declaration.

Recovery reloads and verifies MTU targets that were explicit in the prior
applied revision. A failed operation that applied an MTU to a previously
unspecified device can leave the attempted value active, even after the
previous files and all their explicit requirements are restored.

### Bridge carrier and STP on Debian 13

For a retained bridge, Kavernis reloads the changed `.netdev`. Networkd 257
carries the bridge interface index into the updated definition and sends
`IFLA_BR_STP_STATE` to that index. Member changes use the affected ports'
`Bridge=` associations. Bridge renaming or retirement still requires the
planned teardown. [networkd netdev reload](https://github.com/systemd/systemd/blob/v257/src/network/netdev/netdev.c#L1040-L1105) · [networkd bridge update](https://github.com/systemd/systemd/blob/v257/src/network/netdev/bridge.c#L116-L159)

Linux counts forwarding ports when selecting bridge carrier. With kernel STP,
a freshly enabled port can spend the forward delay in listening and again in
learning, typically 15 s each. A retained forwarding port can keep the bridge
up while another port joins. Under the generated carrier policy, networkd
can drop static configuration on carrier loss while the setup state remains
`configured`. On regain it re-evaluates the link and requests static
configuration again on configuring/configured links.
IPv6 DAD can add time after carrier returns. [Linux bridge timers](https://docs.kernel.org/networking/bridge.html#bridge-netlink-attributes) · [Linux carrier selection](https://github.com/torvalds/linux/blob/v6.12/net/bridge/br_stp.c#L435-L479) · [networkd carrier handlers](https://github.com/systemd/systemd/blob/v257.13/src/network/networkd-link.c#L1631-L1710)

Version 257 supports `ConfigureWithoutCarrier=` and `IgnoreCarrierLoss=`.
The former permits initial configuration without carrier and implicitly enables
the latter unless overridden. The latter retains configuration across loss
and accepts a finite grace period. Neither supplies forwarding or completes
IPv6 DAD. The v257 manual describes dynamic configuration and DAD as potential
blockers to reaching `configured` without carrier. Kavernis keeps the existing
carrier and DAD policy and verifies kernel address readiness, networkd ownership,
setup state, and the static route. [systemd.network v257](https://github.com/systemd/systemd/blob/v257/man/systemd.network.xml#L1093-L1145)

Deleting a bridge detaches but never deletes its physical members. Changing a
VLAN parent or tag affects only that VLAN identity; unrelated managed VLANs are
not included in the transition plan. A `kavernis plan network` preview displays
the ordered operations. Before a first applied baseline exists, the preview is
declarative and physical adoption is checked during apply.

Rejected before native mutation: retiring a physical declaration whose NIC still
exists, retiring one that still carries VLANs or bridge ports, renaming or
recreating a physical device declaration; adopting a missing/enslaved/non-physical link; an unowned
virtual name collision; any applied-topology drift; or a transition whose device
identity cannot be established safely. Rollback uses the same checks **before
replacing live YAML**.

New virtual names already present in Linux, missing expected physical devices,
conflicting initial bridge membership, applied topology drift, managed artifacts
without an applied baseline, and unexpected `.netdev` artifacts are also rejected.
This is fail-closed detection, not a device reconciliation engine. Errors identify
the transition and require controlled maintenance; they do not suggest arbitrary
kernel cleanup. Rollback uses the same checks **before replacing live YAML**.

## Link identity before destructive operations

iproute2 addresses a link by name. A name alone is never treated as identity.
The transition plan binds every detach and delete to the link observed during
planning: its kind, for a VLAN its parent and VLAN ID, and its kernel interface
index. Immediately before `ip link set dev NAME nomaster` or
`ip link delete dev NAME`, the backend re-reads that one link and compares it.
The outcomes are distinct:

| Observation | Detach | Delete |
| --- | --- | --- |
| Identity matches, state as planned | Detach from the planned former bridge | Delete |
| Identity matches, port has no master | Already converged; no command is issued | not applicable |
| Link is missing | Refused: the link disappeared after planning | Refused: the link disappeared after planning |
| Other kind, VLAN parent, VLAN ID or interface index; parent in another namespace; name is only an alternative name of another link | Refused: not the planned device | Refused: not the planned device |
| Attached to a bridge other than the planned former one | Refused: unexpected master | not applicable |
| Has ports the plan does not itself detach from it, or links stacked on it | not applicable | Refused: the delete would affect other links |
| Planned identity is physical, or the plan carries no identity | Refused when no identity | Refused |

A refusal aborts the transaction before the command is issued and enters normal
recovery. Nothing is deleted or detached after a failed check, and a mismatch
is never reported as success. A missing link is refused rather than accepted
because the applied topology was just verified to contain it: its disappearance
means another actor is changing the network during the transaction.

The check and the command are two steps, and iproute2 resolves its `dev`
argument by name. The check therefore narrows the window in which another
privileged process can replace the link behind a name, but does not close it.
Interface-index comparison detects replacement between planning and the check;
it does not make a name-based delete atomic. A netlink `RTM_DELLINK` addressed
by interface index would bind the delete to the verified object. It was
evaluated and deferred: it needs either a new dependency or a hand-written
netlink encoder in the privileged path, and it could not be validated against
Debian 13 in the environment where this check was written. Kavernis instead
requires exclusive management of its declared devices (see
[Known limitations](#known-limitations)).

## Interruption and recovery

The backend's narrow `BaseException` boundary begins at persistent native
mutation and includes reload, structural lifecycle operations, verification and
state recording. On a catchable failure, including `KeyboardInterrupt` and
`SystemExit`, it restores the exact prior artifact bytes, removes the virtual
links proven to have been created by this transaction, and reloads the previous
configuration. It rewrites restored definitions for deleted netdevs and touched
bridge ports even when their bytes match, so networkd can recreate stacked
VLANs through their parents and restore port membership. It then checks that no
candidate link survived and verifies the prior static model. Cleanup failure is
reported separately but does not prevent the remaining safe reload and
verification attempt. The original cancellation is re-raised. Recovery failure
is attached to that exception and printed by the CLI; secondary
outcome-recording failures do not hide the cause.

### Transaction-owned links

A link the candidate asked networkd to create can block the previous identity.
A renamed VLAN, for example, holds the parent and VLAN ID that the previous
name needs, and Linux allows only one VLAN per parent and ID. Recovery
therefore removes such links before reloading the previous files, but only when
every one of these holds:

1. The candidate reload was attempted. Before it, networkd cannot have created
   a candidate, and recovery deletes nothing.
2. The name was free before the reload: by name, and in a full link dump taken
   immediately before the reload, including alternative names.
3. The link now observed under the name has the requested immutable identity:
   the name itself, the kind, and for a VLAN the parent and VLAN ID, with the
   parent in this network namespace.
4. Its interface index is not in that pre-reload dump. Linux does not change
   the index, kind, VLAN parent or VLAN ID of an existing link, so a link that
   already existed can never satisfy this, whatever its name is now.
5. If the backend bound the link after the reload, its interface index is
   unchanged. If the failure came before the link could be bound, a bridge
   must also carry the requested STP state.
6. Deleting it would not release ports other than its declared members and
   would not destroy links stacked on it.

Absence before the reload is only the opportunity to create a link; conditions
3 to 5 are what tie the observed kernel object to this transaction. A link that
fails any condition is left in place and named in the report with the reason.
A candidate that no longer exists is skipped. One link's failure does not stop
the attempt for the others, the reload or the verification.

What this cannot exclude: another privileged process that creates a link with
the same name, kind, parent and VLAN ID after the baseline dump and before the
backend first observes it is indistinguishable from networkd's own creation.
The kernel can also reuse an interface index after a counter wrap or an
explicit request. Cleanup, like every delete, is a check followed by a
name-based command.

### What recovery reports

File restoration, cleanup, the recovery reload and runtime restoration are
reported as separate facts. `required static runtime restoration verified`
appears only when the previous files are restored, the reload succeeded, no
link with a candidate name remains and the previous model passed the same
runtime verification as a normal apply. A zero exit status from
`networkctl reload` is never the evidence. The other outcomes are:

| Report | Meaning |
| --- | --- |
| `removed links created by this transaction: …` | Those candidate links met every ownership condition and were deleted |
| `scoped virtual cleanup failed: …` | At least one candidate was left in place or could not be deleted; each reason follows |
| `recovery reload failed: …` | The previous files are restored on disk but networkd did not load them; runtime state is not verified |
| `links with candidate names remain after recovery: …` | A candidate name is still occupied, by a link left in place or one networkd created late |
| `runtime recovery incomplete` | The previous model verified, but a candidate link remains |
| `runtime recovery failed: …` | The previous model did not verify; the issues follow |
| `runtime restoration unverified` | No applied baseline matched the restored files, so nothing could be verified |

SQLite keeps the previous successful revision in every one of these cases.
Recovery does not touch physical links or links it cannot prove it created.
A link networkd creates asynchronously after the cleanup pass is detected and
reported, not deleted: the cleanup runs once. Even verified prior static
properties do not prove restored connectivity or dynamic leases.

Before native mutation, rollback interruption during YAML replacement/history
creation attempts restoration of the outgoing desired resource set. Once the
rollback revision has been created and native activation is attempted, rollback
YAML remains current and auditable even on failure. Messages identify this state;
there is no blanket “desired state unchanged” interruption message. Prior history
is never rewritten. Operation failures after successful state preflight are
recorded separately, with a nullable revision if no revision was yet identified.
Errors before a usable state store exists cannot reliably be persisted.

SIGKILL, default unhandled SIGTERM, power loss, kernel failure and repeated
interruption of cleanup cannot be recovered by this exception boundary. There is
no watchdog, remote-confirmation timer or crash-atomic network transaction.
Recovery does not guarantee preservation of an SSH session.

Apply structural changes from the appliance's local VM or physical console when
the affected device carries management traffic. If access is lost, use that
console and follow [Recovery troubleshooting](#recovery-troubleshooting). Do
not manually delete arbitrary interfaces to force convergence: Kavernis
deliberately fails closed when it cannot establish ownership.

## Recovery troubleshooting

Use this when an apply or rollback failed and its report does not end with
`required static runtime restoration verified`, in particular when it names
links that remain after recovery. Work from the local or out-of-band console:
the affected devices may carry your management session, and nothing below is
safe to script over a connection that depends on them.

**1. Read the failure report.** The CLI prints the failed phase and every
recovery fact listed under [What recovery reports](#what-recovery-reports). It
names each surviving link and why it was left in place. `kavernis status
network` shows the applied revision, which is still the last successful one,
and the recorded failure outcome.

**2. Inspect the runtime without changing it.** These commands only read:

```sh
ip -d link show
ip -d -j link show dev NAME
bridge link show
ip address show
ip route show table main
```

For each link in question note the interface index (the leading number), the
kind, for a VLAN its `link` parent and `id`, and its `master`. A parent shown
with `link-netnsid` lives in another network namespace.

**3. Correlate each link with the two configurations.** The previous
configuration is the applied revision; the candidate is the current
`/etc/kavernis/network/*.yaml`. `kavernis plan network` shows the difference
without side effects. For every surviving link decide which of these it is:

* the candidate's device, with exactly the candidate's name, kind, parent and
  VLAN ID;
* the previous configuration's device, which should exist;
* neither, or a link whose properties match neither declaration.

The report's reason matters here. `interface index … predates the reload` and
`interface index X instead of Y` both mean the link is not the kernel object
Kavernis created, even if every other property matches the candidate.

**4. Inspect networkd.**

```sh
networkctl list
networkctl status NAME
ls -l /run/systemd/network /etc/systemd/network
journalctl -u systemd-networkd -b --no-pager
```

`networkctl status` shows which `.network` file networkd selected for a link
and its setup state. After a completed file restoration the managed
`10-kavernis-*` files are the previous configuration's files again. A link
selected by no Kavernis file is not managed by the restored configuration. The
journal shows why networkd could not create a device, typically because the
name or the parent and VLAN ID pair is already in use.

**5. Decide whether restoration is incomplete.** It is incomplete if any
previous virtual device is missing, has another parent, VLAN ID or master, if a
previous static address or route is absent, or if a link with a candidate name
remains. `runtime recovery incomplete` means the previous model is back and
only an extra link remains. `runtime recovery failed` means the previous model
itself is not in place.

**6. Know what Kavernis will and will not do next.** Structural planning
rejects any drift between the applied topology and Linux. While a previous
device is missing or altered, a further `kavernis apply` **and**
`kavernis rollback network <revision>` are both rejected before any change,
with `Applied topology does not match Linux`. A surviving link that occupies a
name the next candidate wants to create is rejected as a name collision.
Neither command cleans up for you, and repeating them does not change the
runtime. If only an unrelated extra link remains and the applied topology is
intact, a rollback or a corrected apply that does not need that name can
proceed.

**7. Manual intervention.** It is required when a previous device cannot come
back because another link holds its name or its parent and VLAN ID, or when a
candidate link remains whose ownership Kavernis could not prove. There is no
command that is safe in general. Removing a link is a decision about one
specific kernel object, taken by an administrator who has established, from
steps 2 to 4, what created it and what depends on it:

* Never remove a link because its name appears in a report. Kavernis left it
  in place precisely because the name was not enough.
* Find the owner first. Another network manager, a container or virtualization
  runtime, or an administrator's own command may have created it, and removing
  it then breaks that owner or simply triggers its recreation. Resolve the
  conflict at its source.
* Deleting a bridge releases every port; deleting a device destroys every VLAN
  stacked on it. Check `master` and `link` references in step 2 before acting.
* Re-read the link immediately before acting and confirm the interface index
  is the one you investigated.
* Never remove a physical device, and never restart `systemd-networkd` or
  flush interfaces to force convergence.

Once the conflicting link has been dealt with by its owner or by that
deliberate decision, run `networkctl reload` so networkd retries the restored
definitions, confirm with steps 2 and 4 that the previous devices, memberships,
addresses and routes are back, and only then run `kavernis apply network` or
`kavernis rollback network <revision>`, adding `--confirm` if the changes require
acknowledgement. If the previous topology cannot be
re-established this way, keep console access and treat the appliance's network
as unmanaged until it has been rebuilt in a maintenance window.

## SQLite preflight and remaining windows

Preflight checks the exact schema version, required tables/columns, SQLite
`quick_check`, write-reservation availability (`BEGIN IMMEDIATE`, rolled back),
and the supported applied-state/latest-outcome reads. A new store is initialized
before native mutation. An existing database is not repaired or migrated by
preflight; unsupported schemas must be handled separately. The earlier store's
v1 metadata migration remains available through its existing read API, not as an
implicit part of apply preflight.

Preflight releases its SQLite transaction before touching Linux. It cannot
reserve future disk space or prevent later disk, permission, lock or database
failures. Failure during later recording checks the supported state reads to
distinguish a pre-commit failure from a signal delivered after durable success.
A known pre-commit failure triggers native recovery. A confirmed new success
record keeps the verified native configuration and reports that interruption
arrived after commit. If the commit outcome cannot be read, recovery is withheld
rather than knowingly risking a contradiction with committed metadata; the error
requires inspection of SQLite and Linux. A separate operation failure outcome is
attempted in each case. A SQLite transaction that fails before commit retains
the old successful revision. There is no atomic transaction spanning Git,
artifacts, Linux and SQLite: termination or an exception around the final commit
can leave its durable outcome uncertain, and recovery can itself fail. A commit
that has already become durable cannot be undone merely by catching a signal.
Inspect applied metadata, actual artifacts and Linux state after such an event.

External writers must honor the advisory network lock. Observations are several
bounded tool queries, not one atomic kernel snapshot, and unrelated agents can
change the network immediately after verification. A queued networkd operation
may also continue after its client times out. These remain operational limits.

## Known limitations

* **No confirmed-apply watchdog.** A change that verifies but cuts off the
  administrator is not reverted automatically. There is no remote-confirmation
  timer.
* **No power-loss atomicity.** YAML, Git, native files, Linux and SQLite are
  separate stores. SIGKILL, power loss or kernel failure during a transaction
  can leave them inconsistent, and nothing replays or undoes the transaction
  at boot.
* **Strict applied-topology drift rejection.** Any difference between the
  applied topology and Linux blocks every structural apply and rollback until
  it is resolved outside Kavernis. There is no reconciliation or adoption of
  drifted devices.
* **Other privileged network managers.** Every identity check is a userspace
  read followed by a name-based command. A process that ignores the advisory
  lock and changes links at the same moment can defeat a check after it has
  passed, or create a link that is indistinguishable from the one networkd was
  asked to create. Kavernis assumes exclusive management of its declared
  devices and names.
* **Cleanup needs proof.** A candidate link whose ownership cannot be
  established is never deleted, and a link created after the single cleanup
  pass is only reported. Recovery is then incomplete and needs the manual
  procedure above.

## Validation and integration boundaries

Unit tests cover JSON normalization, static requirements, dynamic pending state,
bounded waits, stale static values, topology transitions, applied-state ordering,
recovery failures, cancellations, lock lifetime, SQLite preflight and rollback
history. Link-identity and ownership tests run against an in-memory model of
the kernel link table and networkd (`tests/fake_network_host.py`), covering
accepted and refused detaches, deletes and recovery cleanups. Simulated
transaction tests are explicitly labelled; they are not proof of kernel or
networkd behavior.

The unit suite cannot start host network management. An autouse guard rejects
every subprocess except an explicit allowlist, rejects shell execution, and
names `ip`, `networkctl`, `systemctl` and related tools in its failure. The one
audited exception is the `script_sandbox` fixture in `tests/unit/conftest.py`,
used to test `scripts/run-network-vm-tests.sh` against fakes. It runs only the
scripts on its own list, with an environment consisting of a private `PATH`
and `FAKE_*` variables. That `PATH` holds a fixed list of benign utilities,
the test's fakes, and tripwires that fail the test if a network-management
command is called; any other program is simply not found. This confines
command lookup, not the process: it is not a kernel sandbox, so a companion
test fails if an audited script names a program by absolute path.

Run the kernel parser/topology smoke test in a disposable user/network namespace:

```sh
KAVERNIS_RUN_NETNS_TESTS=1 .venv/bin/pytest -q tests/integration/test_runtime_namespace.py -rs
```

It creates veth/VLAN/bridge objects only after entering a new namespace and refuses
direct host-namespace execution. Namespace teardown removes them. It tests actual
kernel observations, **not** networkd activation. Where unprivileged namespace
creation is not permitted, the test skips.

For full native activation, use a fresh disposable Debian VM with systemd 257+
and systemd-networkd running, no existing Kavernis artifacts, and no earlier
networkd files matching the test devices. Inside that VM only, designate it:

```sh
sudo touch /run/kavernis-disposable-networkd-test-vm
sudo env KAVERNIS_DISPOSABLE_NETWORKD_VM=1 .venv/bin/pytest -q tests/integration/test_networkd_vm.py -rs
```

Each test starts with its own veth pairs and temporary YAML/Git/SQLite paths.
Select cases with pytest node IDs or `-k`. The static update case checks that
an unacknowledged address change leaves the artifact, kernel address and
applied revision intact, then applies the same change with `--confirm` and
rolls it back. The
`stp-only` and `stp-and-membership` cases check that the bridge and VLAN
indices survive apply. The cold-start case exercises initial STP convergence.
VLAN replacement, bridge membership, removal and injected recovery failures
also run independently. The VLAN recovery cases deliberately delete the target
VLAN before a forced failure or replace it then force verification to fail.
The bridge recovery case forces a precommit failure after verifying the new
STP state and membership, then checks the original bridge index and receipt.
To distinguish carrier timing from a persistent configuration error, capture
timestamped link events and `bridge -j -d link show` during the transition.
Post-recovery observations describe the restored baseline.

### Observed native results

These are results of specific runs, not guarantees. They describe the tested
fixture topology on one platform and say nothing about hardware NICs, other
systemd versions or concurrent network managers.

On a disposable Debian 13 (Trixie) VM with systemd-networkd 257, the suite as
it stood before the ownership and identity hardening passed 13 of 13 cases:

| Group | Cases | Passed |
| --- | --- | --- |
| Normal lifecycle: static update and rollback; VLAN replacement, rename and rollback; bridge membership; in-place STP (two cases); cold-start STP; virtual removal and recreation | 7 | 7 |
| Structural recovery: after VLAN deletion; after VLAN recreation; bridge STP/membership precommit failure | 3 | 3 |
| Transactional recovery (`test_networkd_recovery_vm.py`): verification failure; SQLite precommit failure; post-commit interruption | 3 | 3 |

The link-identity checks, the transaction-owned cleanup and the eight cases
below were added afterwards. They are covered by unit tests against the
in-memory host model, and **have not yet been run on Debian 13**. Until a
campaign passes on the revision that contains them, the 13 results above are
evidence for the earlier behavior only.

| New case in `test_networkd_vm.py` | What it exercises |
| --- | --- |
| `test_vlan_rename_recovery_removes_the_new_link` | Failed rename to an unused name; the new link is removed, the old identity returns, and a retry and a rollback then succeed |
| `test_new_vlan_recovery_removes_the_created_link` | Failed creation of an additional VLAN |
| `test_recovery_preserves_a_foreign_link_holding_the_candidate_name` | A same-name, same-parent, same-ID link swapped in before recovery is preserved; recovery reports failure and the next apply is rejected for drift |
| `test_bridge_rename_recovery` | Failed bridge rename; the new bridge is removed without deleting its port |
| `test_bridge_removal_recovery` | Failed bridge retirement; the bridge, its address and its port return |
| `test_bridge_member_removal_recovery` | Failed removal of a port from a retained bridge |
| `test_member_moves_between_retained_bridges` | A port moves between two retained bridges and back by rollback, with all interface indices unchanged |
| `test_combined_vlan_stp_and_membership_recovery` | Failed combined VLAN ID, STP and membership change |

Recovery has separate real-networkd scenarios. Run them only on that same kind
of disposable VM:

```sh
sudo env KAVERNIS_DISPOSABLE_NETWORKD_VM=1 .venv/bin/pytest -q \
  tests/integration/test_networkd_recovery_vm.py -rs
```

Each case creates one uniquely named veth pair (`kv-rec-a`, `kv-rec-b`, or
`kv-rec-c`) and one matching, test-owned artifact in `/run/systemd/network`.
It uses temporary desired YAML, Git history, SQLite and lock paths. Setup refuses
existing names/artifacts; cleanup removes only those exact names and reloads
networkd. The marker, opt-in variable, root, VM detection and active
`systemd-networkd` gates all remain mandatory.

The recovery cases deliberately keep networkd real. They use only narrow
in-process seams after native mutation:

* Scenario A raises from the core runtime-verification callback after candidate
  artifacts have been installed and reloaded. It proves exact artifact-byte/hash
  restoration, a second real reload, restoration of the prior static address and
  per-device routes/setup state, unchanged successful SQLite revision, and a
  separately recorded failure outcome.
* Scenario B raises from SQLite's `_before_success_commit` hook. The hook first
  observes that the new static address is active, then fails before commit. It
  proves that native convergence alone does not advance applied state and that
  normal recovery restores the former artifacts and kernel state while recording
  failure separately.
* Scenario C raises `KeyboardInterrupt` from `_after_success_commit`, after the
  durable successful record. The interruption remains visible to the caller, but
  recovery is correctly not run: the new artifacts/address and successful SQLite
  revision remain, and no failure row is added.

These tests do not prove DHCP lease acquisition, external reachability,
crash/power-loss recovery, recovery from an indeterminate SQLite commit, or
behavior while another privileged process changes links concurrently.
