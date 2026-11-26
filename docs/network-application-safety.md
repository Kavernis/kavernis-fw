# Network application safety

## Platform contract

Kavernis OS supports Debian 13 (Trixie), its systemd 257 package family and the
Debian-maintained kernel. `SystemdNetworkdBackend` is the single production
network backend. Its small backend boundary keeps the domain, transition plan,
Git history and SQLite receipts independent of command syntax; it is not a
multi-distribution compatibility layer. Kavernis owns appliance networking, but
never uses that authority to delete an unowned kernel interface.

## Success means verified static activation

The network-domain lock covers planning, preflight, native mutation, runtime
verification, recovery and operation-outcome recording. `plan` stays side-effect
free and does not promise that a live transition is supported.

Apply and rollback now follow these boundaries:

1. Load/validate YAML, resolve the v2 topology, generate/validate native syntax.
2. Preflight SQLite, reconstruct the last successfully applied model from its
   immutable Git revision, and reproduce its recorded artifact hashes. Missing,
   incompatible or unreproducible history fails safely. SQLite holds metadata,
   not a duplicate desired topology.
3. Classify transitions by device ID/settings/dependencies; check observed Linux
   topology before assuming a managed structural change is safe. Physical kernel
   devices are never deleted or recreated.
4. Snapshot desired state, install changed managed artifacts and fsync. Perform
   teardown detaches, delete retired or replaced links and wait until both Linux
   and networkd report their disappearance. Recheck that each planned creation
   name is free. Issue one `networkctl reload`. Networkd creates target bridges,
   requests VLANs on their configured parents, and attaches members through
   `Bridge=`. For a port becoming standalone on a retained bridge, check its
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
| Bridges | Present, bridge kind, STP setting; each expected member attached |
| Managed device association | Exact generated `.network` path selected by networkd; no unverified network-file drop-ins |
| Setup state | `configured` for static-only devices; `configured` or `configuring` for devices delegating dynamic addressing |
| Static addresses | Expected IPv4/IPv6 address and prefix present; tentative or DAD-failed addresses do not count |
| Static routes | Canonical destination, gateway or direct route, output device and onlink flag; main table, static protocol, unicast |
| Retired static configuration | Addresses and complete route identities in the previous model but absent from the candidate must disappear |
| Retired managed virtual devices | A previous VLAN or bridge absent from target intent must no longer exist |

Additional kernel, link-local, dynamic and unrelated routes/addresses are allowed.
Route destination alone is never used as ownership. Route protocol alone also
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
across each inspection. When a managed STP bridge is observed configuring
without carrier and one of its intended, attached ports is listening or learning,
the default deadline allows two observed forward delays in addition to the base
budget. The allowance is measured from verification start and is shared across
bridges. Linux accepts 2–30 s per stage, giving a maximum default deadline of
75 s. An explicit `verification_timeout` remains a hard limit. Recovery has its
own bounded reload and verification budget. Filesystem I/O and the entire
multi-store operation are not guaranteed to finish within those subprocess
budgets. `status` retains its existing artifact-drift semantics; it is not a
continuous runtime monitor.

## Supported and rejected transitions

Implemented structural lifecycle operations cover initial VLAN/bridge creation,
VLAN tag or parent change, virtual-device rename, VLAN/bridge removal, bridge
member addition/removal, bridge STP changes, and a VLAN attached to a bridge.
Virtual-to-physical, physical-to-virtual, and all other device-kind changes are
rejected. A bridge membership-only change uses scoped member detach/attach and
does not recreate the bridge. The planner destroys dependants before dependencies
only when a bridge netdev itself must be recreated. Static address/route changes
and DHCPv4/DHCPv6/SLAAC intent retain their normal reload path. All supported
transitions still have to pass exact runtime topology and required-static-L3
verification before success is recorded.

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
can drop static configuration on carrier loss. On regain it re-evaluates the
link and requests static configuration again on configuring/configured links.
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
the ordered operations and marks a structural operation as potentially
connectivity-disruptive. It is side-effect free; before a first applied baseline
exists it is a declarative preview, not proof that physical adoption will pass.

Rejected before native mutation: retiring, renaming, or recreating a physical
device declaration; adopting a missing/enslaved/non-physical link; an unowned
virtual name collision; any applied-topology drift; or a transition whose device
identity cannot be established safely. Rollback uses the same checks **before
replacing live YAML**.

New virtual names already present in Linux, missing expected physical devices,
conflicting initial bridge membership, applied topology drift, managed artifacts
without an applied baseline, and unexpected `.netdev` artifacts are also rejected.
This is fail-closed detection, not a device reconciliation engine. Errors identify
the transition and require controlled maintenance; they do not suggest arbitrary
kernel cleanup. Rollback uses the same checks **before replacing live YAML**.

## Interruption and recovery

The backend's narrow `BaseException` boundary begins at persistent native
mutation and includes reload, structural lifecycle operations, verification and
state recording. On a catchable failure, including `KeyboardInterrupt` and
`SystemExit`, it restores the exact prior artifact bytes, removes only identities
that it deleted from the previous applied topology and that now match the
expected same-name replacement, and reloads the previous configuration.
A newly introduced name, including a rename destination, has no prior applied
identity. Recovery leaves such links in place and reports any observed survivors.
An operator may need to resolve them before retrying.
It rewrites restored definitions for deleted netdevs and touched bridge ports
even when their bytes match, so networkd can recreate stacked VLANs through
their parents and restore port membership. It then verifies the prior static model.
Cleanup
failure is reported separately but does not prevent the remaining safe reload and
verification attempt. The original cancellation is re-raised. Recovery failure
is attached to that exception and printed by the CLI; secondary outcome-recording
failures do not hide the cause.

File restoration and successful recovery reload are reported separately from
runtime recovery. Without a prior applied baseline matching the restored files,
runtime restoration is explicitly unverified. Recovery does not touch physical
links or unexpected devices; if its scoped cleanup cannot remove an affected
virtual device, it reports incomplete recovery rather than claiming success.
Even verified prior static properties do not prove restored connectivity or
dynamic leases.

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
console to inspect `kavernis status network`, `networkctl status` and `ip -d
link`, then either run `kavernis rollback network <revision>` or restore a known
valid desired-state revision and apply it. Do not manually delete arbitrary
interfaces to force convergence: Kavernis deliberately fails closed when it
cannot establish ownership.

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

## Validation and integration boundaries

Unit tests cover JSON normalization, static requirements, dynamic pending state,
bounded waits, stale static values, topology transitions, applied-state ordering,
recovery failures, cancellations, lock lifetime, SQLite preflight and rollback
history. Simulated transaction tests are explicitly labelled; they are not proof
of kernel or networkd behavior.

Run the kernel parser/topology smoke test in a disposable user/network namespace:

```sh
KAVERNIS_RUN_NETNS_TESTS=1 .venv/bin/pytest -q tests/integration/test_runtime_namespace.py -rs
```

It creates veth/VLAN/bridge objects only after entering a new namespace and refuses
direct host-namespace execution. Namespace teardown removes them. It tests actual
kernel observations, **not** networkd activation. This Codex environment rejected
namespace creation (`Operation not permitted`), so this test was skipped.

For full native activation, use a fresh disposable Debian VM with systemd 257+
and systemd-networkd running, no existing Kavernis artifacts, and no earlier
networkd files matching the test devices. Inside that VM only, designate it:

```sh
sudo touch /run/kavernis-disposable-networkd-test-vm
sudo env KAVERNIS_DISPOSABLE_NETWORKD_VM=1 .venv/bin/pytest -q tests/integration/test_networkd_vm.py -rs
```

Each test starts with its own applied baseline, veth pairs and temporary
YAML/Git/SQLite paths. Select cases with pytest node IDs or `-k`. The
`stp-only` and `stp-and-membership` cases check that the bridge and VLAN
indices survive apply. The cold-start case exercises initial STP convergence.
VLAN replacement, bridge membership, removal and injected recovery failures
also run independently. The VLAN recovery cases deliberately delete the target
VLAN before a forced failure or replace it then force verification to fail.
The bridge recovery case forces a precommit failure after verifying the new
STP state and membership, then checks the original bridge index and receipt.
The previous Debian 13 run reached the combined STP/member update, timed out
with missing static L3, and reported verified restoration of the old state.
The revised scenarios require a new disposable-VM run. To distinguish carrier
timing from a persistent configuration error, capture timestamped link events
and `bridge -j -d link show` during the transition. Post-recovery observations
describe the restored baseline.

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
crash/power-loss recovery, or recovery from an indeterminate SQLite commit.
