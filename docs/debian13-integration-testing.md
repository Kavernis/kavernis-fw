# Debian 13 native network integration testing

Kavernis has one native networking test platform: **Debian 13 (Trixie)** with
`systemd-networkd`. The host harness in this document starts a short-lived KVM
guest to exercise the real kernel and real networkd. It is intentionally not a
way to run privileged network tests on a developer workstation.

## What is tested

The guest entry point runs `tests/integration/` with both existing opt-in gates
set only after it has validated the guest:

```text
KAVERNIS_DISPOSABLE_NETWORKD_VM=1
KAVERNIS_RUN_NETNS_TESTS=1
/run/kavernis-disposable-networkd-test-vm
```

The real-networkd tests cover creation, deletion and recreation of VLANs;
VLAN tag and parent replacement; VLAN rename; bridge membership and STP changes;
IPv4/IPv6 static addressing and routes; preservation of unrelated VLANs and
physical links; structural desired-state rollback; recovery after native
deletion/recreation or runtime verification failure; SQLite pre-commit failure;
and interruption after an acknowledged SQLite commit. Recovery cases also cover
a failed VLAN rename, a failed new VLAN, a failed bridge rename, bridge
removal and member removal, a combined VLAN/STP/membership change, a port moving
between two retained bridges, and a foreign link that takes a candidate's name
before recovery and must be preserved. Address and MTU cases exercise
dual-stack changes, secondary addresses, address prefix changes, gateway
routes, unmanaged-address preservation, in-place MTU changes and removal,
combined MTU and topology changes, and recovery after a rejected VLAN MTU.
Assertions inspect `ip` JSON, `ip -d`,
`networkctl`, and the Kavernis runtime inspector, rather than treating
generated files as proof of activation.

The host wrapper adds two emulated PCIe e1000e adapters on separate QEMU
user-mode networks. The second starts disconnected. Ethernet tests identify
each by its permanent MAC and driver, and check that neither carries the
default route. The virtio adapter carries management SSH. Ethernet tests
check administrative state, carrier, kernel
operstate, counters, runtime MAC and permanent MAC, udev selection, release,
and recovery after an injected post-activation failure. Only the dedicated
downed test NIC receives a scoped udev add event. Forced modes and Wake-on-LAN
flags are checked where the driver and virtual PHY expose the relevant
capabilities. Real cable and peer behavior, multi-gigabit forced modes and
wake from a powered-down physical host require hardware testing.

The general networkd tests install into `/run/systemd/network` and the PD
reboot scenario uses `/usr/local/lib/systemd/network`. Ethernet identity,
ownership, and reboot tests also use the production path
`/etc/systemd/network` inside the disposable guest. Initramfs inclusion
requires a separate boot-image test.

## Validation status

Results are observations of specific campaigns, not guarantees.

| Suite state | Platform | Result |
| --- | --- | --- |
| Before the link-identity and transaction-ownership hardening | Debian 13 (Trixie), systemd-networkd 257, disposable VM | 13 of 13 passed: 7 normal lifecycle, 3 structural recovery, 3 transactional recovery |
| `b6fac1d`, including link-identity hardening, multiple addresses and configurable MTU | Debian 13, systemd-networkd 257.13, Linux 6.12.121, disposable libvirt VM | 27 passed, 0 skipped |
| `f89e007`, first expanded PD campaign | Debian 13, systemd-networkd 257.13, Linux 6.12.121, dhcpcd 10.1.0, radvd 2.20 | 47 passed, 3 fixture failures, 2 reboot phases deferred |
| `53afb53`, expanded standard campaign after fixture fixes | Same Debian 13 platform, fresh disposable libvirt overlay | 50 passed, 2 reboot phases deferred |
| `f64d8d8`, DHCPv6-PD reboot scenario | Same Debian 13 platform, real reboot of a disposable libvirt guest | Both phases passed |
| `59e5e9f`, Ethernet and network regression campaign, 2026-12-16 | Debian 13, systemd 257.13, Linux 6.12.121+deb13-amd64, disposable libvirt overlay with e1000e | 55 standard tests passed. The 3 reboot-only cases passed in their separate phases. The skipped count was not recorded. |

The host runner verified changed boot IDs for both Ethernet and DHCPv6-PD.
The standard e1000e tests verified 100 Mb/s forced full duplex, autonegotiation
observation, Wake-on-LAN off and magic-packet flags, permanent and effective
MAC distinction, administrative activation, property release and failure
recovery. The virtual link tests also covered a VLAN and bridge whose
physical parent was disabled and then re-enabled.

Record a new row only from a campaign's own report directory, with the tested
revision from `reports/metadata.json`, and include the number of skipped tests.
Forced-mode and magic-packet tests skip when the emulated NIC does not report
the capability, so a passed count alone does not show that they ran. The cases and what each one exercises
are listed in [network application safety](network-application-safety.md#observed-native-results).

## Host prerequisites

Use a Linux KVM host with permission to manage the selected libvirt URI. Install
`qemu-kvm`, libvirt, `virt-install`, `qemu-utils`, cloud-image-utils (for
`cloud-localds`), OpenSSH client tools, Git, Python 3, and `timeout`. Ensure an
existing active libvirt NAT/isolated management network is available (the
default is `default`). The harness never creates, alters, or deletes a libvirt
network. It never changes host interfaces, routes, firewall rules, or bridges.

Create a dedicated unprivileged SSH key for the harness and an output directory:

```bash
ssh-keygen -t ed25519 -f ./kavernis-vm-test-key -N ''
mkdir -p ./test-results
```

Do not point `--base-image` at an arbitrary workstation image. It must be an
immutable, qcow2 Debian 13 golden image prepared below. The runner validates the
format but cannot establish that a user chose an appropriate base image.

## Prepare the Debian 13 golden image

Create a disposable Debian 13 cloud/golden-image build VM on an isolated libvirt
network. Boot it once with a temporary management path. If your cloud image
uses Netplan, archive its cloud-init Netplan definition and regenerate Netplan
output inside the build VM so that a generated file cannot take precedence
over the management policy. Inside **that build VM only**, identify its
management device and run:

```bash
sudo ./scripts/prepare-debian13-network-test-image.sh \
  --management-interface enp1s0 \
  --yes-this-is-a-disposable-golden-image
sudo systemctl reboot
```

Replace `enp1s0` with the actual management device. The preparation script
installs the full Debian amd64 kernel and `ethtool` for the e1000e test NIC.
Set the full kernel as the golden image's default if the cloud image boots a
cloud kernel without that driver. Verify `modinfo e1000e` on the active kernel
after reboot.

The preparation script requires a Debian 13 VM, root, and explicit
acknowledgement. It installs the Python/test/networkd dependencies,
creates `/etc/systemd/network/10-vm-management.network` with DHCP and RA,
enables `systemd-networkd` and `systemd-resolved` before disabling active
NetworkManager and ifupdown services. It saves existing ifupdown definitions
and persistent networkd files under `/var/lib/kavernis/golden-image-network-backup/`
before neutralizing them, and disables cloud-init network configuration so no
generated or broad `.network` match can compete with the management policy or
configure test veths.

Before snapshotting, reconnect over the management path and verify all of:

```bash
systemctl is-active systemd-networkd
networkctl list
ip -j addr
ip -j route
networkctl status enp1s0
systemctl status kavernis-golden-network-verify.service
cat /var/lib/kavernis/golden-image-network-verify.json
```

The post-boot service creates the last file only after a reboot-time networkd
check. Confirm the management interface is selected by
`/etc/systemd/network/10-vm-management.network`, has DHCP/default-route
connectivity and DNS resolution (`getent hosts deb.debian.org`); neither
NetworkManager nor `networking.service` may be active. Remove any test-specific
VLAN/bridge devices before taking the qcow2 snapshot. The image contains the
root-owned sentinel used by the guest runner; it contains no Kavernis test
fixtures.

The script deliberately does not prepare the current development host. If a
transition loses management connectivity, use the VM console, restore the saved
files from the backup directory, and repair the build VM before snapshotting.

## Run a campaign

Review options first:

```bash
scripts/run-network-vm-tests.sh --help
```

Run the current local commit:

```bash
scripts/run-network-vm-tests.sh \
  --base-image /path/to/debian13-base.qcow2 \
  --ssh-key ./kavernis-vm-test-key \
  --revision HEAD \
  --output ./test-results \
  --reboot-scenarios
```

`--revision` is resolved locally with `git rev-parse --verify` before a VM is
started, then exactly that commit is sent using `git archive`; it does not fetch
or silently test a remote branch. A local branch name or full commit SHA is also
accepted. The source archive contains a revision record so guest `metadata.json`
reports both commit and branch.

`--reboot-scenarios` runs the Ethernet, DHCPv6-PD and static RA prepare/verify scenarios
after a successful standard campaign. The host runner checks the guest
identity before rebooting and requires the kernel boot ID to change.
Per-phase logs, JUnit XML and boot IDs are stored in the run directory.
The Ethernet case verifies the selected persistent policy, effective and
permanent MAC, and administrative disable after a real reboot.

The runner uses bounded boot, SSH, test, shutdown, artifact-copy, and cleanup
timeouts. It discovers the guest address through libvirt's DHCP lease data, not
an interactive SSH/Teleport session. Golden-image cloud-init records the actual
management interface before tests start. The fixture devices (`kv-test-*` and
`kv-rec-*`) are guest-only veth/VLAN/bridge links; the management NIC/default
route is checked to be a different device. Loss of the fixture topology can
therefore be investigated from the libvirt console.

Each `kv-test-*` case refuses to start if any name it may use already exists,
including the bridges `kv-test-br`, `kv-test-br2` and `kv-test-brnew` and the
VLANs `kv-test-renamed` and `kv-test-new`. Teardown runs after a failed case
too: it removes the `10-kavernis-test-*` artifacts, reloads networkd, deletes
those three bridge names if present, and deletes the veth pairs, which takes
every VLAN stacked on them along. It touches no other name.

## Reports and failures

Every campaign creates a new `network-vm-<run-id>` directory, containing:

```text
manifest.json                 exact owned domain/overlay/seed identity
host.log                      provisioning, SSH and cleanup output
reports/pytest.log
reports/junit.xml
reports/network-before.json
reports/network-after.json
reports/networkd-journal.log
reports/dhcpv6-pd-journal.log
reports/metadata.json         revision, platform/package versions and result
```

The guest returns pytest's actual nonzero status even if diagnostic collection
succeeds. Conversely, successful pytest with missing mandatory diagnostics is an
infrastructure failure. Boot/provisioning, guest-setup, test, guest-connectivity,
artifact-copy, and cleanup failures have distinct messages in `host.log`.

For failed native runs, retain the domain and its overlay explicitly:

```bash
scripts/run-network-vm-tests.sh ... --keep-on-failure
```

The command prints the owned domain and manifest path. Inspect it only through
the console or `virsh` commands aimed at that exact name. Do not use bulk
libvirt cleanup. The normal path shuts down, destroys if required, and undefines
only a domain whose live XML references the exact overlay recorded by the
current manifest; it then removes only that overlay and seed. It never removes a
base image, existing domain, pool volume, or libvirt network. Retained runs are
intentionally manual cleanup work so an investigator cannot accidentally delete
an unrelated resource.

## Guest runner directly

The host wrapper is the standard entry point. For console recovery on an already
prepared disposable VM, the root-only guest runner can be invoked as:

```bash
sudo scripts/test-network-vm.sh \
  --source /tmp/kavernis-network-vm/source \
  --output /tmp/kavernis-network-vm/reports \
  --run-id 20260101T000000Z-0123456789ab
```

It requires Debian 13, VM detection, the golden-image sentinel, active
networkd, a separate cloud-init-recorded management interface/default route,
and a clean guest without fixture links or Kavernis artifacts. For Ethernet,
provision two e1000e adapters on separate QEMU user-mode networks. Use
`52:54:00:4b:56:01` for the connected adapter and `52:54:00:4b:56:02` for the
disconnected one. The active kernel needs the e1000e driver. The guest needs
`ethtool` and the Python test dependencies. Rebuild older golden images
that still use the reserved `10-kavernis-management.network` basename.

## DHCPv6-PD campaign

The golden-image preparation installs `dhcpcd` (which includes the client
through `dhcpcd-base`), `radvd`, and `dnsmasq-base`. It disables the stock
dhcpcd and radvd services so the campaign can exercise boot-time conflicts
deliberately. Rebuild older images or install these packages and disable the
stock services in a fresh disposable overlay. The PD tests use two guest-local network namespaces for
the simulated ISP and LAN client and distinct veth and VLAN links
(`tests/integration/pd_topology.py`). They use dnsmasq for DHCPv4, radvd for the
fake upstream RA, and a small DHCPv6 responder (`pd_test_server.py`) that records
requested DUIDs, IAs and prefix hints and lets the tests change delegated prefixes
and lifetimes, add a Prefix Exclude, an invalid prefix, raw option bytes or a
failure status, and stay silent for chosen message types. The client namespace
captures the Router Advertisements it really receives (`ra_capture.py`), so the
prefix lifetimes asserted are the ones on the wire. The router runs real
networkd, dhcpcd, radvd and the three Kavernis units. The management link remains
outside the test topology. Nothing in the Kavernis units is replaced by a fake.

The campaign covers:

| Area | Cases |
| --- | --- |
| Acquisition | one `/64`; several VLANs; a `/56` and a `/60`; several prefixes in one IA; several IAs; a partial reply; IA_NA together with IA_PD |
| Renewal and renumbering | renew, rebind, a replaced prefix (the old prefix is seen deprecated on the wire, the new one is announced), expiry when the server goes silent |
| Interruptions | ISP carrier loss; dhcpcd stopped; **dhcpcd killed with SIGKILL** (addresses and radvd untouched, same DUID, Rebind afterwards); radvd restarted alone; networkd restarted; one LAN flapped without any change on the other LANs |
| Convergence | a LAN link created late; a delayed DAD (the prefix is announced once DAD ends, with no renewal due); concurrent WAN, LAN and service events end in one consistent state without duplicate addresses |
| Runtime state | the state file deleted and then corrupted while running; the units converge and radvd never restarts |
| Replies | an invalid prefix and garbage options next to valid ones; Prefix Exclude; a refused association |
| Identity | the DUID on the wire for `ll`, `llt`, `auto`, `uuid` and `raw`, stable across a restart; a replaced WAN MAC changes the `ll` DUID and the first message is a Solicit, never a Rebind of the old lease |
| Services | `dhcpcd.service` or `radvd.service` enabled for the next boot blocks the apply and is not touched |
| Transactions | an acknowledgement is required; a failed recording and a failed client start both restore the previous services; the configuration removed for good withdraws every address, deprecates the prefix on the wire and collects the lease directory; a Kavernis update that changes the generated script restarts the services without renumbering |
| Invariants | renewals, flaps and restarts never change the desired YAML, Git history or the applied receipts; IPv4 on the WAN keeps working |

A full reboot cannot happen inside one pytest run. `test_pd_reboot_vm.py` is a
two-phase scenario you run from a source checkout on persistent storage in
the disposable guest. It uses the persistent golden-image sentinel across
the reboot. The standard runner’s marker lives in `/run`.

```bash
sudo env KAVERNIS_PD_REBOOT_PHASE=prepare KAVERNIS_DISPOSABLE_NETWORKD_VM=1 \
    pytest -q tests/integration/test_pd_reboot_vm.py
sudo systemctl reboot
# after the guest is back:
sudo env KAVERNIS_PD_REBOOT_PHASE=verify KAVERNIS_DISPOSABLE_NETWORKD_VM=1 \
    pytest -q tests/integration/test_pd_reboot_vm.py
```

The fixture keeps its networkd files in the persistent
`/usr/local/lib/systemd/network` directory and uses the same test WAN MAC in
both phases. It verifies a changed boot ID, systemd retries before the WAN
appears, a Rebind under the same DUID, and the reconciler and radvd returning
on their own. Teardown removes the fixture's files and services.
[Debian systemd.network(5)](https://manpages.debian.org/trixie/systemd/systemd.network.5.en.html)

The pure parts of these fixtures (what the fake ISP encodes, what the capture
decodes) are unit tested offline in `tests/unit/test_vm_helpers.py`, so a wrong
encoding cannot make a native test pass for the wrong reason.

The expanded campaign ran on 2026-12-15. The standard run at `53afb53`
passed all 50 cases in one boot. Separate invocations at `f64d8d8` passed
both reboot phases and verified the boot ID changed. The revisions use
the same native test fixtures and application code. The run exercises a
controlled ISP responder in the guest. Commercial ISP interoperability
requires a physical test.

## CI use and limitations

This is suitable for a self-hosted CI runner with KVM/libvirt access: prebuild
and version the golden image, supply the private SSH key securely, use a
dedicated active libvirt NAT network, and archive the per-run result directory.
Public hosted GitHub Actions runners normally do not expose nested KVM/libvirt,
so they should run unit/static checks while a self-hosted Debian 13 runner runs
this campaign.

The harness does not build an image from scratch, create a libvirt network,
or make qemu-guest-agent mandatory. It needs a
cloud-init-capable image and DHCP leases visible to libvirt. Native results
must be reported only after an actual campaign has produced its report
directory; see [Validation status](#validation-status) for what has been run.

The unit suite tests this host wrapper without libvirt, SSH or any network
tool. `tests/unit/test_network_vm_harness.py` runs it through the audited
`script_sandbox` fixture, whose private `PATH` holds only fakes, a fixed list
of benign utilities and tripwires for network-management commands. The guest
runner `scripts/test-network-vm.sh` and the image preparation script are not
on the sandbox's list and cannot be executed by a unit test.

## Independent IPv6 Router Advertisements

The independent RA tests write their owned artifacts to the production
`/etc/systemd/network` directory **inside the disposable guest**. They use the
same guest-local client and ISP namespaces as the PD campaign. The helper
`tests/integration/ra_capture.py` solicits and decodes real ICMPv6 messages for
router lifetimes, Prefix Information flags and lifetimes, RDNSS and DNSSL.

The cases exercise static-only SLAAC with forwarding off, automatic default
lifetime and WAN loss, radvd crash recovery, mixed ULA/PD and renumbering,
static deprecation and removal, startup verification failure and applied
artifact recovery, rollback, and a competing radvd process. The static-only
reboot scenario checks the guest boot ID, stable applied revision, independent
worker activation and received advertisements after recreating the guest-local
LAN. Its prepare and verify logs, JUnit XML and boot IDs are in `reboot-ra/`
under the run directory.
