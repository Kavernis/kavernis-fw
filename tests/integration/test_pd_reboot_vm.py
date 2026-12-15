"""DHCPv6-PD across a full reboot of the disposable Debian VM (two phases).

The standard campaign runs inside one boot. A reboot cannot happen mid-run, so
this scenario is two separate pytest invocations inside the disposable guest:

    sudo env KAVERNIS_PD_REBOOT_PHASE=prepare KAVERNIS_DISPOSABLE_NETWORKD_VM=1 \\
        pytest -q tests/integration/test_pd_reboot_vm.py
    sudo systemctl reboot
    # once the guest is back:
    sudo env KAVERNIS_PD_REBOOT_PHASE=verify KAVERNIS_DISPOSABLE_NETWORKD_VM=1 \\
        pytest -q tests/integration/test_pd_reboot_vm.py

It leaves Kavernis installed across the reboot on purpose (``prepare`` does not
clean up) and removes everything at the end of ``verify``. It refuses to run
anywhere but a prepared golden-image guest. The per-run marker of the standard
harness lives in /run and does not survive a reboot, so this scenario checks the
persistent golden-image sentinel instead.

What it establishes: the enabled client starts at boot before its WAN exists and
keeps retrying; the lease directory and the DHCPv6 identity survive, so the
client Rebinds under the same DUID instead of Soliciting as a new one; the
reconciler and radvd come back by themselves; and nothing competes at boot.
"""

import json
import os
import shutil
import subprocess
from contextlib import ExitStack
from pathlib import Path

import pytest
from kavernis.backends.dhcpv6_pd import RA_SERVICE, RECONCILER_SERVICE, SERVICE
from kavernis.core.network import NetworkStatePaths, NetworkStateService
from pd_topology import (
    STATE_DIRECTORIES,
    THREE_LANS,
    TRUNK,
    WAN,
    addresses,
    advertised,
    apply_three_lans,
    backend,
    bound,
    build_topology,
    collect,
    lease,
    main_pid,
    run,
    start_capture,
    unit_state,
    wait_for,
    wire,
)

SENTINEL = Path("/etc/kavernis/disposable-networkd-test-image")
PERSISTENT = Path("/var/lib/kavernis-pd-reboot-test")
NETWORKD_PATH = Path("/usr/local/lib/systemd/network")
BOOT_ID = Path("/proc/sys/kernel/random/boot_id")
FORWARDING = Path("/proc/sys/net/ipv6/conf/all/forwarding")
BOOT_FORWARDING = Path("/etc/sysctl.d/90-kavernis-pd-reboot-test.conf")
WAN_MAC = "02:00:00:00:00:42"
PHASE = os.environ.get("KAVERNIS_PD_REBOOT_PHASE")


@pytest.fixture
def guest():
    if PHASE not in {"prepare", "verify"}:
        pytest.skip("two-phase scenario: set KAVERNIS_PD_REBOOT_PHASE=prepare|verify")
    if os.environ.get("KAVERNIS_DISPOSABLE_NETWORKD_VM") != "1":
        pytest.skip("requires the disposable VM gate")
    assert os.geteuid() == 0
    assert subprocess.run(["systemd-detect-virt", "--vm"]).returncode == 0
    assert SENTINEL.is_file() and not SENTINEL.is_symlink()
    assert "KAVERNIS_DISPOSABLE_NETWORKD_TEST_IMAGE=1" in SENTINEL.read_text()
    PERSISTENT.mkdir(parents=True, exist_ok=True)
    # A persistent networkd directory keeps the golden image's management
    # file outside the apply and cleanup paths.
    return NetworkStateService(
        NetworkStatePaths(
            devices_path=PERSISTENT / "devices.yaml",
            interfaces_path=PERSISTENT / "interfaces.yaml",
            routing_path=PERSISTENT / "routing.yaml",
            history_path=PERSISTENT / "history",
            database_path=PERSISTENT / "state.db",
            networkd_path=NETWORKD_PATH,
            lock_path=PERSISTENT / "network.lock",
        )
    )


def test_prepare_leaves_a_configured_delegation_for_the_reboot(guest):
    if PHASE != "prepare":
        pytest.skip("phase verify")
    state = guest
    assert not backend().installed(), "the guest must start without Kavernis PD"
    assert not any(path.exists() for path in STATE_DIRECTORIES)
    assert not list(NETWORKD_PATH.glob("10-kavernis-*"))
    assert not BOOT_FORWARDING.exists()
    original_forwarding = FORWARDING.read_text()
    with ExitStack() as stack:
        build_topology(stack, PERSISTENT, wan_mac=WAN_MAC)
        state.control = PERSISTENT  # type: ignore[attr-defined]
        lease(state, THREE_LANS)
        state.paths.devices_path.write_text(_devices())
        state.paths.routing_path.write_text("version: 2\ngateways: []\nroutes: []\n")
        apply_three_lans(state)
        bound(state)
        first = wire(state)[0]["duid"]
        assert run("systemctl", "is-enabled", SERVICE).stdout.strip() == "enabled"
        with BOOT_FORWARDING.open("x") as config:
            config.write("net.ipv6.conf.all.forwarding=1\n")
        (PERSISTENT / "phase1.json").write_text(
            json.dumps(
                {
                    "duid": first,
                    "boot_id": BOOT_ID.read_text().strip(),
                    "forwarding": original_forwarding,
                }
            )
        )
    print("prepared: reboot the guest, then run the verify phase")


def test_verify_the_delegation_returns_after_the_reboot(guest):
    if PHASE != "verify":
        pytest.skip("phase prepare")
    state = guest
    state.control = PERSISTENT  # type: ignore[attr-defined]
    recorded = json.loads((PERSISTENT / "phase1.json").read_text())
    assert BOOT_ID.read_text().strip() != recorded["boot_id"], "the VM did not reboot"
    assert FORWARDING.read_text().strip() == "1"
    assert run("systemctl", "is-enabled", SERVICE).stdout.strip() == "enabled"
    for unit in ("dhcpcd.service", "radvd.service"):
        assert run("systemctl", "is-enabled", unit, check=False).stdout.strip() in {
            "disabled",
            "masked",
            "static",
            "indirect",
            "not-found",
            "",
        }
    # Prove systemd has retried with the WAN absent before creating it.
    assert not Path(f"/sys/class/net/{WAN}").exists()
    wait_for(
        lambda: (
            int(
                run(
                    "systemctl", "show", "-p", "NRestarts", "--value", SERVICE
                ).stdout.strip()
            )
            > 0
        ),
        15,
    )
    assert backend().installed()
    marker = len(wire(state))
    try:
        with ExitStack() as stack:
            build_topology(stack, PERSISTENT, wan_mac=WAN_MAC)
            try:
                observed = start_capture("vlan10", 60)
                wait_for(lambda: unit_state(SERVICE) == "active", 90)
                bound(state)
                assert "2001:db8:1200:1::1" in addresses("kv-pd-lan10")
                assert "2001:db8:1400:4::1" in addresses("kv-pd-lan30")
                assert unit_state(RECONCILER_SERVICE) == "active"
                assert unit_state(RA_SERVICE) == "active"
                assert main_pid(RA_SERVICE) != "0"
                after = wire(state)[marker:]
                assert {item["duid"] for item in after} == {recorded["duid"]}
                assert after[0]["message"] == 6, "expected a Rebind, not a new Solicit"
                ras = collect(observed)
                assert advertised(ras, "2001:db8:1200:1::/64")
            finally:
                _remove_everything(state)
    finally:
        BOOT_FORWARDING.unlink(missing_ok=True)
        FORWARDING.write_text(recorded["forwarding"])


def _devices():
    import yaml

    devices = [
        {"id": "pd-wan", "name": WAN, "type": "physical"},
        {"id": "pd-trunk", "name": TRUNK, "type": "physical"},
    ]
    for tag in (10, 20, 30):
        devices.append(
            {
                "id": f"pd-lan-{tag}",
                "name": f"kv-pd-lan{tag}",
                "type": "vlan",
                "vlan": {"parent": "pd-trunk", "tag": tag},
            }
        )
    return yaml.safe_dump({"version": 2, "devices": devices})


def _remove_everything(state):
    """Return the guest to the state the standard campaign expects."""
    try:
        state.paths.interfaces_path.write_text("version: 2\ninterfaces: []\n")
        state.apply(confirmed=True)
    finally:
        for artifact in NETWORKD_PATH.glob("10-kavernis-pd-*"):
            artifact.unlink()
        shutil.rmtree(PERSISTENT)
        for directory in STATE_DIRECTORIES:
            shutil.rmtree(directory, ignore_errors=True)
        run("networkctl", "reload", check=False)
