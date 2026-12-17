"""Prove a static RA LAN starts at boot without the DHCPv6-PD client."""

import os
import shutil
from contextlib import ExitStack
from pathlib import Path

import pytest
import yaml
from kavernis.backends import networkd
from kavernis.backends.dhcpv6_pd import RA_SERVICE, RECONCILER_SERVICE, SERVICE
from kavernis.core.network import NetworkStatePaths, NetworkStateService, load_network
from pd_topology import (
    STATE_DIRECTORIES,
    TRUNK,
    advertised,
    backend,
    build_topology,
    collect,
    run,
    start_capture,
    unit_state,
    wait_for,
)

PHASE = os.environ.get("KAVERNIS_RA_REBOOT_PHASE")
SENTINEL = Path("/etc/kavernis/disposable-networkd-test-image")
PERSISTENT = Path("/var/lib/kavernis-ra-reboot-test")
BOOT_ID = Path("/proc/sys/kernel/random/boot_id")
NATIVE = Path("/etc/systemd/network")
FORWARDING = Path("/proc/sys/net/ipv6/conf/all/forwarding")
LAN_PREFIX = "fd12:3456:789a:10::/64"


def test_static_only_ra_reboot():
    if PHASE not in {"prepare", "verify"}:
        pytest.skip("two-phase scenario: set KAVERNIS_RA_REBOOT_PHASE=prepare|verify")
    if os.environ.get("KAVERNIS_DISPOSABLE_NETWORKD_VM") != "1":
        pytest.skip("requires the disposable VM gate")
    assert os.geteuid() == 0
    run("systemd-detect-virt", "--vm")
    assert SENTINEL.is_file() and not SENTINEL.is_symlink()
    assert "KAVERNIS_DISPOSABLE_NETWORKD_TEST_IMAGE=1" in SENTINEL.read_text()

    state = NetworkStateService(
        NetworkStatePaths(
            devices_path=PERSISTENT / "devices.yaml",
            interfaces_path=PERSISTENT / "interfaces.yaml",
            routing_path=PERSISTENT / "routing.yaml",
            history_path=PERSISTENT / "history",
            database_path=PERSISTENT / "state.db",
            networkd_path=NATIVE,
            lock_path=PERSISTENT / "network.lock",
        )
    )
    if PHASE == "prepare":
        assert not backend().installed()
        assert not networkd.installed_artifacts(NATIVE)
        PERSISTENT.mkdir()
        state.paths.devices_path.write_text(
            yaml.safe_dump(
                {
                    "version": 2,
                    "devices": [
                        {"id": "ra-trunk", "type": "physical", "name": TRUNK},
                        {
                            "id": "ra-lan",
                            "type": "vlan",
                            "name": "kv-ra-vlan10",
                            "vlan": {"parent": "ra-trunk", "tag": 10},
                        },
                    ],
                }
            )
        )
        state.paths.interfaces_path.write_text(
            yaml.safe_dump(
                {
                    "version": 2,
                    "interfaces": [
                        {
                            "id": "ra-lan",
                            "name": "RA LAN",
                            "device": "ra-lan",
                            "ipv6": {
                                "mode": "static",
                                "addresses": ["fd12:3456:789a:10::1/64"],
                                "router_advertisements": True,
                            },
                        },
                    ],
                }
            )
        )
        with ExitStack() as cleanup:
            build_topology(cleanup, PERSISTENT)
            FORWARDING.write_text("0")
            state.apply(confirmed=True)
            assert advertised(collect(start_capture("vlan10", 6)), LAN_PREFIX)
            (PERSISTENT / "boot-id").write_text(BOOT_ID.read_text())
            receipt = state.store.get_domain_state("network")
            assert receipt is not None
            (PERSISTENT / "applied").write_text(receipt.revision)
        return

    assert (PERSISTENT / "boot-id").read_text() != BOOT_ID.read_text()
    assert unit_state(SERVICE) in {"inactive", "unknown"}
    assert (
        run("systemctl", "is-enabled", RECONCILER_SERVICE).stdout.strip() == "enabled"
    )
    wait_for(lambda: unit_state(RA_SERVICE) == "active")
    receipt = state.store.get_domain_state("network")
    assert (
        receipt is not None and receipt.revision == (PERSISTENT / "applied").read_text()
    )
    assert not Path(f"/sys/class/net/{TRUNK}").exists()
    with ExitStack() as cleanup:
        build_topology(cleanup, PERSISTENT)
        FORWARDING.write_text("0")
        try:
            run("networkctl", "reload")
            wait_for(
                lambda: any(
                    prefix.network == LAN_PREFIX and prefix.supplied
                    for item in state.status(
                        load_network(state.paths).files
                    ).advertisements
                    for prefix in item.prefixes
                )
            )
            assert advertised(collect(start_capture("vlan10", 6)), LAN_PREFIX)
            assert unit_state(SERVICE) in {"inactive", "unknown"}
        finally:
            services = backend()
            installed = services.installed()
            services.quiesce(installed)
            services.withdraw(installed)
            services.install({})
            for artifact in NATIVE.glob("10-kavernis-ra-*"):
                artifact.unlink()
            for directory in STATE_DIRECTORIES:
                shutil.rmtree(directory, ignore_errors=True)
            run("networkctl", "reload")
    shutil.rmtree(PERSISTENT)
