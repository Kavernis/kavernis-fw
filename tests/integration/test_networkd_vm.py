"""Explicitly opt-in, disposable-VM-only networkd activation test.

Never enable on a developer workstation or an administered router.
"""

import json
import os
import subprocess
from contextlib import ExitStack
from pathlib import Path

import pytest
import yaml
from kavernis.backends import networkd
from kavernis.core import network as network_core
from kavernis.core.network import NetworkStatePaths, NetworkStateService


def command(*args):
    return subprocess.run(args, check=True, capture_output=True, text=True, timeout=20)


@pytest.fixture
def vm_network(tmp_path, request):
    marker = Path("/run/kavernis-disposable-networkd-test-vm")
    if os.environ.get("KAVERNIS_DISPOSABLE_NETWORKD_VM") != "1" or not marker.exists():
        pytest.skip("requires explicitly designated disposable systemd-networkd VM")
    if os.geteuid() != 0:
        pytest.skip("disposable VM test requires root")
    command("systemd-detect-virt", "--vm")
    command("systemctl", "is-active", "systemd-networkd")
    native = Path("/run/systemd/network")
    assert not list(native.glob("10-kavernis-*")), (
        "VM must have no existing Kavernis artifacts"
    )
    state = NetworkStateService(
        NetworkStatePaths(
            devices_path=tmp_path / "devices.yaml",
            interfaces_path=tmp_path / "interfaces.yaml",
            routing_path=tmp_path / "routing.yaml",
            history_path=tmp_path / "history",
            database_path=tmp_path / "state.db",
            networkd_path=native,
            lock_path=tmp_path / "network.lock",
        )
    )
    devices = {
        "version": 2,
        "devices": [
            {"id": "test-nic", "name": "kv-test-a", "type": "physical"},
            {"id": "test-nic-two", "name": "kv-test-c", "type": "physical"},
            {"id": "test-nic-three", "name": "kv-test-d", "type": "physical"},
            {
                "id": "test-vlan",
                "name": "kv-test-vlan",
                "type": "vlan",
                "vlan": {"parent": "test-nic", "tag": 30},
            },
            {
                "id": "test-unrelated",
                "name": "kv-test-other",
                "type": "vlan",
                "vlan": {"parent": "test-nic", "tag": 200},
            },
            {
                "id": "test-bridge",
                "name": "kv-test-br",
                "type": "bridge",
                "bridge": {
                    "members": ["test-vlan"],
                    "stp": getattr(request, "param", False),
                },
            },
        ],
    }
    interfaces = {
        "version": 2,
        "interfaces": [
            {
                "id": "test-lan",
                "name": "Test LAN",
                "device": "test-bridge",
                "ipv4": {"mode": "static", "address": "192.0.2.1/24"},
                "ipv6": {"mode": "static", "address": "2001:db8::1/64"},
            },
        ],
    }
    state.paths.devices_path.write_text(yaml.safe_dump(devices))
    state.paths.interfaces_path.write_text(yaml.safe_dump(interfaces))
    state.paths.routing_path.write_text(
        yaml.safe_dump(
            {
                "version": 2,
                "gateways": [{"id": "direct", "interface": "test-lan"}],
                "routes": [
                    {
                        "id": "test-route",
                        "network": "198.51.100.0/24",
                        "gateway": "direct",
                    }
                ],
            }
        )
    )
    # Refuse name collisions before creating anything. Cleanup uses only objects
    # created by this fixture and never enumerates unrelated kernel devices.
    existing = command("ip", "-j", "link", "show").stdout
    for name in (
        "kv-test-a",
        "kv-test-peer",
        "kv-test-c",
        "kv-test-cpeer",
        "kv-test-d",
        "kv-test-dpeer",
        "kv-test-vlan",
        "kv-test-other",
        "kv-test-br",
        "kv-test-renamed",
        "kv-test-new",
    ):
        assert f'"{name}"' not in existing

    def clean_networkd():
        for device in devices["devices"]:
            stem = f"10-kavernis-{device['id']}"
            (native / f"{stem}.network").unlink(missing_ok=True)
            if device["type"] in {"vlan", "bridge"}:
                (native / f"{stem}.netdev").unlink(missing_ok=True)
        command("networkctl", "reload")

    def clean_bridge():
        if any(
            link["ifname"] == "kv-test-br"
            for link in json.loads(command("ip", "-j", "link", "show").stdout)
        ):
            command("ip", "link", "delete", "kv-test-br")

    with ExitStack() as cleanup:
        for name, peer in (
            ("kv-test-a", "kv-test-peer"),
            ("kv-test-c", "kv-test-cpeer"),
            ("kv-test-d", "kv-test-dpeer"),
        ):
            command("ip", "link", "add", name, "type", "veth", "peer", "name", peer)
            cleanup.callback(command, "ip", "link", "delete", name)
            command("ip", "link", "set", peer, "up")
        cleanup.callback(clean_bridge)
        cleanup.callback(clean_networkd)
        state.apply()
        yield state


def devices_by_id(state):
    document = yaml.safe_load(state.paths.devices_path.read_text())
    return {device["id"]: device for device in document["devices"]}


def write_devices(state, devices):
    state.paths.devices_path.write_text(
        yaml.safe_dump({"version": 2, "devices": list(devices.values())})
    )


def observed_links(state):
    return {link.name: link for link in state.inspector.inspect(10).links}


def ifindex(name):
    (link,) = json.loads(command("ip", "-j", "link", "show", "dev", name).stdout)
    return link["ifindex"]


def test_static_update_and_rollback(vm_network):
    state = vm_network
    first = state.store.get_domain_state("network").revision
    interfaces = yaml.safe_load(state.paths.interfaces_path.read_text())
    interfaces["interfaces"][0]["ipv4"]["address"] = "192.0.3.1/24"
    state.paths.interfaces_path.write_text(yaml.safe_dump(interfaces))
    state.apply()
    state.rollback(first)
    assert "192.0.2.1/24" in observed_links(state)["kv-test-br"].addresses


def test_vlan_replacement_rename_and_rollback(vm_network):
    state = vm_network
    first = state.store.get_domain_state("network").revision
    other_index = ifindex("kv-test-other")
    devices = devices_by_id(state)
    vlan = devices["test-vlan"]
    vlan["vlan"]["tag"] = 40
    write_devices(state, devices)
    state.apply()
    assert observed_links(state)["kv-test-vlan"].vlan_id == 40

    vlan["vlan"]["parent"] = "test-nic-two"
    write_devices(state, devices)
    state.apply()
    assert observed_links(state)["kv-test-vlan"].parent == "kv-test-c"

    vlan["name"] = "kv-test-renamed"
    write_devices(state, devices)
    state.apply()
    links = observed_links(state)
    assert "kv-test-vlan" not in links
    assert links["kv-test-renamed"].master == "kv-test-br"

    state.rollback(first)
    links = observed_links(state)
    assert "kv-test-renamed" not in links
    assert links["kv-test-vlan"].vlan_id == 30
    assert links["kv-test-vlan"].parent == "kv-test-a"
    assert links["kv-test-vlan"].master == "kv-test-br"
    assert ifindex("kv-test-other") == other_index


def test_bridge_membership(vm_network):
    state = vm_network
    devices = devices_by_id(state)
    members = devices["test-bridge"]["bridge"]["members"]
    bridge_index = ifindex("kv-test-br")
    vlan_index = ifindex("kv-test-vlan")
    member_index = ifindex("kv-test-d")
    members.append("test-nic-three")
    write_devices(state, devices)
    state.apply()
    assert observed_links(state)["kv-test-d"].master == "kv-test-br"
    members.remove("test-nic-three")
    write_devices(state, devices)
    state.apply()
    links = observed_links(state)
    assert links["kv-test-d"].master is None
    assert links["kv-test-vlan"].master == "kv-test-br"
    assert ifindex("kv-test-br") == bridge_index
    assert ifindex("kv-test-vlan") == vlan_index
    assert ifindex("kv-test-d") == member_index


@pytest.mark.parametrize(
    "add_port", [False, True], ids=["stp-only", "stp-and-membership"]
)
def test_bridge_stp_in_place(vm_network, add_port):
    state = vm_network
    first = state.store.get_domain_state("network").revision
    indices = {
        name: ifindex(name) for name in ("kv-test-br", "kv-test-vlan", "kv-test-other")
    }
    devices = devices_by_id(state)
    bridge = devices["test-bridge"]["bridge"]
    bridge["stp"] = True
    if add_port:
        bridge["members"].append("test-nic-three")
    write_devices(state, devices)
    state.apply()  # Verifies both addresses, the route and networkd setup.
    links = observed_links(state)
    assert links["kv-test-br"].stp is True
    assert links["kv-test-d"].master == ("kv-test-br" if add_port else None)
    assert links["kv-test-vlan"].master == "kv-test-br"
    assert {name: ifindex(name) for name in indices} == indices
    state.rollback(first)
    assert observed_links(state)["kv-test-br"].stp is False
    assert ifindex("kv-test-br") == indices["kv-test-br"]


@pytest.mark.parametrize("vm_network", [True], indirect=True, ids=["cold-start"])
def test_bridge_stp_initial_activation(vm_network):
    bridge = observed_links(vm_network)["kv-test-br"]
    assert bridge.stp is True
    assert bridge.setup_state == "configured"


@pytest.mark.parametrize(
    "after_reload", [False, True], ids=["after-delete", "after-recreation"]
)
def test_vlan_recovery(vm_network, monkeypatch, after_reload):
    state = vm_network
    previous = state.store.get_domain_state("network")
    devices = devices_by_id(state)
    devices["test-vlan"]["vlan"]["tag"] = 40
    write_devices(state, devices)
    if after_reload:
        original_verify = network_core.verify_runtime

        def fail_candidate(model, *args, **kwargs):
            original_verify(model, *args, **kwargs)
            if observed_links(state)["kv-test-vlan"].vlan_id == 40:
                raise RuntimeError("injected failure after VLAN recreation")

        monkeypatch.setattr(network_core, "verify_runtime", fail_candidate)
    else:
        original_lifecycle = networkd.NativeNetworkdOperations.execute_lifecycle

        def fail_after_delete(self, plan, model, progress):
            original_lifecycle(self, plan, model, progress)
            assert progress.deleted_names == {"kv-test-vlan"}
            raise RuntimeError("injected failure after VLAN deletion")

        monkeypatch.setattr(
            networkd.NativeNetworkdOperations, "execute_lifecycle", fail_after_delete
        )
    with pytest.raises(RuntimeError, match="injected failure") as error:
        state.apply()
    assert "required static runtime restoration verified" in " ".join(
        error.value.__notes__
    )
    vlan = observed_links(state)["kv-test-vlan"]
    assert vlan.vlan_id == 30 and vlan.master == "kv-test-br"
    assert state.store.get_domain_state("network") == previous


def test_virtual_removal_and_recreation(vm_network):
    state = vm_network
    devices = devices_by_id(state)
    vlan = devices.pop("test-vlan")
    del devices["test-bridge"]
    state.paths.routing_path.unlink()
    state.paths.interfaces_path.write_text(
        yaml.safe_dump({"version": 2, "interfaces": []})
    )
    write_devices(state, devices)
    state.apply()
    links = observed_links(state)
    assert "kv-test-vlan" not in links and "kv-test-br" not in links
    assert "kv-test-a" in links and links["kv-test-other"].vlan_id == 200

    vlan.update(name="kv-test-new", vlan={"parent": "test-nic-two", "tag": 101})
    devices["test-vlan"] = vlan
    write_devices(state, devices)
    state.apply()
    link = observed_links(state)["kv-test-new"]
    assert link.vlan_id == 101 and link.parent == "kv-test-c"


def test_bridge_stp_recovery(vm_network, monkeypatch):
    state = vm_network
    previous = state.store.get_domain_state("network")
    bridge_index = ifindex("kv-test-br")
    devices = devices_by_id(state)
    devices["test-bridge"]["bridge"].update(
        stp=True, members=["test-vlan", "test-nic-three"]
    )
    write_devices(state, devices)

    def fail_before_commit():
        links = observed_links(state)
        assert links["kv-test-br"].stp is True
        assert links["kv-test-d"].master == "kv-test-br"
        raise RuntimeError("injected bridge precommit failure")

    monkeypatch.setattr(state.store, "_before_success_commit", fail_before_commit)
    with pytest.raises(
        RuntimeError, match="injected bridge precommit failure"
    ) as error:
        state.apply()
    assert "required static runtime restoration verified" in " ".join(
        error.value.__notes__
    )
    links = observed_links(state)
    assert links["kv-test-br"].stp is False
    assert links["kv-test-vlan"].master == "kv-test-br"
    assert links["kv-test-d"].master is None
    assert ifindex("kv-test-br") == bridge_index
    assert state.store.get_domain_state("network") == previous
