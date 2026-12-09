"""Explicitly opt-in, disposable-VM-only networkd activation test.

Never enable on a developer workstation or an administered router.
"""

import json
import os
import subprocess
import time
from contextlib import ExitStack
from pathlib import Path

import pytest
import yaml
from kavernis import cli
from kavernis.backends import networkd
from kavernis.backends.network_runtime import RuntimeRoute, RuntimeVerificationError
from kavernis.core import network as network_core
from kavernis.core.network import NetworkStatePaths, NetworkStateService
from kavernis.core.network_transition import UnsupportedNetworkTransition

# Every bridge name a scenario in this module may ask networkd to create.
BRIDGE_NAMES = ("kv-test-br", "kv-test-br2", "kv-test-brnew")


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
        *BRIDGE_NAMES,
        "kv-test-renamed",
        "kv-test-new",
    ):
        assert f'"{name}"' not in existing

    def clean_networkd():
        # No Kavernis artifact existed before this fixture (asserted above),
        # and every device a scenario declares has a ``test-`` identifier.
        for artifact in native.glob("10-kavernis-test-*"):
            artifact.unlink(missing_ok=True)
        command("networkctl", "reload")

    def clean_bridges():
        # These names were free before the fixture ran, so a link holding one
        # now was created by this test. VLANs disappear with their veth parent.
        present = {
            link["ifname"]
            for link in json.loads(command("ip", "-j", "link", "show").stdout)
        }
        for name in BRIDGE_NAMES:
            if name in present:
                command("ip", "link", "delete", name)

    with ExitStack() as cleanup:
        for name, peer in (
            ("kv-test-a", "kv-test-peer"),
            ("kv-test-c", "kv-test-cpeer"),
            ("kv-test-d", "kv-test-dpeer"),
        ):
            command("ip", "link", "add", name, "type", "veth", "peer", "name", peer)
            cleanup.callback(command, "ip", "link", "delete", name)
            command("ip", "link", "set", peer, "up")
        cleanup.callback(clean_bridges)
        cleanup.callback(clean_networkd)
        state.apply(confirmed=True)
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


def fail_after_activation(monkeypatch, state, candidate_is_active):
    """Fail the candidate once networkd has converged on it, not the recovery."""
    original_verify = network_core.verify_runtime

    def verify(model, *args, **kwargs):
        original_verify(model, *args, **kwargs)
        if candidate_is_active(observed_links(state)):
            raise RuntimeError("injected failure after candidate activation")

    monkeypatch.setattr(network_core, "verify_runtime", verify)


def recovery_report(error):
    return " ".join(error.value.__notes__)


def test_static_update_and_rollback(vm_network, monkeypatch, capsys):
    state = vm_network
    before = state.store.get_domain_state("network")
    first = before.revision
    native = state.paths.networkd_path / "10-kavernis-test-bridge.network"
    previous_artifact = native.read_bytes()
    interfaces = yaml.safe_load(state.paths.interfaces_path.read_text())
    interfaces["interfaces"][0]["ipv4"]["address"] = "192.0.3.1/24"
    state.paths.interfaces_path.write_text(yaml.safe_dump(interfaces))
    monkeypatch.setattr(cli, "_state_service", lambda: state)

    assert cli.main(["apply", "network"]) == 1
    assert "kavernis apply network --confirm" in capsys.readouterr().err
    assert state.store.get_domain_state("network") == before
    assert native.read_bytes() == previous_artifact
    addresses = observed_links(state)["kv-test-br"].addresses
    assert "192.0.2.1/24" in addresses
    assert "192.0.3.1/24" not in addresses

    assert cli.main(["apply", "network", "--confirm"]) == 0
    assert "192.0.3.1/24" in observed_links(state)["kv-test-br"].addresses
    state.rollback(first, confirmed=True)
    assert "192.0.2.1/24" in observed_links(state)["kv-test-br"].addresses


def test_vlan_replacement_rename_and_rollback(vm_network):
    state = vm_network
    first = state.store.get_domain_state("network").revision
    other_index = ifindex("kv-test-other")
    devices = devices_by_id(state)
    vlan = devices["test-vlan"]
    vlan["vlan"]["tag"] = 40
    write_devices(state, devices)
    state.apply(confirmed=True)
    assert observed_links(state)["kv-test-vlan"].vlan_id == 40

    vlan["vlan"]["parent"] = "test-nic-two"
    write_devices(state, devices)
    state.apply(confirmed=True)
    assert observed_links(state)["kv-test-vlan"].parent == "kv-test-c"

    vlan["name"] = "kv-test-renamed"
    write_devices(state, devices)
    state.apply(confirmed=True)
    links = observed_links(state)
    assert "kv-test-vlan" not in links
    assert links["kv-test-renamed"].master == "kv-test-br"

    state.rollback(first, confirmed=True)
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
    state.apply(confirmed=True)
    assert observed_links(state)["kv-test-d"].master == "kv-test-br"
    members.remove("test-nic-three")
    write_devices(state, devices)
    state.apply(confirmed=True)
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
    # Verifies both addresses, the route and networkd setup.
    state.apply(confirmed=True)
    links = observed_links(state)
    assert links["kv-test-br"].stp is True
    assert links["kv-test-d"].master == ("kv-test-br" if add_port else None)
    assert links["kv-test-vlan"].master == "kv-test-br"
    assert {name: ifindex(name) for name in indices} == indices
    state.rollback(first, confirmed=True)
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
        state.apply(confirmed=True)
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
    state.apply(confirmed=True)
    links = observed_links(state)
    assert "kv-test-vlan" not in links and "kv-test-br" not in links
    assert "kv-test-a" in links and links["kv-test-other"].vlan_id == 200

    vlan.update(name="kv-test-new", vlan={"parent": "test-nic-two", "tag": 101})
    devices["test-vlan"] = vlan
    write_devices(state, devices)
    state.apply(confirmed=True)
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
        state.apply(confirmed=True)
    assert "required static runtime restoration verified" in " ".join(
        error.value.__notes__
    )
    links = observed_links(state)
    assert links["kv-test-br"].stp is False
    assert links["kv-test-vlan"].master == "kv-test-br"
    assert links["kv-test-d"].master is None
    assert ifindex("kv-test-br") == bridge_index
    assert state.store.get_domain_state("network") == previous


def test_vlan_rename_recovery_removes_the_new_link(vm_network, monkeypatch):
    state = vm_network
    previous = state.store.get_domain_state("network")
    first = previous.revision
    indices = {name: ifindex(name) for name in ("kv-test-br", "kv-test-other")}
    devices = devices_by_id(state)
    devices["test-vlan"]["name"] = "kv-test-renamed"
    write_devices(state, devices)

    with monkeypatch.context() as patch:
        fail_after_activation(patch, state, lambda links: "kv-test-renamed" in links)
        with pytest.raises(RuntimeError, match="injected failure") as error:
            state.apply(confirmed=True)
    report = recovery_report(error)
    assert "removed links created by this transaction: kv-test-renamed" in report
    assert "required static runtime restoration verified" in report
    links = observed_links(state)
    # The renamed link held the parent/tag pair the previous identity needs.
    assert "kv-test-renamed" not in links
    vlan = links["kv-test-vlan"]
    assert (vlan.parent, vlan.vlan_id, vlan.master) == ("kv-test-a", 30, "kv-test-br")
    assert {name: ifindex(name) for name in indices} == indices
    assert state.store.get_domain_state("network") == previous

    # Nothing survives to block the retry, nor the rollback after it.
    state.apply(confirmed=True)
    links = observed_links(state)
    assert "kv-test-vlan" not in links
    assert links["kv-test-renamed"].master == "kv-test-br"
    state.rollback(first, confirmed=True)
    links = observed_links(state)
    assert "kv-test-renamed" not in links
    assert links["kv-test-vlan"].master == "kv-test-br"


def test_new_vlan_recovery_removes_the_created_link(vm_network, monkeypatch):
    state = vm_network
    previous = state.store.get_domain_state("network")
    indices = {
        name: ifindex(name) for name in ("kv-test-br", "kv-test-vlan", "kv-test-other")
    }
    devices = devices_by_id(state)
    devices["test-new"] = {
        "id": "test-new",
        "name": "kv-test-new",
        "type": "vlan",
        "vlan": {"parent": "test-nic-two", "tag": 101},
    }
    write_devices(state, devices)

    fail_after_activation(monkeypatch, state, lambda links: "kv-test-new" in links)
    with pytest.raises(RuntimeError, match="injected failure") as error:
        state.apply(confirmed=True)
    report = recovery_report(error)
    assert "removed links created by this transaction: kv-test-new" in report
    assert "required static runtime restoration verified" in report
    links = observed_links(state)
    assert "kv-test-new" not in links
    assert links["kv-test-vlan"].master == "kv-test-br"
    assert {name: ifindex(name) for name in indices} == indices
    assert not list(state.paths.networkd_path.glob("10-kavernis-test-new.*"))
    assert state.store.get_domain_state("network") == previous


def test_recovery_preserves_a_foreign_link_holding_the_candidate_name(
    vm_network, monkeypatch
):
    state = vm_network
    previous = state.store.get_domain_state("network")
    devices = devices_by_id(state)
    devices["test-vlan"]["name"] = "kv-test-renamed"
    write_devices(state, devices)
    foreign = []

    def replace_candidate(links):
        if "kv-test-renamed" not in links or foreign:
            return False
        # Another privileged actor swaps in a link with the very same name,
        # parent and VLAN ID. Only the kernel object differs.
        command("ip", "link", "delete", "kv-test-renamed")
        command(
            "ip",
            "link",
            "add",
            "link",
            "kv-test-a",
            "name",
            "kv-test-renamed",
            "type",
            "vlan",
            "id",
            "30",
        )
        foreign.append(ifindex("kv-test-renamed"))
        return True

    with monkeypatch.context() as patch:
        fail_after_activation(patch, state, replace_candidate)
        with pytest.raises(RuntimeError, match="injected failure") as error:
            state.apply(confirmed=True)
    report = recovery_report(error)
    assert "not proven to be created by this transaction" in report
    assert "links with candidate names remain after recovery: kv-test-renamed" in report
    assert "required static runtime restoration verified" not in report
    assert "removed links created by this transaction" not in report
    # The foreign link is untouched; the fixture removes it with its parent.
    assert [ifindex("kv-test-renamed")] == foreign
    assert "kv-test-vlan" not in observed_links(state)
    assert state.store.get_domain_state("network") == previous

    # Linux no longer matches the applied topology: nothing is planned on it.
    with pytest.raises(UnsupportedNetworkTransition, match="does not match Linux"):
        state.apply(confirmed=True)
    assert [ifindex("kv-test-renamed")] == foreign
    assert state.store.get_domain_state("network") == previous


def test_bridge_rename_recovery(vm_network, monkeypatch):
    state = vm_network
    previous = state.store.get_domain_state("network")
    vlan_index = ifindex("kv-test-vlan")
    devices = devices_by_id(state)
    devices["test-bridge"]["name"] = "kv-test-brnew"
    write_devices(state, devices)

    fail_after_activation(monkeypatch, state, lambda links: "kv-test-brnew" in links)
    with pytest.raises(RuntimeError, match="injected failure") as error:
        state.apply(confirmed=True)
    report = recovery_report(error)
    assert "removed links created by this transaction: kv-test-brnew" in report
    assert "required static runtime restoration verified" in report
    links = observed_links(state)
    assert "kv-test-brnew" not in links
    assert links["kv-test-br"].stp is False
    assert {"192.0.2.1/24", "2001:db8::1/64"} <= links["kv-test-br"].addresses
    # Removing the candidate bridge released its port without deleting it.
    assert links["kv-test-vlan"].master == "kv-test-br"
    assert ifindex("kv-test-vlan") == vlan_index
    assert state.store.get_domain_state("network") == previous


def test_bridge_removal_recovery(vm_network, monkeypatch):
    state = vm_network
    previous = state.store.get_domain_state("network")
    indices = {name: ifindex(name) for name in ("kv-test-vlan", "kv-test-other")}
    devices = devices_by_id(state)
    del devices["test-bridge"]
    state.paths.routing_path.unlink()
    state.paths.interfaces_path.write_text(
        yaml.safe_dump({"version": 2, "interfaces": []})
    )
    write_devices(state, devices)

    fail_after_activation(monkeypatch, state, lambda links: "kv-test-br" not in links)
    with pytest.raises(RuntimeError, match="injected failure") as error:
        state.apply(confirmed=True)
    assert "required static runtime restoration verified" in recovery_report(error)
    links = observed_links(state)
    assert links["kv-test-br"].stp is False
    assert {"192.0.2.1/24", "2001:db8::1/64"} <= links["kv-test-br"].addresses
    assert links["kv-test-vlan"].master == "kv-test-br"
    assert {name: ifindex(name) for name in indices} == indices
    assert state.store.get_domain_state("network") == previous


def test_bridge_member_removal_recovery(vm_network, monkeypatch):
    state = vm_network
    devices = devices_by_id(state)
    members = devices["test-bridge"]["bridge"]["members"]
    members.append("test-nic-three")
    write_devices(state, devices)
    state.apply(confirmed=True)
    previous = state.store.get_domain_state("network")
    indices = {
        name: ifindex(name) for name in ("kv-test-br", "kv-test-vlan", "kv-test-d")
    }
    members.remove("test-nic-three")
    write_devices(state, devices)

    def fail_before_commit():
        assert observed_links(state)["kv-test-d"].master is None
        raise RuntimeError("injected member-removal precommit failure")

    monkeypatch.setattr(state.store, "_before_success_commit", fail_before_commit)
    with pytest.raises(RuntimeError, match="injected member-removal") as error:
        state.apply(confirmed=True)
    assert "required static runtime restoration verified" in recovery_report(error)
    links = observed_links(state)
    assert links["kv-test-d"].master == "kv-test-br"
    assert links["kv-test-vlan"].master == "kv-test-br"
    assert {name: ifindex(name) for name in indices} == indices
    assert state.store.get_domain_state("network") == previous


def test_member_moves_between_retained_bridges(vm_network):
    state = vm_network
    devices = devices_by_id(state)
    devices["test-bridge-two"] = {
        "id": "test-bridge-two",
        "name": "kv-test-br2",
        "type": "bridge",
        "bridge": {"members": ["test-nic-two", "test-nic-three"], "stp": False},
    }
    write_devices(state, devices)
    state.apply(confirmed=True)
    two_bridges = state.store.get_domain_state("network").revision
    names = ("kv-test-br", "kv-test-br2", "kv-test-vlan", "kv-test-c", "kv-test-d")
    indices = {name: ifindex(name) for name in names}
    assert observed_links(state)["kv-test-d"].master == "kv-test-br2"

    devices["test-bridge-two"]["bridge"]["members"].remove("test-nic-three")
    devices["test-bridge"]["bridge"]["members"].append("test-nic-three")
    write_devices(state, devices)
    state.apply(confirmed=True)
    links = observed_links(state)
    assert links["kv-test-d"].master == "kv-test-br"
    assert links["kv-test-c"].master == "kv-test-br2"
    assert links["kv-test-vlan"].master == "kv-test-br"
    assert {name: ifindex(name) for name in names} == indices

    state.rollback(two_bridges, confirmed=True)
    links = observed_links(state)
    assert links["kv-test-d"].master == "kv-test-br2"
    assert links["kv-test-c"].master == "kv-test-br2"
    assert links["kv-test-vlan"].master == "kv-test-br"
    assert {name: ifindex(name) for name in names} == indices


def test_combined_vlan_stp_and_membership_recovery(vm_network, monkeypatch):
    state = vm_network
    previous = state.store.get_domain_state("network")
    indices = {
        name: ifindex(name) for name in ("kv-test-br", "kv-test-other", "kv-test-d")
    }
    devices = devices_by_id(state)
    devices["test-vlan"]["vlan"]["tag"] = 40
    devices["test-bridge"]["bridge"].update(
        stp=True, members=["test-vlan", "test-nic-three"]
    )
    write_devices(state, devices)

    original_verify = network_core.verify_runtime
    started_at = f"@{int(time.time())}"

    def verify_candidate(*args, **kwargs):
        # Capture verification failures while the candidate still owns the links.
        monkeypatch.setattr(network_core, "verify_runtime", original_verify)
        try:
            original_verify(*args, **kwargs)
        except RuntimeVerificationError:
            journal = (
                "journalctl",
                "--no-pager",
                "-o",
                "short-monotonic",
                "--since",
                started_at,
            )
            for diagnostic in (
                ("networkctl", "--no-pager", "status", "kv-test*"),
                ("ip", "-j", "-d", "link", "show", "dev", "kv-test-br"),
                ("ip", "-j", "-d", "link", "show", "master", "kv-test-br"),
                ("bridge", "-j", "-d", "link", "show"),
                ("ip", "-j", "addr", "show", "dev", "kv-test-br"),
                ("ip", "-j", "-4", "route", "show", "dev", "kv-test-br"),
                ("ip", "-j", "-6", "route", "show", "dev", "kv-test-br"),
                (*journal, "-u", "systemd-networkd.service"),
                (*journal, "-k", "--grep=kv-test-"),
            ):
                print(f"$ {' '.join(diagnostic)}")
                try:
                    result = subprocess.run(
                        diagnostic,
                        check=False,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.STDOUT,
                        text=True,
                        timeout=5,
                    )
                    print(result.stdout)
                except (OSError, subprocess.SubprocessError) as error:
                    print(error)
            raise

    def fail_before_commit():
        snapshot = state.inspector.inspect(10)
        links = {link.name: link for link in snapshot.links}
        bridge = links["kv-test-br"]
        vlan = links["kv-test-vlan"]
        assert bridge.ifindex == indices["kv-test-br"]
        assert bridge.stp is True
        assert (vlan.parent, vlan.vlan_id, vlan.master) == (
            "kv-test-a",
            40,
            "kv-test-br",
        )
        assert links["kv-test-d"].master == "kv-test-br"
        assert {"192.0.2.1/24", "2001:db8::1/64"} <= (
            bridge.addresses & bridge.configured_static_addresses
        )
        assert RuntimeRoute("198.51.100.0/24", None, "kv-test-br") in snapshot.routes
        raise RuntimeError("injected combined precommit failure")

    monkeypatch.setattr(network_core, "verify_runtime", verify_candidate)
    monkeypatch.setattr(state.store, "_before_success_commit", fail_before_commit)
    with pytest.raises(RuntimeError, match="injected combined") as error:
        state.apply(confirmed=True)
    report = recovery_report(error)
    assert "removed links created by this transaction: kv-test-vlan" in report
    assert "required static runtime restoration verified" in report
    links = observed_links(state)
    assert links["kv-test-br"].stp is False
    vlan = links["kv-test-vlan"]
    assert (vlan.parent, vlan.vlan_id, vlan.master) == ("kv-test-a", 30, "kv-test-br")
    assert links["kv-test-d"].master is None
    assert {name: ifindex(name) for name in indices} == indices
    assert state.store.get_domain_state("network") == previous
