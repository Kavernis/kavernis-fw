"""Wire-level DHCPv6-PD on a gated Debian VM with isolated veth peers."""

import json
import os
import subprocess
import sys
import time
from contextlib import ExitStack
from pathlib import Path

import pytest
import yaml
from kavernis.backends.dhcpv6_pd import SERVICE, NativePrefixDelegation
from kavernis.core.network import NetworkStatePaths, NetworkStateService, load_network
from kavernis.core.network_risk import NetworkRiskAcknowledgementRequired

ISP = "kv-pd-isp"
CLIENT = "kv-pd-client"
WAN = "kv-pd-wan"
TRUNK = "kv-pd-trunk"


def run(*args, check=True):
    return subprocess.run(args, check=check, capture_output=True, text=True, timeout=30)


def ns(namespace, *args, check=True):
    return run("ip", "netns", "exec", namespace, *args, check=check)


def wait_for(predicate, seconds=38):
    deadline = time.monotonic() + seconds
    observed = None
    while time.monotonic() < deadline:
        observed = predicate()
        if observed:
            return observed
        time.sleep(0.25)
    journals = run(
        "journalctl",
        "--no-pager",
        "-n",
        "65",
        "-u",
        SERVICE,
        "-u",
        "kavernis-dhcpv6-pd-ra.service",
        check=False,
    ).stdout
    pytest.fail(f"native state did not converge: {observed}\n{journals}")


def addresses(name, namespace=None):
    cmd = ["ip", "-j", "address", "show", "dev", name]
    result = ns(namespace, *cmd) if namespace else run(*cmd)
    return {
        addr["local"]
        for addr in json.loads(result.stdout)[0]["addr_info"]
        if not (addr.get("tentative") or addr.get("dadfailed"))
    }


def _stop(process):
    process.terminate()
    process.wait(timeout=8)


@pytest.fixture
def pd_vm(tmp_path):
    marker = Path("/run/kavernis-disposable-networkd-test-vm")
    if os.environ.get("KAVERNIS_DISPOSABLE_NETWORKD_VM") != "1" or not marker.is_file():
        pytest.skip("requires explicitly designated disposable systemd-networkd VM")
    assert os.geteuid() == 0
    run("systemd-detect-virt", "--vm")
    for package in ("dhcpcd-base", "radvd", "dnsmasq-base"):
        assert (
            run("dpkg-query", "-W", "-f=${db:Status-Status}", package).stdout
            == "installed"
        )

    native = Path("/run/systemd/network")
    services = NativePrefixDelegation(Path("/etc/systemd"), 10)
    assert not list(native.glob("10-kavernis-*"))
    assert not services.installed()
    assert not ({ISP, CLIENT} & set(run("ip", "netns", "list").stdout.split()))
    links = {item["ifname"] for item in json.loads(run("ip", "-j", "link").stdout)}
    assert not (links & {WAN, TRUNK, "kv-pd-lan10", "kv-pd-lan20", "kv-pd-lan30"})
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

    def cleanup_native():
        installed = services.installed()
        if installed:
            services.stop(installed)
            services.replace({})
        for artifact in native.glob("10-kavernis-pd-*"):
            artifact.unlink()
        run("networkctl", "reload")

    with ExitStack() as cleanup:
        for network in (ISP, CLIENT):
            run("ip", "netns", "add", network)
            cleanup.callback(run, "ip", "netns", "delete", network)
            ns(network, "ip", "link", "set", "lo", "up")
        for device, peer, network in ((WAN, "isp", ISP), (TRUNK, "peer", CLIENT)):
            run(
                "ip",
                "link",
                "add",
                device,
                "type",
                "veth",
                "peer",
                "name",
                peer,
                "netns",
                network,
            )
            cleanup.callback(run, "ip", "link", "delete", device, check=False)
            ns(network, "ip", "link", "set", peer, "up")
        for tag in (10, 20, 30):
            ns(
                CLIENT,
                "ip",
                "link",
                "add",
                "link",
                "peer",
                "name",
                f"vlan{tag}",
                "type",
                "vlan",
                "id",
                str(tag),
            )
            ns(CLIENT, "ip", "link", "set", f"vlan{tag}", "up")
        ns(ISP, "ip", "address", "add", "192.0.2.1/24", "dev", "isp")
        ns(ISP, "ip", "-6", "address", "add", "2001:db8:ffff::1/128", "dev", "lo")
        ra = tmp_path / "isp-radvd.conf"
        ra.write_text(
            "interface isp { AdvSendAdvert on; AdvManagedFlag on; "
            "MinRtrAdvInterval 3; MaxRtrAdvInterval 5; };\n"
        )
        log = (tmp_path / "server.log").open("w")
        cleanup.callback(log.close)
        for args in (
            ["radvd", "-n", "-C", str(ra), "-p", str(tmp_path / "isp.pid")],
            [
                "dnsmasq",
                "--keep-in-foreground",
                "--port=0",
                "--interface=isp",
                "--dhcp-range=192.0.2.10,192.0.2.20,1h",
                "--dhcp-leasefile=" + str(tmp_path / "dnsmasq.leases"),
            ],
            [
                sys.executable,
                str(Path(__file__).with_name("pd_test_server.py")),
                "isp",
                str(tmp_path / "lease.json"),
                str(tmp_path / "wire.jsonl"),
            ],
        ):
            process = subprocess.Popen(
                ["ip", "netns", "exec", ISP, *args],
                stdout=log,
                stderr=log,
            )
            cleanup.callback(_stop, process)
        forwarding = Path("/proc/sys/net/ipv6/conf/all/forwarding")
        original = forwarding.read_text()
        forwarding.write_text("1")
        cleanup.callback(forwarding.write_text, original)
        cleanup.callback(cleanup_native)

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
        state.paths.devices_path.write_text(
            yaml.safe_dump({"version": 2, "devices": devices})
        )
        yield state


def write_interfaces(state, associations, *, tags=(10,), prefix_only=True):
    upstream = {
        "id": "wan",
        "name": "WAN",
        "device": "pd-wan",
        "ipv4": {"mode": "dhcp"},
        "ipv6": {
            "mode": "dhcp6",
            "duid": {"type": "ll"},
            "prefix_only": prefix_only,
            "delegations": associations,
        },
    }
    downstream = [
        {
            "id": f"lan-{tag}",
            "name": f"LAN {tag}",
            "device": f"pd-lan-{tag}",
            "ipv4": {"mode": "static", "addresses": [f"198.51.{tag}.1/24"]},
            "ipv6": {"mode": "delegated", "router_advertisements": True},
        }
        for tag in tags
    ]
    state.paths.interfaces_path.write_text(
        yaml.safe_dump({"version": 2, "interfaces": [upstream, *downstream]})
    )


def subnet(tag, sla_id, *, suffix=1):
    return {"interface": f"lan-{tag}", "sla_id": sla_id, "suffix": suffix}


def lease(tmp_path, policy):
    path = tmp_path / "lease.json"
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(policy))
    temporary.replace(path)


def status(state):
    return state.status(load_network(state.paths).files).delegation


def test_single_64_pd_renew_renumber_and_expire(pd_vm, tmp_path):
    state = pd_vm
    lease(tmp_path, {"0": ["2001:db8:20::/64"]})
    state.paths.interfaces_path.write_text("version: 2\ninterfaces: []\n")
    state.apply(confirmed=True)
    before_pd = state.history_revisions()[0].identifier
    write_interfaces(
        state,
        [
            {
                "iaid": 0,
                "requested_prefix_length": 64,
                "subnets": [subnet(10, 0, suffix=0)],
            }
        ],
    )
    with pytest.raises(NetworkRiskAcknowledgementRequired):
        state.apply()
    assert not NativePrefixDelegation(Path("/etc/systemd"), 10).installed()
    state.apply(confirmed=True)
    revisions = state.history_revisions()

    network = "2001:db8:20:"
    wait_for(lambda: status(state) and status(state).state == "bound")
    wait_for(lambda: any(ip.startswith(network) for ip in addresses("vlan10", CLIENT)))
    assert status(state).ra == "active"
    ipv4 = wait_for(
        lambda: next((ip for ip in addresses(WAN) if ip.startswith("192.0.2.")), None)
    )
    assert ipv4.startswith("192.0.2.")
    wan_ll = next(ip for ip in addresses(WAN) if ip.startswith("fe80:"))
    ns(
        ISP,
        "ip",
        "-6",
        "route",
        "replace",
        "2001:db8:20::/64",
        "via",
        wan_ll,
        "dev",
        "isp",
    )
    wait_for(
        lambda: (
            ns(
                CLIENT,
                "ping",
                "-6",
                "-c",
                "1",
                "-W",
                "1",
                "2001:db8:ffff::1",
                check=False,
            ).returncode
            == 0
        )
    )
    wait_for(lambda: any(item["message"] == 5 for item in _wire(tmp_path)))
    messages = _wire(tmp_path)
    assert any(
        item["hints"] == {"0": [64]} for item in messages if item["message"] == 1
    )
    assert all(not item.get("ia_na") for item in messages)
    assert len({item["duid"] for item in messages}) == 1
    assert messages[0]["duid"].startswith("00:03:00:01:")
    assert not any(item["hints"] == {} for item in messages)
    lease(
        tmp_path,
        {
            "0": ["2001:db8:21::/64"],
            "lifetime": 14,
            "alternate": True,
            "ignore": [5],
        },
    )
    wait_for(
        lambda: any(ip.startswith("2001:db8:21:") for ip in addresses("vlan10", CLIENT))
    )
    wait_for(lambda: not any(ip.startswith(network) for ip in addresses("kv-pd-lan10")))
    assert any(item["message"] == 6 for item in _wire(tmp_path))
    lease(tmp_path, {})
    wait_for(
        lambda: (
            not any(ip.startswith("2001:db8:21:") for ip in addresses("kv-pd-lan10"))
        )
    )
    wait_for(lambda: status(state).state == "expired")
    assert state.history_revisions() == revisions
    state.rollback(before_pd, confirmed=True)
    assert status(state) is None
    assert not NativePrefixDelegation(Path("/etc/systemd"), 10).installed()


def _wire(tmp_path):
    path = tmp_path / "wire.jsonl"
    if not path.exists():
        return []
    return [
        json.loads(line) for line in path.read_text().splitlines() if line.endswith("}")
    ]


def test_multiple_associations_prefixes_and_restart(pd_vm, tmp_path, monkeypatch):
    state = pd_vm
    write_interfaces(
        state,
        [
            {
                "iaid": 10,
                "requested_prefix_length": 56,
                "subnets": [subnet(10, 1), subnet(20, 2)],
            },
            {"iaid": 20, "requested_prefix_length": 60, "subnets": [subnet(30, 4)]},
        ],
        tags=(10, 20, 30),
        prefix_only=False,
    )
    lease(
        tmp_path,
        {
            "10": ["2001:db8:1200::/56", "2001:db8:1300::/56"],
            "address": "2001:db8:ffff::2",
        },
    )
    state.apply(confirmed=True)
    wait_for(lambda: status(state).state == "partially delegated")
    wait_for(
        lambda: {"2001:db8:1200:1::1", "2001:db8:1300:1::1"} <= addresses("kv-pd-lan10")
    )
    wait_for(
        lambda: {"2001:db8:1200:2::1", "2001:db8:1300:2::1"} <= addresses("kv-pd-lan20")
    )
    wait_for(lambda: "2001:db8:ffff::2" in addresses(WAN))
    assert any(item.get("ia_na") for item in _wire(tmp_path))
    lease(
        tmp_path,
        {
            "10": ["2001:db8:1200::/56", "2001:db8:1300::/56"],
            "20": ["2001:db8:1400::/60"],
            "address": "2001:db8:ffff::2",
        },
    )
    wait_for(lambda: "2001:db8:1400:4::1" in addresses("kv-pd-lan30"))
    revisions = state.history_revisions()
    run("systemctl", "stop", SERVICE)
    assert status(state).state == "service unavailable"
    run("systemctl", "start", SERVICE)
    wait_for(lambda: status(state).state == "bound")
    ns(ISP, "ip", "link", "set", "isp", "down")
    wait_for(
        lambda: (
            not any(ip.startswith("2001:db8:1400:") for ip in addresses("kv-pd-lan30"))
        )
    )
    ns(ISP, "ip", "link", "set", "isp", "up")
    wait_for(lambda: status(state).state == "bound")
    run("systemctl", "restart", "systemd-networkd")
    wait_for(lambda: status(state).state == "bound")
    assert state.history_revisions() == revisions

    assert run("systemctl", "is-enabled", SERVICE).stdout.strip() == "enabled"

    applied = state.store.get_domain_state("network")
    services = NativePrefixDelegation(Path("/etc/systemd"), 10)
    previous_files = services.installed()
    changed = yaml.safe_load(state.paths.interfaces_path.read_text())
    changed["interfaces"][0]["ipv6"]["delegations"][0]["requested_prefix_length"] = 55
    state.paths.interfaces_path.write_text(yaml.safe_dump(changed))

    def fail_recording(*args, **kwargs):
        assert services.installed() != previous_files
        run("systemctl", "is-active", SERVICE)
        raise RuntimeError("injected applied-state recording failure")

    with monkeypatch.context() as patch:
        patch.setattr(state.store, "record_successful_apply", fail_recording)
        with pytest.raises(
            RuntimeError, match="injected applied-state recording failure"
        ):
            state.apply(confirmed=True)
    assert services.installed() == previous_files
    assert state.store.get_domain_state("network") == applied
    wait_for(lambda: status(state).state == "bound")
