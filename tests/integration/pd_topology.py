"""Shared fixtures of the Debian VM DHCPv6-PD campaign.

The simulated ISP, the client behind VLANs and the observation helpers live here
so the standard campaign and the reboot scenario build the same topology.
"""

import json
import subprocess
import sys
import time
from contextlib import ExitStack
from pathlib import Path

import pytest
import yaml
from kavernis.backends.dhcpv6_pd import (
    RA_SERVICE,
    RECONCILER_SERVICE,
    SERVICE,
    PrefixDelegationBackend,
    PrefixDelegationPaths,
)
from kavernis.backends.pd_runtime import PROTOCOL
from kavernis.core.network import load_network

HERE = Path(__file__).parent
ISP = "kv-pd-isp"
CLIENT = "kv-pd-client"
WAN = "kv-pd-wan"
TRUNK = "kv-pd-trunk"
UNITS = (SERVICE, RECONCILER_SERVICE, RA_SERVICE)
STATE_DIRECTORIES = (Path("/var/lib/kavernis-pd"), Path("/run/kavernis-pd"))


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
        "80",
        *(arg for unit in UNITS for arg in ("-u", unit)),
        check=False,
    ).stdout
    pytest.fail(f"native state did not converge: {observed}\n{journals}")


def stays(predicate, seconds):
    """Whether ``predicate`` holds at every look during ``seconds``."""
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if not predicate():
            return False
        time.sleep(0.5)
    return predicate()


def addresses(name, namespace=None):
    cmd = ["ip", "-j", "address", "show", "dev", name]
    result = ns(namespace, *cmd) if namespace else run(*cmd)
    return {
        addr["local"]
        for addr in json.loads(result.stdout)[0]["addr_info"]
        if not (addr.get("tentative") or addr.get("dadfailed"))
    }


def tentative(name):
    result = run("ip", "-j", "address", "show", "dev", name)
    return {
        addr["local"]
        for addr in json.loads(result.stdout)[0]["addr_info"]
        if addr.get("tentative")
    }


def owned(name):
    """Addresses Kavernis installed (iproute2 shows the protocol in hex)."""
    result = run("ip", "-j", "address", "show", "dev", name)
    return {
        addr["local"]
        for addr in json.loads(result.stdout)[0]["addr_info"]
        if str(addr.get("protocol")) in {PROTOCOL, hex(int(PROTOCOL))}
    }


def unit_state(unit):
    return run("systemctl", "is-active", unit, check=False).stdout.strip()


def main_pid(unit):
    return run("systemctl", "show", "-p", "MainPID", "--value", unit).stdout.strip()


def backend():
    return PrefixDelegationBackend(PrefixDelegationPaths(), 10)


def journal(*units, since):
    return run(
        "journalctl",
        "--no-pager",
        "--since",
        since,
        *(arg for unit in units for arg in ("-u", unit)),
        check=False,
    ).stdout


def start_capture(interface, seconds):
    return subprocess.Popen(
        [
            "ip",
            "netns",
            "exec",
            CLIENT,
            sys.executable,
            str(HERE / "ra_capture.py"),
            interface,
            str(seconds),
        ],
        stdout=subprocess.PIPE,
        text=True,
    )


def collect(process):
    output, _ = process.communicate(timeout=120)
    assert process.returncode == 0, "router advertisement capture failed"
    return [json.loads(line) for line in output.splitlines() if line]


def advertised(ras, prefix):
    """(valid, preferred) pairs seen for ``prefix`` across the captured RAs."""
    return [
        (item["valid"], item["preferred"])
        for ra in ras
        for item in ra["prefixes"]
        if item["prefix"] == prefix
    ]


def _stop(process):
    process.terminate()
    process.wait(timeout=8)


def build_topology(
    stack: ExitStack, control: Path, *, wan_mac: str | None = None
) -> None:
    """Namespaces, veth peers, the fake ISP and its control files.

    ``control`` holds the ISP's control, wire and DHCPv4 lease files. Everything
    created is removed again when ``stack`` unwinds.
    """
    for network in (ISP, CLIENT):
        run("ip", "netns", "add", network)
        stack.callback(run, "ip", "netns", "delete", network)
        ns(network, "ip", "link", "set", "lo", "up")
    for device, peer, network in ((WAN, "isp", ISP), (TRUNK, "peer", CLIENT)):
        run(
            "ip",
            "link",
            "add",
            device,
            *(("address", wan_mac) if device == WAN and wan_mac else ()),
            "type",
            "veth",
            "peer",
            "name",
            peer,
            "netns",
            network,
        )
        stack.callback(run, "ip", "link", "delete", device, check=False)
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
    ra = control / "isp-radvd.conf"
    ra.write_text(
        "interface isp { AdvSendAdvert on; AdvManagedFlag on; "
        "MinRtrAdvInterval 3; MaxRtrAdvInterval 5; };\n"
    )
    lease_file = control / "lease.json"
    if not lease_file.exists():
        lease_file.write_text("{}\n")
    log = (control / "server.log").open("w")
    stack.callback(log.close)
    for args in (
        ["radvd", "-n", "-C", str(ra), "-p", str(control / "isp.pid")],
        [
            "dnsmasq",
            "--keep-in-foreground",
            "--port=0",
            "--interface=isp",
            "--dhcp-range=192.0.2.10,192.0.2.20,1h",
            "--dhcp-leasefile=" + str(control / "dnsmasq.leases"),
        ],
        [
            sys.executable,
            str(HERE / "pd_test_server.py"),
            "isp",
            str(control / "lease.json"),
            str(control / "wire.jsonl"),
        ],
    ):
        process = subprocess.Popen(
            ["ip", "netns", "exec", ISP, *args],
            stdout=log,
            stderr=log,
        )
        stack.callback(_stop, process)
    forwarding = Path("/proc/sys/net/ipv6/conf/all/forwarding")
    original = forwarding.read_text()
    forwarding.write_text("1")
    stack.callback(forwarding.write_text, original)


def write_interfaces(
    state, associations, *, tags=(10,), prefix_only=True, duid=None, ra=True
):
    upstream = {
        "id": "wan",
        "name": "WAN",
        "device": "pd-wan",
        "ipv4": {"mode": "dhcp"},
        "ipv6": {
            "mode": "dhcp6",
            "duid": duid or {"type": "ll"},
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
            "ipv6": {"mode": "delegated", "router_advertisements": ra},
        }
        for tag in tags
    ]
    state.paths.interfaces_path.write_text(
        yaml.safe_dump({"version": 2, "interfaces": [upstream, *downstream]})
    )


def subnet(tag, sla_id, *, suffix=1):
    return {"interface": f"lan-{tag}", "sla_id": sla_id, "suffix": suffix}


def lease(state, policy):
    path = state.control / "lease.json"
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(policy))
    temporary.replace(path)


def status(state):
    return state.status(load_network(state.paths).files).delegation


def wire(state):
    path = state.control / "wire.jsonl"
    if not path.exists():
        return []
    return [
        json.loads(line) for line in path.read_text().splitlines() if line.endswith("}")
    ]


def apply_three_lans(state, **options):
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
        **options,
    )
    state.apply(confirmed=True)


THREE_LANS = {
    "10": ["2001:db8:1200::/56"],
    "20": ["2001:db8:1400::/60"],
    "lifetime": 600,
}


def bound(state):
    return wait_for(lambda: status(state) and status(state).state == "bound")
