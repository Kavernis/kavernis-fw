"""Deterministic fakes for the DHCPv6-PD backend and runtime unit tests.

Nothing here touches the host: systemd, the kernel's addresses and routes, and
the files radvd and dhcpcd would read are all simulated in memory or in a
temporary directory.
"""

import json
import struct
import subprocess
from dataclasses import dataclass, field
from fnmatch import fnmatch
from ipaddress import IPv6Address, IPv6Interface
from pathlib import Path
from typing import Any

from kavernis.backends import pd_runtime
from kavernis.backends.dhcpv6_pd import (
    ARTIFACTS,
    HostChecks,
    PrefixDelegationBackend,
    PrefixDelegationPaths,
)


def completed(args, stdout="", returncode=0, stderr=""):
    return subprocess.CompletedProcess(list(args), returncode, stdout, stderr)


class FakeSystemd:
    """The systemctl and systemd-analyze surface the backend uses."""

    def __init__(self, paths: PrefixDelegationPaths) -> None:
        self.paths = paths
        self.calls: list[tuple[str, ...]] = []
        self.active: dict[str, str] = {}
        self.listed_units: list[str] = []
        self.listed_files: list[str] = []
        self.foreign_fragment: dict[str, str] = {}
        self.drop_ins: dict[str, str] = {}
        self.fail: dict[tuple[str, ...], Exception] = {}
        self.main_pid = 0
        self.main_start_us = 0
        self.analyze_result = completed([], returncode=0)

    def run(self, *args: str, check: bool = True):
        self.calls.append(args)
        for prefix, error in self.fail.items():
            if args[: len(prefix)] == prefix:
                raise error
        command = args[0]
        if command == "show":
            name = args[-1]
            known = {
                path.name: path
                for path in (self.paths.path(key) for key in ARTIFACTS)
                if path.exists()
            }
            fragment = self.foreign_fragment.get(name) or str(known.get(name, ""))
            stdout = (
                f"FragmentPath={fragment}\nDropInPaths={self.drop_ins.get(name, '')}\n"
            )
            if "MainPID" in args:
                stdout = (
                    f"ActiveState={self.active.get(name, 'inactive')}\n"
                    f"MainPID={self.main_pid}\n"
                    f"ExecMainStartTimestampMonotonic={self.main_start_us}\n"
                )
            return completed(args, stdout)
        if command == "is-active":
            return completed(args, self.active.get(args[-1], "inactive") + "\n")
        if command in ("list-units", "list-unit-files"):
            patterns = [arg for arg in args[1:] if not arg.startswith("--")]
            lines = self.listed_units if command == "list-units" else self.listed_files
            return completed(
                args,
                "\n".join(
                    line
                    for line in lines
                    if any(fnmatch(line.split()[0], pattern) for pattern in patterns)
                ),
            )
        if command == "start":
            self.active[args[-1]] = "active"
        elif command == "stop":
            self.active[args[-1]] = "inactive"
        return completed(args)

    def analyze_verify(self, *paths: str):
        self.calls.append(("systemd-analyze", "verify", *paths))
        return self.analyze_result

    def names(self, command: str) -> list[str]:
        return [call[-1] for call in self.calls if call[0] == command]


def fake_host(tmp_path: Path) -> HostChecks:
    forwarding = tmp_path / "forwarding"
    forwarding.write_text("1\n")
    proc = tmp_path / "proc"
    proc.mkdir(exist_ok=True)
    return HostChecks(
        forwarding=forwarding,
        proc=proc,
        executable=lambda program: True,
        user_exists=lambda name: True,
        wan=lambda device: None,
    )


def pd_paths(tmp_path: Path) -> PrefixDelegationPaths:
    return PrefixDelegationPaths(
        tmp_path / "etc-kavernis-pd", tmp_path / "etc-system", tmp_path / "var-lib-pd"
    )


def pd_backend(tmp_path: Path) -> tuple[PrefixDelegationBackend, FakeSystemd]:
    paths = pd_paths(tmp_path)
    paths.units.mkdir(mode=0o755, parents=True, exist_ok=True)
    systemd = FakeSystemd(paths)
    backend = PrefixDelegationBackend(
        paths, 1, systemd=systemd, host=fake_host(tmp_path)
    )
    backend.client_ready = lambda: True  # type: ignore[method-assign]
    return backend, systemd


@dataclass
class FakeKernel:
    """Addresses, links and routes behind ``ip``, and the systemd calls made."""

    links: dict[str, dict[str, Any]] = field(default_factory=dict)
    commands: list[tuple[str, ...]] = field(default_factory=list)
    upstream_default: bool = True
    fail_commands: set[tuple[str, ...]] = field(default_factory=set)
    radvd_pid: int | None = None
    # Seconds since radvd (re)started, as systemd reports it.
    radvd_age: float = 100.0
    configtest_fails: bool = False
    next_ifindex: int = 2
    # Prefix routes that exist even though no owned address creates them.
    extra_routes: set[tuple[str, str]] = field(default_factory=set)
    # Addresses that stay tentative (DAD pending) until released.
    tentative: set[str] = field(default_factory=set)
    now: int = 1000

    def add_link(self, name: str, *, link_local: bool = True, **extra: Any) -> dict:
        link = {
            "ifindex": self.next_ifindex,
            "ifname": name,
            "flags": ["LOWER_UP", "UP"],
            "addr_info": [],
            **extra,
        }
        self.next_ifindex += 1
        if link_local:
            link["addr_info"].append(
                {
                    "local": "fe80::201",
                    "prefixlen": 64,
                    "scope": "link",
                    "valid_life_time": 4294967295,
                    "preferred_life_time": 4294967295,
                }
            )
        self.links[name] = link
        return link

    def snapshot(self) -> dict[str, dict[str, Any]]:
        return json.loads(json.dumps(self.links))

    def routes(self, wan: str) -> pd_runtime.Routes:
        connected = {
            (name, str(IPv6Interface((item["local"], item["prefixlen"])).network))
            for name, link in self.links.items()
            for item in link["addr_info"]
            if item["scope"] == "global" and item["local"] not in self.tentative
        } | self.extra_routes
        return pd_runtime.Routes(frozenset(connected), self.upstream_default)

    def run(self, *args: str) -> str:
        self.commands.append(args)
        if args in self.fail_commands:
            raise subprocess.CalledProcessError(2, args, stderr="injected failure")
        if args[:3] == ("/usr/sbin/ip", "-6", "address"):
            self._address(args)
        elif args[0] == "/usr/sbin/radvd":
            if self.configtest_fails:
                raise subprocess.CalledProcessError(1, args, stderr="bad config")
        elif args[:3] == ("/usr/bin/systemctl", "show", "-p"):
            return f"{self.radvd_pid or 0}\n"
        return ""

    def _address(self, args: tuple[str, ...]) -> None:
        action, address, _, device = args[3:7]
        link = self.links[device]
        interface = IPv6Interface(address)
        existing = [
            item
            for item in link["addr_info"]
            if item["local"] == str(interface.ip)
            and item["prefixlen"] == interface.network.prefixlen
        ]
        if action == "del":
            if not existing:
                raise subprocess.CalledProcessError(2, args, stderr="missing")
            link["addr_info"].remove(existing[0])
            return
        fields = dict(zip(args[7::2], args[8::2], strict=False))
        valid = fields["valid_lft"]
        preferred = fields["preferred_lft"]
        item = {
            "local": str(interface.ip),
            "prefixlen": interface.network.prefixlen,
            "scope": "global",
            "protocol": fields["proto"],
            "valid_life_time": 4294967295 if valid == "forever" else int(valid),
            "preferred_life_time": (
                4294967295 if preferred == "forever" else int(preferred)
            ),
        }
        if str(interface.ip) in self.tentative:
            item["tentative"] = True
        if action == "add":
            if existing:
                raise subprocess.CalledProcessError(2, args, stderr="exists")
            link["addr_info"].append(item)
        else:
            if not existing:
                raise subprocess.CalledProcessError(2, args, stderr="missing")
            link["addr_info"][link["addr_info"].index(existing[0])] = item

    def installed(self, device: str) -> list[str]:
        return [
            f"{item['local']}/{item['prefixlen']}"
            for item in self.links[device]["addr_info"]
            if item["scope"] == "global"
        ]

    def calls_of(self, *prefix: str) -> list[tuple[str, ...]]:
        return [call for call in self.commands if call[: len(prefix)] == prefix]

    def advance(self, seconds: int) -> None:
        """Let time pass: lifetimes count down and expired addresses disappear."""
        self.now += seconds
        for link in self.links.values():
            for item in list(link["addr_info"]):
                if item["scope"] != "global":
                    continue
                for name in ("valid_life_time", "preferred_life_time"):
                    if item[name] != 4294967295:
                        item[name] = max(0, item[name] - seconds)
                if item["valid_life_time"] == 0:
                    link["addr_info"].remove(item)

    def finish_dad(self, address: str) -> None:
        self.tentative.discard(address)
        for link in self.links.values():
            for item in link["addr_info"]:
                if item["local"] == address:
                    item.pop("tentative", None)


def install_kernel(monkeypatch, kernel: FakeKernel, runtime_dir: Path, state_root=None):
    """Point the runtime module at a temporary host."""
    runtime_dir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(pd_runtime, "RUNTIME", runtime_dir)
    if state_root is not None:
        monkeypatch.setattr(pd_runtime, "STATE_ROOT", state_root)
    monkeypatch.setattr(pd_runtime, "command", lambda *args: kernel.run(*args))
    monkeypatch.setattr(pd_runtime, "link_snapshot", kernel.snapshot)
    monkeypatch.setattr(pd_runtime, "route_snapshot", kernel.routes)
    monkeypatch.setattr(pd_runtime, "now", lambda: kernel.now)
    monkeypatch.setattr(
        pd_runtime,
        "radvd_main",
        lambda: (kernel.radvd_pid, kernel.radvd_age),
    )


def option(code, contents):
    return struct.pack("!HH", code, len(contents)) + contents


def ia_prefix(prefix, length=56, preferred=50, valid=60, exclude=None, status=None):
    data = struct.pack("!IIB", preferred, valid, length) + IPv6Address(prefix).packed
    if exclude is not None:
        data += option(67, exclude)
    if status is not None:
        data += option(13, struct.pack("!H", status))
    return option(26, data)


def pd_assignment(iaid, *prefixes, status=0):
    data = struct.pack("!III", iaid, 10, 20) + b"".join(prefixes)
    if status:
        data += option(13, struct.pack("!H", status))
    return option(25, data)


def reply(*associations):
    if not associations:
        associations = (
            pd_assignment(
                10, ia_prefix("2001:db8:1200::"), ia_prefix("2001:db8:1300::")
            ),
        )
    return bytes.fromhex("07000000") + b"".join(associations)


def make_policy(*, suffix=1, prefix_only=True, ra=("eth1", "eth2", "eth3")):
    return pd_runtime.Policy(
        upstream="wan",
        device="enp1s0",
        duid="ll",
        raw_duid=None,
        prefix_only=prefix_only,
        scope="0" * 20,
        associations=(
            pd_runtime.Association(
                10,
                56,
                (
                    pd_runtime.Subnet("lan", "eth1", 1, 64, suffix),
                    pd_runtime.Subnet("iot", "eth2", 2, 64, suffix),
                ),
            ),
            pd_runtime.Association(
                20, 60, (pd_runtime.Subnet("lab", "eth3", 4, 64, suffix),)
            ),
        ),
        ra=tuple(ra),
    )
