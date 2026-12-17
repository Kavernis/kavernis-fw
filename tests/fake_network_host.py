"""Deterministic in-memory stand-in for the kernel link table and networkd.

Tests install :meth:`FakeNetworkHost.run` in place of ``subprocess.run``. The
model answers exactly the ``ip``/``networkctl`` invocations the networkd
backend issues and fails the test on anything else; no command reaches the
host.

Only the behaviour the backend relies on is modelled, following what the
Debian 13 VM suite observes with systemd-networkd 257: a reload creates the
bridges and stacked VLANs named by the installed artifacts, never deletes a
link, never replaces a link that already holds a name, and the kernel refuses a
second VLAN with the same parent and ID.
"""

import json
import subprocess
from collections.abc import Callable, Collection
from pathlib import Path
from typing import Any

from kavernis.backends.network_runtime import NetworkRuntimeSnapshot, RuntimeLink

Hook = Callable[[list[str], dict[str, Any]], "subprocess.CompletedProcess[str] | None"]

INSPECT = ["ip", "-j", "-d", "link", "show", "dev"]
DUMP = ["ip", "-j", "-d", "link", "show"]
DELETE = ["ip", "link", "delete", "dev"]
RELOAD = ["networkctl", "reload"]
STATUS = ["networkctl", "--json=short", "status", "--all"]


def inspect(name: str) -> list[str]:
    return [*INSPECT, name]


def delete(name: str) -> list[str]:
    return [*DELETE, name]


def detach(name: str) -> list[str]:
    return ["ip", "link", "set", "dev", name, "nomaster"]


class FakeNetworkHost:
    def __init__(
        self,
        directory: Path | None = None,
        physical: tuple[str, ...] = (),
        fallback: Callable[..., Any] | None = None,
    ) -> None:
        self.directory = directory  # networkd artifacts read by a reload
        self.fallback = fallback  # receives commands other than ip/networkctl
        self.links: dict[str, dict[str, Any]] = {}
        self.calls: list[list[str]] = []
        # A hook sees every command first. It may change the host, raise, or
        # return a result that replaces the modelled behaviour.
        self.hooks: list[Hook] = []
        self.loaded: dict[str, tuple[str, frozenset[str]]] = {}
        self.status_lag = 0  # status reports that still list a deleted link
        self._retiring: dict[str, int] = {}
        self._next_ifindex = 1
        for name in physical:
            self.add(name)

    def add(self, name: str, **fields: Any) -> dict[str, Any]:
        assert name not in self.links, f"link {name} already exists"
        link = {"ifindex": self._next_ifindex, "ifname": name, **fields}
        self._next_ifindex = max(self._next_ifindex, link["ifindex"]) + 1
        self.links[name] = link
        return link

    def add_vlan(
        self, name: str, parent: str, tag: int, **fields: Any
    ) -> dict[str, Any]:
        return self.add(
            name,
            link=parent,
            linkinfo={
                "info_kind": "vlan",
                "info_data": {"protocol": "802.1Q", "id": tag},
            },
            **fields,
        )

    def add_bridge(self, name: str, stp: bool = True, **fields: Any) -> dict[str, Any]:
        return self.add(
            name,
            linkinfo={"info_kind": "bridge", "info_data": {"stp_state": int(stp)}},
            **fields,
        )

    def remove(self, name: str) -> None:
        """Delete a link the way the kernel does, including its side effects."""
        del self.links[name]
        if self.status_lag:
            self._retiring[name] = self.status_lag
        for link in list(self.links.values()):
            if link.get("master") == name:
                del link["master"]
            if link.get("link") == name and "link_netnsid" not in link:
                if link["ifname"] in self.links:
                    self.remove(link["ifname"])

    def deletions(self) -> list[str]:
        return [call[-1] for call in self.calls if call[:4] == DELETE]

    def mutations(self) -> list[list[str]]:
        return [call for call in self.calls if call[:2] == ["ip", "link"]]

    def run(self, arguments: list[str], **kwargs: Any) -> Any:
        if arguments[0] not in ("ip", "networkctl"):
            if self.fallback is None:
                raise AssertionError(f"unexpected command: {arguments}")
            return self.fallback(arguments, **kwargs)
        self.calls.append(list(arguments))
        for hook in list(self.hooks):
            result = hook(arguments, kwargs)
            if result is not None:
                return self._finish(result, kwargs)
        return self._finish(self._execute(arguments), kwargs)

    def _finish(
        self, result: "subprocess.CompletedProcess[str]", kwargs: dict[str, Any]
    ) -> "subprocess.CompletedProcess[str]":
        if result.returncode and kwargs.get("check"):
            raise subprocess.CalledProcessError(
                result.returncode, result.args, result.stdout, result.stderr
            )
        return result

    def _execute(self, arguments: list[str]) -> "subprocess.CompletedProcess[str]":
        def done(
            code: int = 0, stdout: str = "", stderr: str = ""
        ) -> "subprocess.CompletedProcess[str]":
            return subprocess.CompletedProcess(arguments, code, stdout, stderr)

        if arguments == DUMP:
            return done(stdout=json.dumps(list(self.links.values())))
        if arguments[:-1] == INSPECT:
            link = self._resolve(arguments[-1])
            if link is None:
                return done(1, stderr=f'Device "{arguments[-1]}" does not exist.')
            return done(stdout=json.dumps([link]))
        if arguments[:-1] == DELETE:
            link = self._resolve(arguments[-1])
            if link is None:
                return done(1, stderr=f'Cannot find device "{arguments[-1]}"')
            self.remove(link["ifname"])
            return done()
        if len(arguments) == 6 and arguments == detach(arguments[4]):
            link = self._resolve(arguments[4])
            if link is None:
                return done(1, stderr=f'Cannot find device "{arguments[4]}"')
            link.pop("master", None)
            return done()
        if arguments == RELOAD:
            self.reload()
            return done()
        if arguments == STATUS:
            names = [link["ifname"] for link in self.links.values()]
            for name, remaining in list(self._retiring.items()):
                names.append(name)
                if remaining == 1:
                    del self._retiring[name]
                else:
                    self._retiring[name] = remaining - 1
            return done(
                stdout=json.dumps({"Interfaces": [{"Name": name} for name in names]})
            )
        raise AssertionError(f"unexpected command: {arguments}")

    def _resolve(self, name: str) -> dict[str, Any] | None:
        # iproute2 also accepts an alternative name wherever it takes ``dev``.
        return next(
            (
                link
                for link in self.links.values()
                if name in (link["ifname"], *link.get("altnames", []))
            ),
            None,
        )

    def reload(self) -> None:
        """Bring the link table up to the installed artifacts, as v257 does."""
        assert self.directory is not None, "reload needs an artifact directory"
        netdevs: dict[str, dict[str, str]] = {}
        networks: dict[str, tuple[Path, list[tuple[str, str]]]] = {}
        if self.directory.exists():
            for path in sorted(self.directory.glob("10-kavernis-*")):
                pairs = [
                    (key, value)
                    for key, _, value in (
                        line.partition("=") for line in path.read_text().splitlines()
                    )
                    if value
                ]
                name = dict(pairs).get("Name")
                if name is None:
                    continue
                if path.suffix == ".netdev":
                    netdevs[name] = dict(pairs)
                elif path.suffix == ".network":
                    networks[name] = (path, pairs)

        for name, netdev in netdevs.items():
            if netdev.get("Kind") != "bridge":
                continue
            stp = netdev["STP"] == "yes"
            if name not in self.links:
                self.add_bridge(name, stp)
            elif self.links[name].get("linkinfo", {}).get("info_kind") == "bridge":
                self.links[name]["linkinfo"]["info_data"]["stp_state"] = int(stp)
        for parent, (_, pairs) in networks.items():
            if parent not in self.links:
                continue
            for key, name in pairs:
                if key != "VLAN" or name in self.links or name not in netdevs:
                    continue
                tag = int(netdevs[name]["Id"])
                if not any(
                    link.get("link") == parent
                    and link.get("linkinfo", {}).get("info_data", {}).get("id") == tag
                    for link in self.links.values()
                ):
                    self.add_vlan(name, parent, tag)
        for name, (_, pairs) in networks.items():
            bridge = self.links.get(dict(pairs).get("Bridge", ""))
            if (
                name in self.links
                and bridge is not None
                and bridge.get("linkinfo", {}).get("info_kind") == "bridge"
            ):
                self.links[name].setdefault("master", bridge["ifname"])
        self.loaded = {
            name: (
                str(path),
                frozenset(value for key, value in pairs if key == "Address"),
            )
            for name, (path, pairs) in networks.items()
        }


class FakeHostRuntime:
    """Runtime inspector reporting the fake host instead of Linux."""

    def __init__(self, host: FakeNetworkHost) -> None:
        self.host = host

    def inspect(
        self, timeout: float, ethernet: Collection[str] = ()
    ) -> NetworkRuntimeSnapshot:
        links = []
        for link in self.host.links.values():
            info = link.get("linkinfo", {})
            data = info.get("info_data", {})
            path, addresses = self.host.loaded.get(link["ifname"], (None, frozenset()))
            links.append(
                RuntimeLink(
                    link["ifname"],
                    info.get("info_kind"),
                    link.get("link") if "link_netnsid" not in link else None,
                    data.get("id"),
                    link.get("master"),
                    bool(data["stp_state"]) if "stp_state" in data else None,
                    addresses=addresses,
                    configured_static_addresses=addresses,
                    network_file=path,
                    setup_state="configured" if path else "unmanaged",
                    ifindex=link["ifindex"],
                )
            )
        return NetworkRuntimeSnapshot(tuple(links))
