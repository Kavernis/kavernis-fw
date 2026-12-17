"""IPv6 RA policy, native ownership, and shared reconciler regressions."""

from dataclasses import replace

import pytest
from kavernis.backends import dhcpv6_pd as native
from kavernis.backends import pd_runtime as runtime
from kavernis.config.addressing import IPv6Config
from kavernis.core.network import plan_network
from network_helpers import desired, interface, physical
from pd_fakes import FakeKernel, install_kernel, pd_backend

ULA = "fd12:3456:789a:10::/64"
ADDRESS = "fd12:3456:789a:10::1/64"
GLOBAL_ADDRESS = "2001:db8:20::1/64"
NIC = physical("lan-nic", "eth1")


def config(ra=True, addresses=(ADDRESS,), mode="static"):
    value = {"mode": mode, "router_advertisements": ra}
    if addresses:
        value["addresses"] = list(addresses)
    return value


def plan(ra=True, addresses=(ADDRESS,)):
    return plan_network(
        desired([NIC], [interface(device="lan-nic", ipv6=config(ra, addresses))])
    )


@pytest.mark.parametrize("ra", [False, {"enabled": False}])
def test_ra_disabled_has_no_service_or_networkd_ra_flag(ra):
    candidate = plan(ra)
    assert not candidate.services
    assert "IPv6SendRA" not in candidate.files["10-kavernis-lan-nic.network"]


def test_shorthand_derives_and_deduplicates_prefixes():
    candidate = plan(addresses=(GLOBAL_ADDRESS, ADDRESS, "fd12:3456:789a:10::2/64"))
    reordered = plan(addresses=(ADDRESS, "fd12:3456:789a:10::2/64", GLOBAL_ADDRESS))
    assert candidate.services == reordered.services
    assert set(candidate.services) == {
        native.EVENT,
        native.POLICY,
        native.RECONCILER_UNIT,
        native.RA_UNIT,
    }
    resolved = native.policy_of(candidate.services)
    assert resolved.device is None
    assert not resolved.associations
    (lan,) = resolved.advertisements
    assert [item.network for item in lan.prefixes] == ["2001:db8:20::/64", ULA]
    assert all(item.autonomous and item.on_link for item in lan.prefixes)
    lan_file = candidate.files["10-kavernis-lan-nic.network"]
    assert "IPv6SendRA=no" in lan_file
    assert "IPv6Forwarding" not in lan_file


@pytest.mark.parametrize(
    "ra",
    [
        1,
        "true",
        {"foo": True},
        {"enabled": False, "router_lifetime": 0},
        {"prefixes": []},
        {"prefixes": [{"prefix": ULA}, {"prefix": ULA}]},
        {"prefixes": [{"prefix": "fd12:3456:789a:11::/64"}]},
        {"prefixes": [{"prefix": ADDRESS}]},
        {"prefixes": [{"prefix": ULA, "autonomous": False, "on_link": False}]},
        {
            "prefixes": [
                {"prefix": ULA, "valid_lifetime": 1200, "preferred_lifetime": 1201}
            ]
        },
        {"prefixes": [{"prefix": ULA, "valid_lifetime": -1}]},
        {"prefixes": [{"prefix": ULA, "valid_lifetime": 4294967295}]},
        {"prefixes": [{"prefix": ULA, "preferred_lifetime": "1000"}]},
        {"router_lifetime": -1},
        {"router_lifetime": 599},
        {"router_lifetime": 9001},
        {"router_lifetime": True},
        {"router_lifetime": 0.0},
        {"router_lifetime": "1800"},
        {"dns": {"servers": ["192.0.2.1"]}},
        {"dns": {"servers": ["::1"]}},
        {"dns": {"servers": ["ff02::1"]}},
        {"dns": {"servers": ["fe80::1%eth1"]}},
        {"dns": {"servers": ["fd00::1", "fd00:0::1"]}},
        {"dns": {"servers": [1]}},
        {"dns": {"search_domains": ["a.example", "A.example."]}},
        {"dns": {"search_domains": ["a_unsafe.example"]}},
        {"dns": {"search_domains": ["a..example"]}},
        {"dns": {"search_domains": ["école.example"]}},
    ],
)
def test_invalid_ra_policy(ra):
    with pytest.raises(ValueError):
        IPv6Config.model_validate(config(ra))


@pytest.mark.parametrize("mode", ["disabled", "slaac", "dhcp6"])
def test_ra_requires_lan_addressing_mode(mode):
    with pytest.raises(ValueError, match="requires mode static or delegated"):
        IPv6Config.model_validate(config(True, (), mode=mode))


def test_non_64_requires_explicit_on_link_policy():
    prefix = "fd12:3456:789a:10::/80"
    addresses = (ADDRESS.replace("/64", "/80"),)
    with pytest.raises(ValueError, match="autonomous IPv6 RA requires a /64"):
        plan(addresses=addresses)
    ra = {"prefixes": [{"prefix": prefix, "autonomous": False}]}
    (policy,) = native.policy_of(plan(ra, addresses).services).advertisements
    (on_link,) = policy.prefixes
    assert on_link.on_link and not on_link.autonomous


def test_prefix_ownership_conflict_on_multiple_lans():
    with pytest.raises(ValueError, match="overlaps static IPv6 addressing on other"):
        plan_network(
            desired(
                [NIC, physical("other-nic", "eth2")],
                [
                    interface(device="lan-nic", ipv6=config()),
                    interface(
                        "other",
                        "other-nic",
                        ipv6=config(False, ("fd12:3456:789a:10::2/64",)),
                    ),
                ],
            )
        )


def test_service_lifecycle_without_dhcpcd_or_forwarding(tmp_path, monkeypatch):
    backend, systemd = pd_backend(tmp_path)
    backend.host.forwarding.write_text("0")
    backend.host.executable = lambda path: path == "/usr/sbin/radvd"
    systemd.listed_files = ["dhcpcd.service enabled enabled"]
    systemd.listed_units = ["dhcpcd.service loaded active running dhcpcd"]
    monkeypatch.setattr(backend, "verify_ra_config", lambda policy: None)
    prepared = plan().services
    backend.prepare(prepared, {})
    wanted = {name: text.encode() for name, text in prepared.items()}
    monkeypatch.setattr(backend, "_event", lambda action: None)
    backend.install(wanted)
    backend.activate(wanted)
    assert systemd.names("start") == [native.RECONCILER_SERVICE, native.RA_SERVICE]
    assert not backend.observe(wanted)
    systemd.active[native.RA_SERVICE] = "active"
    backend.quiesce(wanted, wanted)
    assert native.RA_SERVICE not in systemd.names("stop")
    systemd.listed_files.append("radvd.service enabled enabled")
    with pytest.raises(native.PrefixDelegationError, match="radvd.service"):
        backend.prepare(prepared, wanted)


@pytest.fixture
def kernel(tmp_path, monkeypatch):
    kernel = FakeKernel(radvd_pid=4242)
    runtime_dir = tmp_path / "run"
    install_kernel(monkeypatch, kernel, runtime_dir, tmp_path / "var")
    link = kernel.add_link("eth1")
    link["addr_info"].append(
        {
            "local": ADDRESS.split("/")[0],
            "prefixlen": 64,
            "scope": "global",
            "valid_life_time": runtime.INFINITE,
            "preferred_life_time": runtime.INFINITE,
        }
    )
    kernel.add_link("eth0")
    return kernel


def test_static_ra_waits_for_dad_and_reads_only_configured_addresses(
    kernel, monkeypatch
):
    policy = native.policy_of(plan().services)
    address = kernel.links["eth1"]["addr_info"][-1]
    address["tentative"] = True
    runtime.reconcile_once(policy)
    path = runtime.RUNTIME / "radvd.conf"
    assert f"prefix {ULA}" not in path.read_text()
    address.pop("tentative")
    address["local"] = "fd12:3456:789a:10::2"
    runtime.reconcile_once(policy)
    assert f"prefix {ULA}" not in path.read_text()
    address["local"] = ADDRESS.split("/")[0]
    runtime.reconcile_once(policy)
    original = path.read_text()
    assert f"prefix {ULA}" in original
    assert "DecrementLifetimes off;" in original
    kernel.now += 60
    runtime.reconcile_once(policy)
    assert path.read_text() == original
    path.write_text("externally modified\n")
    runtime.reconcile_once(policy)
    assert path.read_text() == original
    assert not kernel.calls_of("/usr/sbin/ip", "-6", "address")


def test_router_default_tracks_routes_without_touching_static_lifetimes(
    kernel, monkeypatch
):
    policy = native.policy_of(plan({"router_lifetime": "auto"}).services)
    connected = kernel.routes(None).connected
    route = runtime.Routes(connected, False, frozenset({"eth0"}))
    monkeypatch.setattr(runtime, "route_snapshot", lambda _wan: route)
    runtime.reconcile_once(policy)
    path = runtime.RUNTIME / "radvd.conf"
    assert "AdvDefaultLifetime 1800;" in path.read_text()
    kernel.links["eth0"]["flags"] = ["UP"]
    runtime.reconcile_once(policy)
    assert "AdvDefaultLifetime 0;" in path.read_text()
    assert "AdvPreferredLifetime 3600;" in path.read_text()
    explicit = native.policy_of(plan({"router_lifetime": 3600}).services)
    runtime.reconcile_once(explicit)
    assert "AdvDefaultLifetime 3600;" in path.read_text()
    route = replace(route, forwarding=False)
    runtime.reconcile_once(explicit)
    assert "AdvDefaultLifetime 0;" in path.read_text()


def test_release_is_bounded_and_never_advertised_on_replacement_link(kernel):
    initial = native.policy_of(plan().services)
    runtime.reconcile_once(initial)
    path = runtime.RUNTIME / "radvd.conf"
    other = native.policy_of(plan(addresses=(GLOBAL_ADDRESS,)).services)
    runtime.reconcile_once(other)
    assert f"prefix {ULA}" in path.read_text()
    assert "AdvPreferredLifetime 0;" in path.read_text()
    kernel.add_link("eth1")
    runtime.reconcile_once(other)
    assert f"prefix {ULA}" not in path.read_text()
    kernel.now += runtime.DEPRECATION_WINDOW
    runtime.reconcile_once(other)
    state, _ = runtime.peek_state()
    assert not state.deprecated


def test_route_snapshot_normalizes_ipv6_host_routes(tmp_path, monkeypatch):
    forwarding = tmp_path / "forwarding"
    forwarding.write_text("0")
    monkeypatch.setattr(runtime, "FORWARDING", forwarding)
    monkeypatch.setattr(
        runtime,
        "command",
        lambda *args: (
            """[
          {"dst":"fd12:3456:789a:10::1","dev":"eth1","protocol":"kernel"},
          {"dst":"default","dev":"eth0","flags":[]}
        ]"""
        ),
    )
    routes = runtime.route_snapshot(None)
    assert routes.connected == {("eth1", f"{ADDRESS.split('/')[0]}/128")}
    assert routes.default_devices == {"eth0"}
    assert not routes.forwarding


def test_pd_status_uses_effective_router_policy_when_operator_disables_it():
    policy = runtime.Policy(
        "wan",
        "eth0",
        "auto",
        None,
        True,
        "0" * 20,
        (),
        ("eth1",),
        (runtime.Advertisement("lan", "eth1", (), 0, (), ()),),
    )
    radvd = {"ActiveState": "active"}
    state = runtime.State(
        ra=runtime.RaRecord(
            "key",
            1.0,
            (("eth1", ULA),),
            True,
            router_lifetimes=(("eth1", 0),),
        )
    )
    result = native._ra_label(
        policy,
        radvd,
        state,
        {("eth1", ULA)},
        {("eth1", ULA)},
        True,
        runtime.Routes(frozenset(), True),
    )
    assert result == (
        "configured and loaded; no positive router lifetime under the applied RA policy"
    )
