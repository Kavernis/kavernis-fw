"""Observed DHCPv6-PD status: what systemd and the kernel report, not a marker."""

import pytest
from kavernis.backends import dhcpv6_pd as native
from kavernis.backends import pd_runtime as runtime
from pd_fakes import (
    FakeKernel,
    ia_prefix,
    install_kernel,
    make_policy,
    pd_assignment,
    pd_backend,
    reply,
)


@pytest.fixture
def world(monkeypatch, tmp_path):
    backend, systemd = pd_backend(tmp_path)
    kernel = FakeKernel()
    for name in ("enp1s0", "eth1", "eth2", "eth3"):
        kernel.add_link(name)
    kernel.radvd_pid = 4242
    install_kernel(monkeypatch, kernel, tmp_path / "run", tmp_path / "var")
    policy = make_policy()
    for unit in (native.SERVICE, native.RECONCILER_SERVICE, native.RA_SERVICE):
        systemd.active[unit] = "active"
    systemd.main_pid = 4242
    return World(backend, systemd, kernel, policy, tmp_path)


class World:
    def __init__(self, backend, systemd, kernel, policy, tmp_path):
        self.backend = backend
        self.systemd = systemd
        self.kernel = kernel
        self.policy = policy
        self.run = tmp_path / "run"

    def lease(self, *associations):
        self.policy.lease_dir.mkdir(parents=True, exist_ok=True)
        self.policy.lease_file.write_bytes(reply(*associations))

    def acquire(self):
        self.lease(
            pd_assignment(10, ia_prefix("2001:db8:1200::", 56, 3600, 7200)),
            pd_assignment(20, ia_prefix("2001:db8:1400::", 60, 3600, 7200)),
        )
        runtime.reconcile_once(self.policy, "BOUND6")
        # radvd started after the configuration was written.
        record = self.state().ra
        if record is not None:
            self.systemd.main_start_us = int((record.written + 1) * 1e6)

    def state(self):
        return runtime.State.from_json((self.run / "state.json").read_text())

    def status(self):
        return self.backend.observe({native.POLICY: self.policy.to_json().encode()})


def by_iaid(status):
    return {item.iaid: item for item in status.associations}


def test_a_fully_operational_delegation_is_bound_and_says_what_it_verified(world):
    world.acquire()
    status = world.status()
    assert status.state == "bound"
    assert {item.state for item in status.associations} == {"bound"}
    assert status.ra.startswith("configured and loaded")
    assert "default router advertised" in status.ra
    assert "dhcpcd client: active" in status.components
    ia = by_iaid(status)[10]
    assert ia.prefixes[0].startswith("2001:db8:1200::/56 (preferred 3600s, valid 7200s")
    assert ia.allocations == (
        "lan 2001:db8:1200:1::/64 (2001:db8:1200:1::1/64)",
        "iot 2001:db8:1200:2::/64 (2001:db8:1200:2::1/64)",
    )
    assert any("kernel" in item for item in status.verified)
    # Presumptions are stated, never presented as facts.
    assert any("not observable" in item for item in status.assumed)
    assert any("lifetimes are counted locally" in item for item in status.assumed)


def test_a_current_generation_marker_is_not_proof_of_an_operational_delegation(world):
    world.acquire()
    # The kernel loses the address: the recorded state still looks fine.
    world.kernel.links["eth1"]["addr_info"] = [
        item
        for item in world.kernel.links["eth1"]["addr_info"]
        if item["scope"] != "global"
    ]
    status = world.status()
    assert status.state != "bound"
    ia = by_iaid(status)[10]
    assert ia.state == "partially delegated"
    assert any("eth1: waiting: delegated address not installed" in x for x in ia.issues)


def test_a_prefix_missing_from_the_loaded_radvd_configuration_is_not_operational(
    world,
):
    world.acquire()
    state = world.state()
    state.ra = runtime.RaRecord(state.ra.key, state.ra.written, (), True, None, None)
    runtime.save_state(state)
    status = world.status()
    assert status.state != "bound"
    assert status.ra.startswith("configuration pending")
    assert any(
        "not yet announced by radvd" in issue
        for item in status.associations
        for issue in item.issues
    )


def test_radvd_that_has_not_reread_the_configuration_is_not_loaded(world):
    world.kernel.radvd_pid = None  # not running when the configuration is written
    world.acquire()
    world.systemd.main_start_us = 1  # radvd started long before the last write
    status = world.status()
    assert status.ra.startswith("configuration pending")
    assert status.state != "bound"
    # A signal delivered after the write to the same process counts.
    state = world.state()
    state.ra = runtime.RaRecord(
        state.ra.key,
        state.ra.written,
        state.ra.prefixes,
        True,
        4242,
        state.ra.written + 1,
    )
    runtime.save_state(state)
    assert world.status().state == "bound"
    # ...but not one delivered to a process that has since been replaced.
    world.systemd.main_pid = 999
    assert world.status().ra.startswith("configuration pending")


def test_a_stopped_radvd_is_reported_and_degrades_the_delegation(world):
    world.acquire()
    world.systemd.active[native.RA_SERVICE] = "inactive"
    status = world.status()
    assert status.ra.startswith("stopped")
    assert status.state == "degraded"
    assert "radvd: inactive" in status.components


def test_a_stopped_reconciler_degrades_an_otherwise_bound_delegation(world):
    world.acquire()
    world.systemd.active[native.RECONCILER_SERVICE] = "failed"
    status = world.status()
    assert status.state == "degraded"
    assert "reconciler: failed" in status.components


def test_a_stopped_dhcpcd_keeps_the_delegation_and_says_so(world):
    world.acquire()
    world.systemd.active[native.SERVICE] = "inactive"
    status = world.status()
    assert status.state == "bound"
    assert any("dhcpcd client is not running" in note for note in status.notes)


def test_without_a_lease_the_state_is_awaiting_prefix_or_service_unavailable(world):
    assert world.status().state == "awaiting prefix"
    world.systemd.active[native.SERVICE] = "inactive"
    assert world.status().state == "service unavailable"


def test_an_expired_lease_is_reported_as_expired(world):
    world.acquire()
    world.kernel.advance(7201)
    runtime.reconcile_once(world.policy)
    status = world.status()
    assert status.state == "expired"
    assert {item.state for item in status.associations} == {"expired"}
    assert world.kernel.installed("eth1") == []


def test_dad_in_progress_is_converging_not_an_error(world):
    world.kernel.tentative = {"2001:db8:1200:1::1"}
    world.acquire()
    status = world.status()
    ia = by_iaid(status)[10]
    assert ia.state == "partially delegated"
    assert any("duplicate address detection in progress" in x for x in ia.issues)
    assert not any(x.startswith("error") for x in ia.issues)
    world.kernel.finish_dad("2001:db8:1200:1::1")
    runtime.reconcile_once(world.policy)
    world.systemd.main_start_us = int((world.state().ra.written + 1) * 1e6)
    assert world.status().state == "bound"


def test_a_duplicate_address_is_an_error(world):
    world.acquire()
    for item in world.kernel.links["eth1"]["addr_info"]:
        if item["scope"] == "global":
            item["dadfailed"] = True
    ia = by_iaid(world.status())[10]
    assert any("error: duplicate address detected" in x for x in ia.issues)


def test_a_missing_connected_route_is_reported(world):
    world.acquire()
    world.kernel.tentative = {"2001:db8:1200:1::1"}  # no prefix route yet...
    for item in world.kernel.links["eth1"]["addr_info"]:
        item.pop("tentative", None)  # ...although DAD is over
    ia = by_iaid(world.status())[10]
    assert any("connected IPv6 route is missing" in x for x in ia.issues)


def test_server_refusal_and_protocol_errors_are_visible(world):
    world.lease(
        pd_assignment(10, status=6),
        pd_assignment(
            20,
            ia_prefix("2001:db8:1400::", 60, 3600, 7200),
            ia_prefix("2001:db8:1500::", 60, 7200, 3600),  # preferred > valid
        ),
    )
    runtime.reconcile_once(world.policy, "BOUND6")
    status = world.status()
    refused = by_iaid(status)[10]
    assert refused.state == "server declined delegation"
    assert "DHCPv6 status code 6" in refused.issues
    other = by_iaid(status)[20]
    assert any("protocol: ignored invalid DHCPv6 option" in x for x in other.issues)
    assert other.prefixes and other.allocations  # the valid prefix still works
    # An ignored option is reported without making a complete delegation partial.
    assert other.state == "bound"


def test_an_excluded_subnet_is_reported_and_never_allocated(world):
    world.lease(
        pd_assignment(
            10,
            ia_prefix("2001:db8:1200::", 56, 3600, 7200, exclude=bytes([64, 1])),
        )
    )
    runtime.reconcile_once(world.policy, "BOUND6")
    ia = by_iaid(world.status())[10]
    assert any("excluded by the server" in x for x in ia.issues)
    assert any("excludes 2001:db8:1200:1::/64" in x for x in ia.prefixes)
    # SLA 1 (lan) is the excluded subnet; SLA 2 (iot) is untouched.
    assert world.kernel.installed("eth1") == []
    assert world.kernel.installed("eth2") == ["2001:db8:1200:2::1/64"]
    assert ia.state == "partially delegated"


def test_the_router_is_not_a_default_router_without_an_upstream_route(world):
    world.kernel.upstream_default = False
    world.acquire()
    status = world.status()
    assert "not a default router" in status.ra
    # The route appears: the RA configuration is out of date until reloaded.
    world.kernel.upstream_default = True
    assert "default router advertisement out of date" in world.status().ra


def test_recovered_runtime_state_and_strays_are_notes(world):
    world.acquire()
    (world.run / "state.json").write_text("{broken")
    status = world.status()
    assert any("unreadable" in note for note in status.notes)
    world.kernel.links["eth1"]["addr_info"].append(
        {
            "local": "2001:db8:9::5",
            "prefixlen": 64,
            "scope": "global",
            "protocol": runtime.PROTOCOL,
            "valid_life_time": 100,
            "preferred_life_time": 100,
        }
    )
    (world.run / "state.json").unlink()
    runtime.reconcile_once(world.policy)
    status = world.status()
    assert any(
        "unrecognised owned address eth1: 2001:db8:9::5/64" in n for n in status.notes
    )


def test_native_failures_are_reported_as_unavailable_not_raised(world, monkeypatch):
    world.acquire()

    def boom():
        raise OSError("ip is unavailable")

    monkeypatch.setattr(runtime, "link_snapshot", boom)
    status = world.status()
    assert status.state == "native state unavailable"


def test_a_delegation_without_advertising_lans_reports_disabled_ra(world):
    world.policy = make_policy(ra=())
    for unit in (native.SERVICE, native.RECONCILER_SERVICE):
        world.systemd.active[unit] = "active"
    world.acquire()
    assert world.status().ra == "disabled"
    assert world.status().state == "bound"


def test_the_wan_address_from_ia_na_is_not_a_downstream_network(world):
    world.policy = make_policy(prefix_only=False)
    world.acquire()
    assert world.status().state == "bound"
