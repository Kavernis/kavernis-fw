"""Hardware identity: MAC uniqueness, `.network` binding, NIC replacement."""

import pytest
import yaml
from kavernis.backends import network_links
from kavernis.backends.network_links import EthernetIdentity
from kavernis.core.network import NetworkStatusKind, load_network, plan_network
from kavernis.core.network_risk import NetworkRiskAcknowledgementRequired
from kavernis.core.network_transition import (
    UnsupportedNetworkTransition,
    plan_transition,
)
from network_helpers import desired, physical, resolved_model
from physical_host import (
    CUSTOM,
    PATH,
    PERMANENT,
    STOCK,
    install,
    neighbour,
    reinitialize,
    status,
    write_settings,
)

REPLACEMENT = "52:54:00:99:88:77"


def write_devices(state, devices):
    state.paths.devices_path.write_text(
        yaml.safe_dump({"version": 2, "devices": devices})
    )


# C3: duplicate and conflicting MAC addresses


def test_two_managed_nics_cannot_declare_the_same_mac():
    with pytest.raises(ValueError, match="already configured for device nic-a"):
        plan_network(
            desired(
                [
                    physical("nic-a", "eth0") | {"mac_address": CUSTOM},
                    physical("nic-b", "eth1") | {"mac_address": CUSTOM.upper()},
                ]
            ),
            {},
        )


def test_distinct_locally_administered_macs_are_accepted():
    candidate = plan_network(
        desired(
            [
                physical("nic-a", "eth0") | {"mac_address": CUSTOM},
                physical("nic-b", "eth1") | {"mac_address": "02:11:22:33:44:56"},
            ]
        ),
        {
            "nic-a": EthernetIdentity(PATH, PERMANENT),
            "nic-b": EthernetIdentity("pci-0000:02:00.0", "52:54:00:aa:bb:cc"),
        },
    )
    assert len([name for name in candidate.files if name.endswith(".link")]) == 2


@pytest.mark.parametrize("held", ["permanent", "current"])
def test_mac_held_by_another_observed_nic_is_refused(physical_host, held):
    state, host, calls = physical_host
    host.others = [
        neighbour(
            permanent=CUSTOM if held == "permanent" else "52:54:00:aa:bb:cc",
            mac=CUSTOM,
        )
    ]
    write_settings(state, mac_address=CUSTOM)
    with pytest.raises(ValueError, match="already used by the NIC eth2"):
        state.apply(confirmed=True)
    assert calls == [] and not list(state.paths.networkd_path.glob("*"))


def test_own_permanent_mac_and_unrelated_neighbours_are_not_conflicts(physical_host):
    state, host, _ = physical_host
    host.others = [neighbour()]
    assert install(state, mac_address=PERMANENT)
    assert status(state).kind is NetworkStatusKind.LINK_ACTIVATION_PENDING


def test_unobservable_neighbour_is_reported_not_assumed_unique(physical_host):
    state, host, _ = physical_host
    host.others = [neighbour(), neighbour(name="eth3", permanent=None)]
    write_settings(state, mac_address=CUSTOM)
    _, _, risk = state.preview(load_network(state.paths))
    assert len(risk.advisories) == 1
    assert "uniqueness could not be verified against eth3" in risk.advisories[0]


def test_mac_uniqueness_needs_no_runtime_when_no_other_nic_exists(physical_host):
    state, _, _ = physical_host
    assert install(state, mac_address=CUSTOM)


# C4: the `.network` policy names the hardware, not only the kernel name


def test_enabled_without_link_settings_binds_the_network_policy(physical_host):
    state, _, _ = physical_host
    assert install(state, enabled=False) is None
    network = (state.paths.networkd_path / "10-kavernis-lan-nic.network").read_text()
    assert network.startswith(
        f"[Match]\nName=eth1\nPath={PATH}\nPermanentMACAddress={PERMANENT}\n\n"
    )
    assert "ActivationPolicy=always-down\n" in network
    assert not list(state.paths.networkd_path.glob("*.link"))


def test_unmanaged_physical_device_keeps_a_name_only_match(physical_host):
    state, _, _ = physical_host
    state.apply(confirmed=True)
    network = (state.paths.networkd_path / "10-kavernis-lan-nic.network").read_text()
    assert network.startswith("[Match]\nName=eth1\n\n")


def test_swapped_interface_names_never_receive_the_policy(physical_host):
    state, host, _ = physical_host
    install(state, enabled=False)
    applied = state.store.get_domain_state("network")
    policy = (state.paths.networkd_path / "10-kavernis-lan-nic.network").read_bytes()
    # A different NIC enumerates as eth1 after a reboot.
    host.permanent, host.path, host.mac = REPLACEMENT, "pci-0000:09:00.0", REPLACEMENT
    shown = status(state)
    assert shown.kind is NetworkStatusKind.LINK_VERIFICATION_FAILED
    assert "identity mismatch" in (shown.devices[0].detail or "")
    with pytest.raises(ValueError, match="identity mismatch"):
        state.apply(confirmed=True)
    assert (
        state.paths.networkd_path / "10-kavernis-lan-nic.network"
    ).read_bytes() == policy
    assert state.store.get_domain_state("network") == applied


def test_enabled_requires_a_provable_identity_on_ethernet_hardware(physical_host):
    state, host, _ = physical_host
    host.path = None
    write_settings(state, enabled=False)
    with pytest.raises(ValueError, match="stable udev path and a permanent MAC"):
        state.apply(confirmed=True)


def test_enabled_on_a_link_that_is_not_ethernet_hardware_matches_by_name(
    physical_host,
):
    state, host, _ = physical_host
    host.ethernet_device = False
    assert install(state, enabled=False) is None
    network = (state.paths.networkd_path / "10-kavernis-lan-nic.network").read_text()
    assert network.startswith("[Match]\nName=eth1\n\n")


def test_network_match_identity_is_part_of_the_validated_grammar():
    from kavernis.backends.networkd import NetworkdValidationError, _validate_network

    good = (
        f"[Match]\nName=eth1\nPath={PATH}\nPermanentMACAddress={PERMANENT}\n\n"
        "[Network]\nKeepConfiguration=yes\n"
    )
    _validate_network("10-kavernis-lan-nic.network", good)
    for bad in (
        good.replace(PATH, "*"),
        good.replace(PERMANENT, "52:54:00:11:22:3"),
        good.replace(f"Path={PATH}\n", ""),
    ):
        with pytest.raises(NetworkdValidationError):
            _validate_network("10-kavernis-lan-nic.network", bad)


# C2: replacing a NIC withdraws policy explicitly and never transfers it


def replaced(host):
    host.permanent, host.mac, host.selected = REPLACEMENT, REPLACEMENT, STOCK


def test_policy_of_a_replaced_nic_is_withdrawn_by_removing_its_settings(physical_host):
    state, host, _ = physical_host
    name = install(state, mac_address=CUSTOM)
    reinitialize(state, host, name, CUSTOM)
    assert status(state).kind is NetworkStatusKind.IN_SYNC
    foreign = state.paths.networkd_path / "20-unrelated.link"
    foreign.write_text("[Match]\nPath=pci-0000:02:00.0\n[Link]\nWakeOnLan=off\n")
    replaced(host)

    write_settings(state, mac_address=CUSTOM)
    with pytest.raises(ValueError, match="never transferred to other hardware"):
        state.apply(confirmed=True)
    assert (state.paths.networkd_path / name).exists()

    write_settings(state)
    with pytest.raises(NetworkRiskAcknowledgementRequired):
        state.apply()
    state.apply(confirmed=True)
    assert not list(state.paths.networkd_path.glob("10-kavernis-*.link"))
    assert foreign.exists()
    assert status(state).kind is NetworkStatusKind.IN_SYNC

    # Declaring the settings again is an explicit, confirmed rebinding.
    new = install(state, mac_address=CUSTOM)
    assert new and new != name
    bound = (state.paths.networkd_path / new).read_text()
    assert f"PermanentMACAddress={REPLACEMENT}\n" in bound


def test_withdrawal_does_not_depend_on_the_recorded_nic(physical_host):
    state, host, _ = physical_host
    name = install(state, enabled=False, mac_address=CUSTOM)
    reinitialize(state, host, name, CUSTOM)
    host.permanent, host.path, host.mac = REPLACEMENT, "pci-0000:09:00.0", REPLACEMENT
    write_settings(state)
    state.apply(confirmed=True)
    network = (state.paths.networkd_path / "10-kavernis-lan-nic.network").read_text()
    assert network.startswith("[Match]\nName=eth1\n\n")
    assert "ActivationPolicy" not in network
    assert not list(state.paths.networkd_path.glob("*.link"))


def test_rollback_withdraws_policy_for_replaced_hardware_and_rebinds_on_demand(
    physical_host,
):
    state, host, _ = physical_host
    state.apply(confirmed=True)
    original = status(state).applied_revision
    name = install(state, mac_address=CUSTOM)
    reinitialize(state, host, name, CUSTOM)
    configured = status(state).applied_revision
    replaced(host)

    state.rollback(original, confirmed=True)
    assert not list(state.paths.networkd_path.glob("*.link"))

    with pytest.raises(NetworkRiskAcknowledgementRequired):
        state.rollback(configured)
    state.rollback(configured, confirmed=True)
    (link,) = state.paths.networkd_path.glob("10-kavernis-*.link")
    assert f"PermanentMACAddress={REPLACEMENT}\n" in link.read_text()


def test_absent_nic_declaration_can_be_retired(physical_host):
    state, host, _ = physical_host
    wan = physical("wan-nic", "eth2")
    host.others = [neighbour()]
    write_devices(state, [physical("lan-nic", "eth1"), wan])
    state.apply(confirmed=True)
    assert (state.paths.networkd_path / "10-kavernis-wan-nic.network").exists()

    write_devices(state, [physical("lan-nic", "eth1")])
    with pytest.raises(UnsupportedNetworkTransition, match="still exists as eth2"):
        state.apply(confirmed=True)

    host.others = []
    with pytest.raises(NetworkRiskAcknowledgementRequired):
        state.apply()
    state.apply(confirmed=True)
    assert not (state.paths.networkd_path / "10-kavernis-wan-nic.network").exists()
    assert (state.paths.networkd_path / "10-kavernis-lan-nic.network").exists()
    assert status(state).kind is NetworkStatusKind.IN_SYNC


def test_absent_nic_with_dependents_is_not_retired():
    from kavernis.backends.network_runtime import NetworkRuntimeSnapshot, RuntimeLink

    previous = resolved_model(
        desired(
            [
                physical("lan-nic", "eth1"),
                physical("wan-nic", "eth2"),
                {
                    "id": "wan-vlan",
                    "type": "vlan",
                    "name": "eth2.10",
                    "vlan": {"parent": "wan-nic", "tag": 10},
                },
            ]
        )
    )
    after = resolved_model(desired([physical("lan-nic", "eth1")]))
    observed = NetworkRuntimeSnapshot((RuntimeLink("eth1"),))
    with pytest.raises(UnsupportedNetworkTransition, match="wan-vlan depend on it"):
        plan_transition(previous, after, observed)


def test_foreign_link_files_are_never_withdrawn(physical_host):
    state, host, _ = physical_host
    install(state, mac_address=CUSTOM)
    foreign = state.paths.networkd_path / "10-other.link"
    foreign.write_text("[Match]\nPath=pci-0000:02:00.0\n[Link]\nWakeOnLan=off\n")
    replaced(host)
    write_settings(state)
    state.apply(confirmed=True)
    assert foreign.read_text().startswith("[Match]\nPath=pci-0000:02:00.0")
    assert network_links.LINK_FILENAME.fullmatch(foreign.name) is None
