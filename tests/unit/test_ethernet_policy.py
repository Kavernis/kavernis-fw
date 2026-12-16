"""Ethernet configuration limits, observation boundaries and native diagnostics."""

import json
import subprocess
from dataclasses import replace
from pathlib import Path

import pytest
from kavernis.backends import ethernet, network_links
from kavernis.backends.ethernet import EthernetObservation, parse_ethtool
from kavernis.backends.network_links import (
    EthernetIdentity,
    bind_ethernet,
    check_link_ownership,
)
from kavernis.backends.network_runtime import (
    LinuxNetworkRuntimeInspector,
    NetworkRuntimeSnapshot,
    RuntimeLink,
    parse_snapshot,
)
from kavernis.core import network_link_status
from kavernis.core.network import load_network, plan_network
from kavernis.core.network_link_status import LinkSettingState
from network_helpers import desired, physical, resolved_model
from physical_host import CUSTOM, PATH, PERMANENT, install, reinitialize, write_settings
from pydantic import ValidationError

IDENTITY = EthernetIdentity(PATH, PERMANENT)


def forced(**values):
    return {"ethernet": {"autonegotiation": False, "duplex": "full", **values}}


# C5: a forced mode is fully specified


@pytest.mark.parametrize(
    "ethernet_settings",
    [
        {"autonegotiation": False},
        {"autonegotiation": False, "speed": 1000},
        {"autonegotiation": False, "duplex": "full"},
        {"autonegotiation": True, "speed": 1000, "duplex": "full"},
        {"speed": 1000, "duplex": "full"},
        {"duplex": "half"},
    ],
)
def test_forced_mode_requires_autonegotiation_off_with_speed_and_duplex(
    ethernet_settings,
):
    with pytest.raises(ValidationError):
        desired([physical() | {"ethernet": ethernet_settings}])


def test_a_fully_specified_forced_mode_and_autonegotiation_are_accepted():
    desired([physical() | forced(speed=1000)])
    desired([physical() | {"ethernet": {"autonegotiation": True}}])
    desired([physical() | {"ethernet": {"wake_on_lan": True}}])


def test_native_grammar_rejects_an_underspecified_forced_mode():
    from kavernis.backends.networkd import NetworkdConfiguration, validate

    config = desired([physical("nic", "eth0") | forced(speed=1000)])
    candidate = plan_network(config, {"nic": IDENTITY})
    (name,) = [item for item in candidate.files if item.endswith(".link")]
    content = candidate.files[name]
    assert "AutoNegotiation=no\nBitsPerSecond=1000000000\nDuplex=full\n" in content
    for broken in (
        content.replace("BitsPerSecond=1000000000\n", ""),
        content.replace("Duplex=full\n", ""),
    ):
        renamed = network_links._filename("nic", broken)
        with pytest.raises(ValueError, match="invalid Ethernet directives"):
            validate(NetworkdConfiguration({renamed: broken}))


# C6: speed limits, unknown capabilities, advisories


@pytest.mark.parametrize("speed", [-1, 0, 3, 9, 2**32 - 1, 2**40])
def test_unrepresentable_or_nonsensical_speeds_are_rejected(speed):
    with pytest.raises(ValidationError):
        desired([physical() | forced(speed=speed)])


@pytest.mark.parametrize(
    "speed", [10, 100, 1000, 2500, 5000, 10000, 25000, 100000, 400000, 2**32 - 2]
)
def test_every_ethernet_rate_up_to_the_kernel_limit_is_accepted(speed):
    candidate = plan_network(
        desired([physical("nic", "eth0") | forced(speed=speed)]), {"nic": IDENTITY}
    )
    (content,) = [v for k, v in candidate.files.items() if k.endswith(".link")]
    assert f"BitsPerSecond={speed * 1_000_000}\n" in content


def preview(state, **settings):
    write_settings(state, **settings)
    return state.preview(load_network(state.paths))


def test_unknown_driver_modes_are_an_advisory_not_proof(physical_host):
    state, host, _ = physical_host
    _, _, risk = preview(state, **forced(speed=100))
    (advisory,) = risk.advisories
    assert "supported link modes cannot be observed" in advisory
    assert "unverified" in advisory


def test_a_reported_supported_multigigabit_mode_is_accepted_without_advisory(
    physical_host,
):
    state, host, _ = physical_host
    host.supported_modes = frozenset({(2500, "full"), (1000, "full")})
    _, _, risk = preview(state, **forced(speed=2500))
    assert risk.advisories == ()


def test_a_reported_unsupported_mode_is_refused(physical_host):
    state, host, _ = physical_host
    host.supported_modes = frozenset({(1000, "full")})
    write_settings(state, **forced(speed=2500))
    with pytest.raises(ValueError, match="no requested speed/duplex mode"):
        state.apply(confirmed=True)


def test_copper_speed_that_cannot_be_forced_is_flagged(physical_host):
    state, host, _ = physical_host
    host.supported_modes = frozenset({(1000, "full")})
    host.autoneg_only_speeds = frozenset({1000})
    _, _, risk = preview(state, **forced(speed=1000))
    (advisory,) = risk.advisories
    assert "twisted-pair BASE-T" in advisory and "IEEE 802.3" in advisory


def test_wake_on_lan_support_that_cannot_be_observed_is_flagged():
    link = RuntimeLink("eth1", ethernet=EthernetObservation())
    desired_settings = (
        resolved_model(
            desired([physical("nic", "eth1") | {"ethernet": {"wake_on_lan": True}}])
        )
        .devices[0]
        .settings
    )
    (advisory,) = network_links._capabilities(link, desired_settings)
    assert "Wake-on-LAN support cannot be observed" in advisory
    known = replace(link, ethernet=EthernetObservation(supported_wake_modes="pg"))
    assert network_links._capabilities(known, desired_settings) == []
    refused = replace(link, ethernet=EthernetObservation(supported_wake_modes="p"))
    with pytest.raises(ValueError, match="no magic-packet"):
        network_links._capabilities(refused, desired_settings)


def test_ethtool_modes_identify_speeds_that_need_autonegotiation():
    parsed = parse_ethtool(
        "Settings for eth1:\n"
        "\tSupported link modes: 10baseT/Half 100baseT/Full 1000baseT/Full\n"
        "\t                      2500baseT/Full 10000baseSR/Full 100baseT1/Full\n"
        "\t                      10000baseT/Full 25000baseCR/Full\n"
    )
    assert parsed.autoneg_only_speeds == {1000, 2500}
    assert {(2500, "full"), (10000, "full"), (25000, "full")} <= parsed.supported_modes


# C8: carrier is unknown on an administratively down link


@pytest.mark.parametrize(
    "flags,carrier",
    [
        (["BROADCAST", "MULTICAST", "UP", "LOWER_UP"], True),
        (["BROADCAST", "MULTICAST", "UP"], False),
        (["BROADCAST", "MULTICAST"], None),
        (None, None),
    ],
)
def test_carrier_is_only_known_for_an_administratively_up_link(flags, carrier):
    item = {"ifindex": 2, "ifname": "eth1", "link_type": "ether"}
    if flags is not None:
        item["flags"] = flags
    (link,) = parse_snapshot([item], [], [], [], {"Interfaces": []}).links
    assert link.carrier is carrier
    assert link.admin_up is (None if flags is None else "UP" in flags)


def test_status_distinguishes_disabled_from_disconnected(physical_host, capsys):
    from kavernis import cli

    state, host, _ = physical_host
    install(state, enabled=False)
    cli._print_status(network_link_status_for(state))
    output = capsys.readouterr().out
    assert "Administrative: DOWN" in output and "Carrier: unknown" in output


def network_link_status_for(state):
    return state.status(load_network(state.paths).files)


# C10: ethtool runs only for requested links and never twice per device


def inspector_documents(names):
    links = [
        {
            "ifindex": index,
            "ifname": name,
            "link_type": "ether",
            "flags": ["UP", "LOWER_UP"],
            "address": f"52:54:00:00:00:{index:02x}",
            "permaddr": f"52:54:00:00:00:{index:02x}",
        }
        for index, name in enumerate(names, start=2)
    ]
    interfaces = [
        {
            "Index": index,
            "Name": name,
            "Type": "ether",
            "Path": f"pci-0000:0{index}:00.0",
            "LinkFile": "/usr/lib/systemd/network/99-default.link",
        }
        for index, name in enumerate(names, start=2)
    ]
    return links, [], [], [], {"Interfaces": interfaces}


def scripted_runs(monkeypatch, names):
    links, addresses, routes4, routes6, status = inspector_documents(names)
    documents = iter([links, addresses, routes4, routes6, status])
    ethtool = []

    def run(arguments, **kwargs):
        if arguments[0] == "ethtool":
            ethtool.append(arguments)
            return subprocess.CompletedProcess(arguments, 0, "", "")
        return subprocess.CompletedProcess(arguments, 0, json.dumps(next(documents)))

    indices = {name: str(index) for index, name in enumerate(names, start=2)}
    monkeypatch.setattr(subprocess, "run", run)
    monkeypatch.setattr(
        ethernet, "_read", lambda path: indices.get(path.parent.name) or None
    )
    return ethtool


def test_no_driver_query_unless_a_link_is_requested(monkeypatch):
    ethtool = scripted_runs(monkeypatch, ["eth0", "eth1", "eth2"])
    snapshot = LinuxNetworkRuntimeInspector().inspect(2.0)
    assert ethtool == []
    assert [link.ethernet.permanent_mac for link in snapshot.links] == [
        "52:54:00:00:00:02",
        "52:54:00:00:00:03",
        "52:54:00:00:00:04",
    ]


def test_driver_queries_are_limited_to_the_requested_links(monkeypatch):
    ethtool = scripted_runs(monkeypatch, ["eth0", "eth1", "eth2"])
    LinuxNetworkRuntimeInspector().inspect(2.0, ethernet=["eth1"])
    assert ethtool == [["ethtool", "eth1"]]


def test_ethtool_never_receives_a_name_it_could_read_as_an_option(
    monkeypatch, tmp_path
):
    calls = []
    monkeypatch.setattr(
        subprocess, "run", lambda *a, **k: calls.append(a) or pytest.fail("ran")
    )
    for name in ("-s", "--help", "-", "../eth0", "a/b", "", "x" * 16, "e th"):
        observed = ethernet.observe_ethernet(name, 2, PERMANENT, 1, tmp_path)
        assert observed == EthernetObservation(permanent_mac=PERMANENT)
    assert calls == []


def test_ethtool_arguments_are_an_explicit_vector_with_the_name_last(
    monkeypatch, tmp_path
):
    (tmp_path / "eth1").mkdir()
    (tmp_path / "eth1" / "ifindex").write_text("2\n")
    calls = []

    def run(arguments, **kwargs):
        calls.append((arguments, kwargs))
        return subprocess.CompletedProcess(arguments, 0, "")

    monkeypatch.setattr(subprocess, "run", run)
    ethernet.observe_ethernet("eth1", 2, None, 1, tmp_path)
    assert [arguments for arguments, _ in calls] == [
        ["ethtool", "-P", "eth1"],
        ["ethtool", "eth1"],
    ]
    assert all(not kwargs.get("shell") for _, kwargs in calls)


# C11.5: networkctl drop-in data of an unexpected shape is unknown


@pytest.mark.parametrize(
    "dropins,expected",
    [
        ([], ()),
        (
            ["/etc/systemd/network/x.link.d/a.conf"],
            ("/etc/systemd/network/x.link.d/a.conf",),
        ),
        ("/etc/systemd/network/x.link.d/a.conf", None),
        ([1, 2], None),
        ({"a": 1}, None),
    ],
)
def test_link_dropins_of_an_unexpected_shape_are_unknown(dropins, expected):
    status = {"Interfaces": [{"Index": 2, "Name": "eth1", "LinkFileDropins": dropins}]}
    item = {"ifindex": 2, "ifname": "eth1", "link_type": "ether"}
    (link,) = parse_snapshot([item], [], [], [], status).links
    assert link.link_dropins == expected


def test_absent_dropin_key_and_non_text_link_file():
    item = {"ifindex": 2, "ifname": "eth1", "link_type": "ether"}
    for status, link_file in (
        ({"Interfaces": [{"Index": 2, "Name": "eth1"}]}, None),
        ({"Interfaces": [{"Index": 2, "Name": "eth1", "LinkFile": 7}]}, None),
        (
            {"Interfaces": [{"Index": 2, "Name": "eth1", "LinkFile": "x.link"}]},
            "x.link",
        ),
    ):
        (link,) = parse_snapshot([item], [], [], [], status).links
        assert link.link_dropins == () and link.link_file == link_file


def test_unreadable_dropins_are_refused_before_policy_is_installed(physical_host):
    state, host, calls = physical_host
    host.dropins = None
    write_settings(state, mac_address=CUSTOM)
    with pytest.raises(ValueError, match="drop-ins that could not be understood"):
        state.apply(confirmed=True)
    assert calls == []


def test_unreadable_dropins_make_a_selected_policy_unobservable(physical_host):
    state, host, _ = physical_host
    name = install(state, mac_address=CUSTOM)
    reinitialize(state, host, name, CUSTOM)
    host.dropins = None
    (device,) = network_link_status_for(state).devices
    assert device.activation is LinkSettingState.UNKNOWN
    assert device.detail == "selected .link drop-ins unobservable"
    assert all(s.state is LinkSettingState.UNKNOWN for s in device.settings)


# C11.3: refusals name the file and the reason

STOCK_FILE = (
    "[Match]\nOriginalName=*\n\n[Link]\n"
    "NamePolicy=keep kernel database onboard slot path\n"
    "AlternativeNamesPolicy=database onboard slot path mac\n"
    "MACAddressPolicy=persistent\n"
)


@pytest.fixture
def directories(tmp_path, monkeypatch):
    system = tmp_path / "usr/lib/systemd/network"
    etc = tmp_path / "etc/systemd/network"
    for directory in (system, etc):
        directory.mkdir(parents=True)
    stock = system / "99-default.link"
    monkeypatch.setattr(network_links, "_STOCK_LINK", stock)
    monkeypatch.setattr(network_links, "_SYSTEM_DIRECTORIES", (etc, system))
    stock.write_text(STOCK_FILE)
    return etc, system, stock


def ownership(etc):
    check_link_ownership(etc, {"nic": IDENTITY}, set(), {"10-kavernis-nic-0.link"})


def test_the_packaged_default_policy_coexists(directories):
    etc, _, _ = directories
    ownership(etc)


def test_a_modified_stock_policy_is_explained(directories):
    etc, _, stock = directories
    stock.write_text(
        STOCK_FILE.replace("persistent", "none") + "WakeOnLan=off\n# comment\n"
    )
    with pytest.raises(ValueError) as error:
        ownership(etc)
    message = str(error.value)
    assert str(stock) in message
    assert "not the packaged Debian 13 default" in message
    assert "unexpected: MACAddressPolicy=none, WakeOnLan=off" in message
    assert "missing: MACAddressPolicy=persistent" in message
    assert "apt reinstall systemd" in message


def test_a_stock_policy_with_dropins_is_a_conflict(directories):
    etc, system, stock = directories
    (system / "99-default.link.d").mkdir()
    (system / "99-default.link.d" / "local.conf").write_text("[Link]\nWakeOnLan=off\n")
    with pytest.raises(ValueError, match="99-default.link: it has drop-ins"):
        ownership(etc)


def test_a_foreign_policy_that_may_match_names_its_match_conditions(directories):
    etc, _, _ = directories
    (etc / "05-rename.link").write_text("[Match]\nDriver=e1000e\n[Link]\nName=wan0\n")
    with pytest.raises(ValueError) as error:
        ownership(etc)
    assert "05-rename.link" in str(error.value)
    assert "its [Match] (Driver) does not provably exclude" in str(error.value)
    assert f"{PATH} / {PERMANENT}" in str(error.value)


def test_quoted_matches_are_declared_unanalysed(directories):
    etc, _, _ = directories
    (etc / "05-quoted.link").write_text('[Match]\nPath="x"\n[Link]\nWakeOnLan=off\n')
    with pytest.raises(ValueError, match="quoting, escapes or continuations"):
        ownership(etc)


def test_provably_disjoint_unrelated_and_masked_policies_are_left_alone(
    directories,
):
    etc, system, _ = directories
    (etc / "20-other.link").write_text("[Match]\nPath=pci-0000:09:00.0\n[Link]\n")
    (etc / "30-veth.link").write_text("[Match]\nKind=veth\n[Link]\n")
    (system / "73-usb-net-by-mac.link").write_text(
        "[Match]\nPath=*-usb-*\n\n[Link]\nNamePolicy=mac\n"
    )
    (etc / "73-usb-net-by-mac.link").symlink_to("/dev/null")
    ownership(etc)


def test_a_usb_nic_conflicts_with_the_usb_naming_policy(directories):
    etc, system, _ = directories
    (system / "73-usb-net-by-mac.link").write_text(
        "[Match]\nPath=*-usb-*\n\n[Link]\nNamePolicy=mac\n"
    )
    with pytest.raises(ValueError, match="73-usb-net-by-mac.link"):
        check_link_ownership(
            etc,
            {"nic": EthernetIdentity("pci-0000:00:14.0-usb-0:1:1.0", PERMANENT)},
            set(),
            {"10-kavernis-nic-0.link"},
        )


def test_candidate_names_owned_by_others_are_refused(directories):
    etc, _, _ = directories
    (etc / "10-kavernis-nic-0.link").write_text("[Match]\nPath=x\n")
    with pytest.raises(ValueError, match="the name belongs to Kavernis"):
        ownership(etc)


def test_bind_requires_a_snapshot_link_for_every_managed_device():
    model = resolved_model(desired([physical("nic", "eth1") | {"mac_address": CUSTOM}]))
    with pytest.raises(ValueError, match="the NIC is not present"):
        bind_ethernet(model, NetworkRuntimeSnapshot(()), {}, Path("/nonexistent"))


def test_status_helpers_are_exported():
    assert network_link_status.managed_names(None) == frozenset()


@pytest.mark.parametrize(
    "match,disjoint",
    [
        ("Path=pci-0000:09:00.0", True),
        ("Path=pci-0000:09:00.0 pci-0000:0a:00.0", True),
        ("Path=pci-0000:0*", False),
        ("Path=!pci-0000:01:00.0", False),
        ("Path=pci-0000:09:00.0\nPath=", False),
        ("Path=pci-0000:01:00.0\nPath=\nPath=pci-0000:09:00.0", True),
        (f"PermanentMACAddress={PERMANENT.upper()}", False),
        ("PermanentMACAddress=52:54:00:aa:bb:cc", True),
        ("PermanentMACAddress=52-54-00-aa-bb-cc", False),
        ("MACAddress=52:54:00:aa:bb:cc", False),
        ("Driver=e1000e", False),
        ("OriginalName=*", False),
        ("Kind=veth bridge", True),
        ("Kind=veth ether", False),
        ("Kind=!veth", False),
        ("Type=ether", False),
        ("", False),
    ],
)
def test_foreign_match_is_disjoint_only_when_provable(match, disjoint):
    content = f"[Match]\n{match}\n\n[Link]\nWakeOnLan=off\n"
    reason = network_links._overlap_reason(content, IDENTITY)
    assert (reason is None) is disjoint


def test_plan_and_status_show_advisories_and_notes(physical_host, monkeypatch, capsys):
    from kavernis import cli

    state, host, _ = physical_host
    monkeypatch.setattr(cli, "_state_service", lambda: state)
    write_settings(state, **forced(speed=100))
    assert cli.main(["plan", "network"]) == 0
    captured = capsys.readouterr()
    assert "supported link modes cannot be observed" in captured.err
    assert cli.main(["apply", "network", "--confirm"]) == 0
    assert "supported link modes cannot be observed" in capsys.readouterr().err
