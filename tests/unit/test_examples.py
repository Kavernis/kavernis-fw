"""Every documented example is a complete, independently plannable network."""

from pathlib import Path

import pytest
from kavernis.backends.network_links import EthernetIdentity
from kavernis.core.network import NetworkStatePaths, load_network, plan_network

EXAMPLES = sorted(Path("configs/examples").glob("*/network"))


@pytest.mark.parametrize("directory", EXAMPLES, ids=lambda path: path.parent.name)
def test_complete_example_loads_and_plans_without_writes(directory):
    before = {path.name: path.read_bytes() for path in directory.iterdir()}
    paths = NetworkStatePaths(
        devices_path=directory / "devices.yaml",
        interfaces_path=directory / "interfaces.yaml",
        routing_path=directory / "routing.yaml",
    )
    identities = {
        "wan-nic": EthernetIdentity("pci-0000:01:00.1", "52:54:00:00:00:01"),
        "lan-nic": EthernetIdentity("pci-0000:01:00.0", "52:54:00:00:00:02"),
    }
    candidate = plan_network(load_network(paths), identities)
    assert candidate.files
    assert {path.name: path.read_bytes() for path in directory.iterdir()} == before


def test_examples_cover_all_documented_variants():
    assert {path.parent.name for path in EXAMPLES} == {
        "vlans",
        "bridge",
        "routing",
        "dhcp",
        "dhcp-options",
        "dual-stack",
        "pd-multiple",
        "pd-single-64",
        "physical-ethernet",
        "ra-static",
        "ra-mixed",
    }
    assert not list(Path("configs/examples").rglob("*.yml"))
    assert not (Path("configs/examples/vlans/network/routing.yaml")).exists()
