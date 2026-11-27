"""Regression tests for the unit-suite native-command guard."""

import os
import re
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[2]


@pytest.mark.parametrize(
    "command",
    [
        ["ip", "link", "delete", "test0"],
        ["ip", "link", "set", "dev", "test0", "nomaster"],
        ["/usr/sbin/ip", "link", "delete", "test0"],
        ["networkctl", "reload"],
        ["networkctl", "reconfigure", "test0"],
        ["systemctl", "restart", "systemd-networkd"],
    ],
)
def test_unit_suite_intercepts_native_network_commands(command: list[str]) -> None:
    with pytest.raises(AssertionError, match="native network-management"):
        subprocess.run(command, check=True)


def test_unit_suite_intercepts_native_network_popen() -> None:
    with pytest.raises(AssertionError, match="native network-management"):
        subprocess.Popen(["ip", "link", "delete", "test0"])


@pytest.mark.parametrize(
    "command",
    [
        ["ethtool", "eth0"],
        ["bash", "scripts/run-network-vm-tests.sh"],
        ["sh", "-c", "ip link delete test0"],
        ["sudo", "ip", "link", "delete", "test0"],
        ["env", "ip", "link", "delete", "test0"],
    ],
)
def test_unit_suite_intercepts_unknown_native_commands(command: list[str]) -> None:
    with pytest.raises(AssertionError, match="unknown subprocess command"):
        subprocess.run(command, check=True)
    with pytest.raises(AssertionError, match="unknown subprocess command"):
        subprocess.Popen(command)


def test_unit_suite_intercepts_shell_execution() -> None:
    with pytest.raises(AssertionError, match="shell command execution"):
        subprocess.run("git --version", shell=True, check=True)
    with pytest.raises(AssertionError, match="shell command execution"):
        os.system("git --version")
    with pytest.raises(AssertionError, match="shell command execution"):
        os.popen("git --version")


# The script sandbox is the one audited way around the guard above. These
# tests pin what it may run, what it exposes, and how it fails.


def test_sandbox_path_holds_only_listed_utilities_and_tripwires(
    script_sandbox,
) -> None:
    # Deliberately repeated here: widening the sandbox must fail this test.
    host_tools = {
        "awk",
        "basename",
        "bash",
        "cat",
        "date",
        "dirname",
        "grep",
        "mkdir",
        "od",
        "python3",
        "realpath",
        "rm",
        "touch",
        "tr",
    }
    tripwires = {
        "bridge",
        "ifconfig",
        "ip",
        "networkctl",
        "nmcli",
        "service",
        "systemctl",
    }
    entries = {path.name: path for path in script_sandbox.bin.iterdir()}
    assert set(entries) == host_tools | tripwires
    assert all(entries[name].is_symlink() for name in host_tools)
    for name in tripwires:
        assert not entries[name].is_symlink()
        assert entries[name].read_text().endswith("exit 126\n")


def test_sandbox_runs_only_audited_scripts(script_sandbox, tmp_path: Path) -> None:
    assert script_sandbox.audited_scripts == (
        ROOT / "scripts" / "run-network-vm-tests.sh",
    )
    marker = tmp_path / "executed"
    own = tmp_path / "own.sh"
    own.write_text(f"touch {marker}\n")
    for script in (
        own,
        ROOT / "scripts" / "test-network-vm.sh",  # privileged guest runner
        ROOT / "scripts" / "prepare-debian13-network-test-image.sh",
    ):
        with pytest.raises(AssertionError, match="not an audited sandbox script"):
            script_sandbox.run(script, timeout=5)
    assert not marker.exists()


@pytest.mark.parametrize("variable", ["PATH", "BASH_ENV", "LD_PRELOAD"])
def test_sandbox_environment_is_not_caller_controlled(
    script_sandbox, variable: str
) -> None:
    (script,) = script_sandbox.audited_scripts
    with pytest.raises(
        AssertionError, match=f"only FAKE_\\* variables, not {variable}"
    ):
        script_sandbox.run(script, "--help", timeout=5, **{variable: "/usr/sbin"})


@pytest.mark.parametrize("name", ["ip", "networkctl", "systemctl", "bash", "python3"])
def test_sandbox_fakes_cannot_replace_guarded_programs(
    script_sandbox, name: str
) -> None:
    with pytest.raises(AssertionError, match="must not replace the guarded"):
        script_sandbox.install_fake(name, "exit 0\n")


@pytest.mark.parametrize("name", ["../ip", "/usr/sbin/ip", ".hidden", ""])
def test_sandbox_fake_names_cannot_leave_the_sandbox(script_sandbox, name: str) -> None:
    with pytest.raises(AssertionError, match="unsafe fake program name"):
        script_sandbox.install_fake(name, "exit 0\n")


def test_sandboxed_script_runs_without_the_developer_environment(
    script_sandbox, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
    (script,) = script_sandbox.audited_scripts
    result = script_sandbox.run(script, "--help", timeout=5)
    assert result.returncode == 0
    assert result.stdout.startswith("Usage: scripts/run-network-vm-tests.sh")
    # Without fakes the harness finds no virtualization or SSH tool at all.
    result = script_sandbox.run(script, "--base-image", str(script), timeout=5)
    assert result.returncode == 64
    assert "--base-image, --ssh-key, and --output are required" in result.stderr


def test_audited_scripts_resolve_programs_only_through_path(script_sandbox) -> None:
    """An absolute program path would bypass the sandbox's private PATH."""
    program_path = re.compile(r"(?<![\w.$}-])/(?:usr/)?(?:local/)?s?bin/[\w.+-]+")
    for script in script_sandbox.audited_scripts:
        found = set(program_path.findall(script.read_text()))
        # The interpreter line, and the guest's cloud-init document: neither is
        # executed by the host run that the unit tests exercise.
        assert found == {"/usr/bin/env", "/bin/sh", "/bin/bash"}, script
