"""Non-destructive contract tests for the libvirt VM harness.

The commands are fake executables: no VM, SSH connection, image, or host
network resource is created by these tests.
"""

import os
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[2]
HARNESS = ROOT / "scripts" / "run-network-vm-tests.sh"


def _run_fake_shell(
    *args: object, **kwargs: object
) -> subprocess.CompletedProcess[str]:
    """Use the pre-isolation subprocess runner for an explicitly fake PATH.

    Unit isolation rejects a ``bash`` parent process outright. This narrow
    escape invokes only the harness with every libvirt/SSH executable replaced
    by the fixture below; it cannot reach a native network command.
    """
    original_run = None
    for cell in subprocess.run.__closure__ or ():
        candidate = cell.cell_contents
        if callable(candidate) and getattr(candidate, "__name__", "") == "run":
            original_run = candidate
            break
    original_popen = None
    for cell in subprocess.Popen.__closure__ or ():
        candidate = cell.cell_contents
        if callable(candidate) and getattr(candidate, "__name__", "") == "Popen":
            original_popen = candidate
            break
    if original_run is None or original_popen is None:
        raise AssertionError(
            "unit isolation wrapper did not expose original subprocess API"
        )
    wrapped_popen = subprocess.Popen
    subprocess.Popen = original_popen
    try:
        return original_run(*args, **kwargs)
    finally:
        subprocess.Popen = wrapped_popen


@pytest.fixture
def fake_host_tools(tmp_path: Path) -> tuple[Path, Path]:
    tools = tmp_path / "bin"
    tools.mkdir()
    state = tmp_path / "state"
    dispatcher = tools / "dispatch"
    dispatcher.write_text(
        """#!/usr/bin/env bash
set -eu
name=$(basename "$0")
case "$name" in
  git)
    case "$*" in
      *'rev-parse --verify'*) printf '%040d\\n' 1 ;;
      *'branch --show-current'*) printf 'feature/test\\n' ;;
      *archive*) : ;;
    esac ;;
  qemu-img)
    if [[ $1 == info ]]; then
      printf '{"format":"qcow2"}\\n'
    else
      printf '%s' "${@: -1}" > "$FAKE_STATE"
      touch "${@: -1}"
    fi ;;
  cloud-localds) touch "$1" ;;
  ssh-keygen) printf 'ssh-ed25519 AAAATEST fake\\n' ;;
  virsh)
    args="$*"
    case "$args" in
      *net-info*) printf 'Active: yes\\n' ;;
      *dominfo*) [[ ${FAKE_COLLISION:-0} == 1 ]] && exit 0 || exit 1 ;;
      *domifaddr*)
        printf ' Name MAC Protocol Address\\n--------------------------------\\n'
        printf ' vnet0 00:00 ipv4 192.0.2.10/24\\n' ;;
      *dumpxml*) printf "<disk><source file='%s'/></disk>\\n" "$(cat "$FAKE_STATE")" ;;
      *domstate*) printf 'shut off\\n' ;;
      *) : ;;
    esac ;;
  virt-install) [[ ${FAKE_VIRT_INSTALL_FAIL:-0} == 1 ]] && exit 8 || : ;;
  ssh)
    if [[ "$*" == *' true' ]] && [[ ${FAKE_SSH_READY:-1} != 1 ]]; then exit 255; fi
    if [[ "$*" == *'sudo -n'*test-network-vm.sh* ]]; then
      exit "${FAKE_GUEST_EXIT:-0}"
    fi ;;
  scp)
    last="${@: -1}"
    if [[ "$*" == *':/tmp/kavernis-network-vm-'*'/reports/.'* ]]; then
      mkdir -p "$last"
      printf '[]\\n' > "$last/junit.xml"
      printf '{}\\n' > "$last/metadata.json"
    fi ;;
  timeout) shift; exec "$@" ;;
  sleep) : ;;
esac
""",
        encoding="utf-8",
    )
    dispatcher.chmod(0o755)
    for name in (
        "git",
        "qemu-img",
        "cloud-localds",
        "ssh-keygen",
        "virsh",
        "virt-install",
        "ssh",
        "scp",
        "timeout",
        "sleep",
    ):
        (tools / name).symlink_to(dispatcher)
    return tools, state


def run_harness(
    tmp_path: Path, fake_host_tools: tuple[Path, Path], *extra: str, **environment: str
) -> subprocess.CompletedProcess[str]:
    tools, state = fake_host_tools
    base = tmp_path / "base.qcow2"
    base.write_bytes(b"immutable-base")
    key = tmp_path / "key"
    key.write_text("not a real key", encoding="utf-8")
    output = tmp_path / "results"
    output.mkdir()
    env = os.environ | {
        "PATH": f"{tools}:{os.environ['PATH']}",
        "FAKE_STATE": str(state),
    } | environment
    return _run_fake_shell(
        [
            "bash",
            str(HARNESS),
            "--base-image",
            str(base),
            "--ssh-key",
            str(key),
            "--output",
            str(output),
            *extra,
        ],
        text=True,
        capture_output=True,
        env=env,
        timeout=15,
    )


def test_successful_fake_campaign_preserves_base_and_collects_results(
    tmp_path: Path, fake_host_tools: tuple[Path, Path]
) -> None:
    result = run_harness(tmp_path, fake_host_tools)
    assert result.returncode == 0, result.stderr
    assert (tmp_path / "base.qcow2").read_bytes() == b"immutable-base"
    reports = list((tmp_path / "results").glob("network-vm-*/reports/metadata.json"))
    assert len(reports) == 1
    assert not list((tmp_path / "results").glob("network-vm-*/*.qcow2"))


def test_guest_failure_propagates_and_retains_owned_run_when_requested(
    tmp_path: Path, fake_host_tools: tuple[Path, Path]
) -> None:
    result = run_harness(
        tmp_path, fake_host_tools, "--keep-on-failure", FAKE_GUEST_EXIT="9"
    )
    assert result.returncode == 9
    assert "retaining failed disposable VM" in result.stderr
    assert list((tmp_path / "results").glob("network-vm-*/manifest.json"))
    assert list((tmp_path / "results").glob("network-vm-*/*.qcow2"))


def test_preexisting_domain_collision_stops_before_overlay_creation(
    tmp_path: Path, fake_host_tools: tuple[Path, Path]
) -> None:
    result = run_harness(tmp_path, fake_host_tools, FAKE_COLLISION="1")
    assert result.returncode == 64
    assert "pre-existing domain collision" in result.stderr
    assert not list((tmp_path / "results").glob("network-vm-*/*.qcow2"))


def test_partial_provisioning_fails_without_modifying_base_image(
    tmp_path: Path, fake_host_tools: tuple[Path, Path]
) -> None:
    result = run_harness(tmp_path, fake_host_tools, FAKE_VIRT_INSTALL_FAIL="1")
    assert result.returncode == 64
    assert "VM provisioning/startup failed" in result.stderr
    assert (tmp_path / "base.qcow2").read_bytes() == b"immutable-base"
    assert not list((tmp_path / "results").glob("network-vm-*/*.qcow2"))


def test_guest_startup_timeout_is_reported(
    tmp_path: Path, fake_host_tools: tuple[Path, Path]
) -> None:
    result = run_harness(
        tmp_path,
        fake_host_tools,
        "--boot-timeout",
        "1",
        FAKE_SSH_READY="0",
    )
    assert result.returncode == 64
    assert "guest boot/readiness timeout" in result.stderr
