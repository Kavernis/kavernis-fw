"""Non-destructive contract tests for the libvirt VM harness.

The harness runs in the unit suite's script sandbox, where every command is a
fake executable or an allowlisted benign utility: no VM, SSH connection, image,
or host network resource is created by these tests.
"""

import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[2]
HARNESS = ROOT / "scripts" / "run-network-vm-tests.sh"

FAKE_TOOLS = (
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
)
FAKE_TOOL = """set -eu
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
      *net-info*)
        printf 'Active: yes\\n'
        if [[ ${FAKE_LONG_LIBVIRT_OUTPUT:-0} == 1 ]]; then
          printf '%131072s\\n' ''
        fi ;;
      *dominfo*) [[ ${FAKE_COLLISION:-0} == 1 ]] && exit 0 || exit 1 ;;
      *domifaddr*)
        printf ' Name MAC Protocol Address\\n--------------------------------\\n'
        printf ' vnet0 00:00 ipv4 192.0.2.10/24\\n' ;;
      *dumpxml*)
        printf "<disk><source file='%s'/></disk>\\n" "$(cat "$FAKE_STATE")"
        if [[ ${FAKE_LONG_LIBVIRT_OUTPUT:-0} == 1 ]]; then
          printf '%131072s\\n' ''
        fi ;;
      *domstate*) printf 'shut off\\n' ;;
      *) : ;;
    esac ;;
  virt-install)
    # Stands for a host command a future harness revision might add.
    if [[ -n ${FAKE_EXTRA_COMMAND:-} ]]; then $FAKE_EXTRA_COMMAND; fi
    [[ ${FAKE_VIRT_INSTALL_FAIL:-0} == 1 ]] && exit 8 || : ;;
  ssh)
    if [[ "$*" == *' true' ]] && [[ ${FAKE_SSH_READY:-1} != 1 ]]; then exit 255; fi
    if [[ "$*" == *'sudo -n'*test-network-vm.sh* ]]; then
      exit "${FAKE_GUEST_EXIT:-0}"
    fi ;;
  scp)
    last="${@: -1}"
    if [[ "$*" == *':/tmp/kavernis-network-vm-'*'/reports/*'* ]]; then
      mkdir -p "$last"
      printf '[]\\n' > "$last/junit.xml"
      printf '{}\\n' > "$last/metadata.json"
    fi ;;
  timeout) shift; exec "$@" ;;
  sleep) : ;;
esac
"""


@pytest.fixture
def fake_host_tools(tmp_path: Path, script_sandbox) -> Path:
    """Replace every libvirt, SSH, Git and timing tool the harness calls."""
    for name in FAKE_TOOLS:
        script_sandbox.install_fake(name, FAKE_TOOL)
    return tmp_path / "state"


def run_harness(
    tmp_path: Path, script_sandbox, state: Path, *extra: str, **environment: str
) -> subprocess.CompletedProcess[str]:
    base = tmp_path / "base.qcow2"
    base.write_bytes(b"immutable-base")
    key = tmp_path / "key"
    key.write_text("not a real key", encoding="utf-8")
    output = tmp_path / "results"
    output.mkdir()
    return script_sandbox.run(
        HARNESS,
        "--base-image",
        str(base),
        "--ssh-key",
        str(key),
        "--output",
        str(output),
        *extra,
        timeout=15,
        FAKE_STATE=str(state),
        **environment,
    )


def test_successful_fake_campaign_preserves_base_and_collects_results(
    tmp_path: Path, script_sandbox, fake_host_tools: Path
) -> None:
    result = run_harness(tmp_path, script_sandbox, fake_host_tools)
    assert result.returncode == 0, result.stderr
    assert (tmp_path / "base.qcow2").read_bytes() == b"immutable-base"
    reports = list((tmp_path / "results").glob("network-vm-*/reports/metadata.json"))
    assert len(reports) == 1
    assert not list((tmp_path / "results").glob("network-vm-*/*.qcow2"))


def test_libvirt_checks_read_past_matching_output(
    tmp_path: Path, script_sandbox, fake_host_tools: Path
) -> None:
    result = run_harness(
        tmp_path, script_sandbox, fake_host_tools, FAKE_LONG_LIBVIRT_OUTPUT="1"
    )
    assert result.returncode == 0, result.stderr
    assert not list((tmp_path / "results").glob("network-vm-*/*.qcow2"))


def test_guest_failure_propagates_and_retains_owned_run_when_requested(
    tmp_path: Path, script_sandbox, fake_host_tools: Path
) -> None:
    result = run_harness(
        tmp_path,
        script_sandbox,
        fake_host_tools,
        "--keep-on-failure",
        FAKE_GUEST_EXIT="9",
    )
    assert result.returncode == 9
    assert "retaining failed disposable VM" in result.stderr
    assert list((tmp_path / "results").glob("network-vm-*/manifest.json"))
    assert list((tmp_path / "results").glob("network-vm-*/*.qcow2"))


def test_preexisting_domain_collision_stops_before_overlay_creation(
    tmp_path: Path, script_sandbox, fake_host_tools: Path
) -> None:
    result = run_harness(tmp_path, script_sandbox, fake_host_tools, FAKE_COLLISION="1")
    assert result.returncode == 64
    assert "pre-existing domain collision" in result.stderr
    assert not list((tmp_path / "results").glob("network-vm-*/*.qcow2"))


def test_partial_provisioning_fails_without_modifying_base_image(
    tmp_path: Path, script_sandbox, fake_host_tools: Path
) -> None:
    result = run_harness(
        tmp_path, script_sandbox, fake_host_tools, FAKE_VIRT_INSTALL_FAIL="1"
    )
    assert result.returncode == 64
    assert "VM provisioning/startup failed" in result.stderr
    assert (tmp_path / "base.qcow2").read_bytes() == b"immutable-base"
    assert not list((tmp_path / "results").glob("network-vm-*/*.qcow2"))


def test_guest_startup_timeout_is_reported(
    tmp_path: Path, script_sandbox, fake_host_tools: Path
) -> None:
    result = run_harness(
        tmp_path,
        script_sandbox,
        fake_host_tools,
        "--boot-timeout",
        "1",
        FAKE_SSH_READY="0",
    )
    assert result.returncode == 64
    assert "guest boot/readiness timeout" in result.stderr


def test_native_network_command_in_the_harness_fails_the_test(
    tmp_path: Path, script_sandbox, fake_host_tools: Path
) -> None:
    with pytest.raises(AssertionError, match="native network-management.*: ip -V;"):
        run_harness(
            tmp_path, script_sandbox, fake_host_tools, FAKE_EXTRA_COMMAND="ip -V"
        )


def test_unlisted_host_command_in_the_harness_is_not_found(
    tmp_path: Path, script_sandbox, fake_host_tools: Path
) -> None:
    result = run_harness(
        tmp_path,
        script_sandbox,
        fake_host_tools,
        FAKE_EXTRA_COMMAND="ethtool --version",
    )
    assert result.returncode == 64
    assert "VM provisioning/startup failed" in result.stderr
    (log,) = (tmp_path / "results").glob("network-vm-*/host.log")
    assert "ethtool: command not found" in log.read_text()
    assert not list((tmp_path / "results").glob("network-vm-*/*.qcow2"))
