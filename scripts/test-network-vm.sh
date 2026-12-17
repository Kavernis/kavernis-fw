#!/usr/bin/env bash
# Run Kavernis' privileged networkd tests inside a prepared disposable Debian VM.
# This program intentionally refuses ordinary hosts; see docs/debian13-integration-testing.md.
set -Eeuo pipefail
IFS=$'\n\t'

readonly IMAGE_SENTINEL=/etc/kavernis/disposable-networkd-test-image
readonly RUN_MARKER=/run/kavernis-disposable-networkd-test-vm
source_dir=""
output_dir=""
test_timeout=900
expected_run_id=""

usage() {
    cat <<'EOF'
Usage: scripts/test-network-vm.sh --source DIR --output DIR [options]

Run the real, privileged systemd-networkd integration suite in a prepared
Debian 13 disposable VM. This command must be run as root by the host harness.

Options:
  --source DIR          unpacked Kavernis source tree
  --output DIR          empty or new directory for reports
  --timeout SECONDS     bounded pytest timeout (default: 900)
  --run-id ID           require the cloud-init per-run identity to match ID
  -h, --help            show this help
EOF
}

die() { printf 'test-network-vm: %s\n' "$*" >&2; exit 64; }

require_value() {
    [[ $# -eq 2 && -n $2 && $2 != --* ]] || die "missing value for $1"
}

while [[ $# -gt 0 ]]; do
    case $1 in
        --source) require_value "$1" "${2-}"; source_dir=$2; shift 2 ;;
        --output) require_value "$1" "${2-}"; output_dir=$2; shift 2 ;;
        --timeout) require_value "$1" "${2-}"; test_timeout=$2; shift 2 ;;
        --run-id) require_value "$1" "${2-}"; expected_run_id=$2; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) die "unknown option: $1" ;;
    esac
done

[[ $EUID -eq 0 ]] || die "must run as root inside the disposable VM"
[[ -n $source_dir && -d $source_dir ]] || die "--source must be an existing directory"
[[ -n $output_dir ]] || die "--output is required"
[[ $test_timeout =~ ^[1-9][0-9]*$ ]] || die "--timeout must be a positive integer"
[[ ${output_dir:0:1} == / ]] || die "--output must be an absolute path"
[[ -z $expected_run_id || $expected_run_id =~ ^[A-Za-z0-9][A-Za-z0-9._-]{7,127}$ ]] \
    || die "unsafe --run-id"

require_debian_13() {
    [[ -r /etc/os-release ]] || die "cannot read /etc/os-release"
    # shellcheck disable=SC1091
    . /etc/os-release
    [[ ${ID-} == debian && ${VERSION_ID-} == 13 ]] \
        || die "requires Debian 13; found ${ID-unknown} ${VERSION_ID-unknown}"
}

validate_image_identity() {
    [[ -f $IMAGE_SENTINEL && ! -L $IMAGE_SENTINEL ]] \
        || die "missing prepared golden-image sentinel: $IMAGE_SENTINEL"
    [[ $(stat -c '%U:%G:%a' "$IMAGE_SENTINEL") == root:root:644 ]] \
        || die "golden-image sentinel has unsafe ownership or mode"
    grep -qx 'KAVERNIS_DISPOSABLE_NETWORKD_TEST_IMAGE=1' "$IMAGE_SENTINEL" \
        || die "golden-image sentinel contents are invalid"
    systemd-detect-virt --vm >/dev/null \
        || die "refusing to run outside a virtual machine"
    if [[ -n $expected_run_id ]]; then
        local identity=/run/kavernis-network-vm-run-id
        [[ -f $identity && ! -L $identity ]] || die "missing per-run VM identity"
        [[ $(cat "$identity") == "$expected_run_id" ]] || die "per-run VM identity mismatch"
    fi
}

validate_network_safety() {
    systemctl is-active --quiet systemd-networkd.service \
        || die "systemd-networkd is not active"
    command -v networkctl >/dev/null || die "networkctl is unavailable"
    networkctl list >/dev/null || die "networkctl cannot inspect the guest"
    local management_file=/run/kavernis-network-vm-management-interface
    [[ -f $management_file && ! -L $management_file ]] \
        || die "missing cloud-init management-interface identity"
    local management_if
    management_if=$(<"$management_file")
    [[ $management_if =~ ^[A-Za-z0-9_.:-]{1,15}$ ]] || die "unsafe management interface"
    [[ -e /sys/class/net/$management_if ]] || die "management interface does not exist"
    local default_if
    default_if=$(ip -j route show default | python3 -c '
import json, sys
routes = json.load(sys.stdin)
devices = {route.get("dev") for route in routes if route.get("dev")}
print(next(iter(devices)) if len(devices) == 1 else "")
')
    [[ $default_if == "$management_if" ]] \
        || die "default route is not on the designated management interface"
    [[ $management_if != kv-test-* && $management_if != kv-rec-* ]] \
        || die "management interface overlaps test fixture namespace"
    if ip -j link show | grep -E '"ifname":"kv-(test|rec)-' >/dev/null; then
        die "fixture-named links already exist; refusing to adopt them"
    fi
    if compgen -G '/run/systemd/network/10-kavernis-*' >/dev/null; then
        die "existing Kavernis networkd artifacts found in guest"
    fi
}

validate_dependencies() {
    local missing=()
    local program
    for program in python3 pytest ip ethtool journalctl timeout git; do
        command -v "$program" >/dev/null || missing+=("$program")
    done
    python3 - <<'PY' || missing+=("python modules: jinja2,pydantic,yaml")
import jinja2, pydantic, yaml
PY
    ((${#missing[@]} == 0)) || die "missing test dependencies: ${missing[*]}"
    modinfo e1000e >/dev/null 2>&1 || [[ -d /sys/module/e1000e ]] \
        || die "the active Debian kernel lacks the e1000e test NIC driver"
}

capture_network_json() {
    local destination=$1
    python3 - "$destination" <<'PY'
import json
import subprocess
import sys

def query(*args):
    result = subprocess.run(args, check=False, capture_output=True, text=True)
    try:
        return json.loads(result.stdout) if result.returncode == 0 else {"error": result.stderr}
    except json.JSONDecodeError:
        return {"error": result.stdout + result.stderr}

with open(sys.argv[1], "w", encoding="utf-8") as report:
    json.dump({"links": query("ip", "-j", "-d", "link", "show"),
               "addresses": query("ip", "-j", "address", "show"),
               "routes": query("ip", "-j", "route", "show"),
               "networkctl": query("networkctl", "--json=short", "list")}, report,
              sort_keys=True, indent=2)
    report.write("\n")
PY
}

write_metadata() {
    local result=$1 pytest_status=$2 collection_status=$3 started_at=$4
    SOURCE_DIR=$source_dir OUTPUT_DIR=$output_dir RESULT=$result PYTEST_STATUS=$pytest_status \
        COLLECTION_STATUS=$collection_status STARTED_AT=$started_at python3 - <<'PY'
import json
import os
import platform
import subprocess
from datetime import datetime, timezone
from pathlib import Path

source = Path(os.environ["SOURCE_DIR"])
revision = {"commit": "unknown", "branch": "unknown"}
record = source / ".kavernis-test-revision.json"
if record.exists():
    revision.update(json.loads(record.read_text(encoding="utf-8")))
else:
    for key, args in (("commit", ["git", "rev-parse", "HEAD"]),
                      ("branch", ["git", "branch", "--show-current"])):
        completed = subprocess.run(args, cwd=source, text=True, capture_output=True)
        if completed.returncode == 0 and completed.stdout.strip():
            revision[key] = completed.stdout.strip()
release = {}
for line in Path("/etc/os-release").read_text(encoding="utf-8").splitlines():
    if "=" in line:
        key, value = line.split("=", 1)
        release[key] = value.strip('"')
systemd = subprocess.run(["systemctl", "--version"], text=True, capture_output=True)
ethtool = subprocess.run(["ethtool", "--version"], text=True, capture_output=True)
pd_packages = {}
for package in ("dhcpcd-base", "radvd", "dnsmasq-base"):
    version = subprocess.run(
        ["dpkg-query", "-W", "-f=${Version}", package], text=True, capture_output=True
    )
    if version.returncode == 0:
        pd_packages[package] = version.stdout.strip()
Path(os.environ["OUTPUT_DIR"], "metadata.json").write_text(json.dumps({
    "result": os.environ["RESULT"],
    "pytest_exit_code": int(os.environ["PYTEST_STATUS"]),
    "artifact_collection_exit_code": int(os.environ["COLLECTION_STATUS"]),
    "started_at": os.environ["STARTED_AT"],
    "finished_at": datetime.now(timezone.utc).isoformat(),
    "git_commit": revision["commit"], "git_branch": revision["branch"],
    "debian_version": release.get("VERSION_ID", "unknown"),
    "kernel_version": platform.release(),
    "ethtool_version": ethtool.stdout.strip() if ethtool.returncode == 0 else "unknown",
    "dhcpv6_pd_packages": pd_packages,
    "systemd_version": systemd.stdout.splitlines()[0] if systemd.returncode == 0 else "unknown",
}, sort_keys=True, indent=2) + "\n", encoding="utf-8")
PY
}

mkdir -p "$output_dir"
[[ -z $(find "$output_dir" -mindepth 1 -maxdepth 1 -print -quit) ]] \
    || die "--output must be empty to prevent report overwrite"
require_debian_13
validate_image_identity
validate_network_safety
validate_dependencies

# This marker is intentionally late: all OS, VM, image, networkd, management-path,
# and dependency checks above must succeed before pytest can see its existing gate.
install -o root -g root -m 0600 /dev/null "$RUN_MARKER"
started_at=$(date --utc --iso-8601=seconds)
collection_status=0
pytest_status=0
capture_network_json "$output_dir/network-before.json" || collection_status=$?
if ((collection_status != 0)); then
    printf 'could not capture pre-test network state\n' >&2
fi

set +e
cd "$source_dir"
KAVERNIS_DISPOSABLE_NETWORKD_VM=1 KAVERNIS_RUN_NETNS_TESTS=1 PYTHONPATH="$source_dir/backend${PYTHONPATH:+:$PYTHONPATH}" \
    timeout --preserve-status "$test_timeout" \
    pytest -q tests/integration --junitxml="$output_dir/junit.xml" >"$output_dir/pytest.log" 2>&1
pytest_status=$?
set -e

capture_network_json "$output_dir/network-after.json" || collection_status=$?
journalctl -u systemd-networkd.service --since "$started_at" --no-pager \
    >"$output_dir/networkd-journal.log" 2>&1 || collection_status=$?
journalctl -u systemd-udevd.service --since "$started_at" --no-pager \
    >"$output_dir/udev-journal.log" 2>&1 || collection_status=$?
journalctl -u kavernis-dhcpv6-pd.service -u kavernis-dhcpv6-pd-reconciler.service \
    -u kavernis-dhcpv6-pd-ra.service \
    --since "$started_at" --no-pager >"$output_dir/dhcpv6-pd-journal.log" 2>&1 \
    || collection_status=$?

result=success
if ((pytest_status != 0)); then
    result=failed
elif ((collection_status != 0)); then
    result=artifact-collection-failed
fi
write_metadata "$result" "$pytest_status" "$collection_status" "$started_at" || {
    # Metadata is mandatory. Preserve a real test failure if one already happened.
    ((pytest_status != 0)) || exit 70
}
rm -f "$RUN_MARKER"

# Log collection never converts a failed test into success. A passed test with
# incomplete mandatory diagnostics is an infrastructure failure.
if ((pytest_status != 0)); then
    exit "$pytest_status"
fi
if ((collection_status != 0)); then
    exit 70
fi
