#!/usr/bin/env bash
# Provision one disposable libvirt guest and run scripts/test-network-vm.sh in it.
# It never changes host networking or removes a resource it did not create.
set -Eeuo pipefail
IFS=$'\n\t'

script_dir=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
project_dir=$(CDPATH= cd -- "$script_dir/.." && pwd -P)
base_image=""
revision=HEAD
output_root=""
ssh_key=""
guest_user=kavernis
libvirt_network=default
libvirt_uri=qemu:///system
keep_on_failure=false
reboot_scenarios=false
boot_timeout=180
ssh_timeout=15
test_timeout=900

usage() {
    cat <<'EOF'
Usage: scripts/run-network-vm-tests.sh --base-image FILE --ssh-key FILE --output DIR [options]

Create a copy-on-write Debian 13 libvirt guest, test an exact local Git commit,
collect reports, and remove only resources recorded in this run's manifest.

Required:
  --base-image FILE       immutable prepared Debian 13 qcow2 image
  --ssh-key FILE          private key accepted by the golden image cloud-init user
  --output DIR            parent directory for a new per-run results directory

Options:
  --revision REVISION     local Git revision (default: HEAD)
  --guest-user USER       cloud-init user (default: kavernis)
  --network NAME          existing libvirt management network (default: default)
  --libvirt-uri URI       libvirt URI (default: qemu:///system)
  --boot-timeout SECONDS  guest readiness timeout (default: 180)
  --ssh-timeout SECONDS   one SSH/SCP operation timeout (default: 15)
  --test-timeout SECONDS  guest pytest timeout (default: 900)
  --reboot-scenarios      also run Ethernet, DHCPv6-PD and RA reboot scenarios
  --keep-on-failure       retain the owned VM and overlay for investigation
  -h, --help              show this help

The base image must be prepared by scripts/prepare-debian13-network-test-image.sh.
EOF
}

die() { printf 'run-network-vm-tests: %s\n' "$*" >&2; exit 64; }
note() { printf 'run-network-vm-tests: %s\n' "$*" >&2; }
need_value() { [[ $# -eq 2 && -n $2 && $2 != --* ]] || die "missing value for $1"; }
safe_name() { [[ $1 =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$ ]]; }
positive() { [[ $1 =~ ^[1-9][0-9]*$ ]]; }

while [[ $# -gt 0 ]]; do
    case $1 in
        --base-image) need_value "$1" "${2-}"; base_image=$2; shift 2 ;;
        --revision) need_value "$1" "${2-}"; revision=$2; shift 2 ;;
        --output) need_value "$1" "${2-}"; output_root=$2; shift 2 ;;
        --ssh-key) need_value "$1" "${2-}"; ssh_key=$2; shift 2 ;;
        --guest-user) need_value "$1" "${2-}"; guest_user=$2; shift 2 ;;
        --network) need_value "$1" "${2-}"; libvirt_network=$2; shift 2 ;;
        --libvirt-uri) need_value "$1" "${2-}"; libvirt_uri=$2; shift 2 ;;
        --boot-timeout) need_value "$1" "${2-}"; boot_timeout=$2; shift 2 ;;
        --ssh-timeout) need_value "$1" "${2-}"; ssh_timeout=$2; shift 2 ;;
        --test-timeout) need_value "$1" "${2-}"; test_timeout=$2; shift 2 ;;
        --keep-on-failure) keep_on_failure=true; shift ;;
        --reboot-scenarios) reboot_scenarios=true; shift ;;
        -h|--help) usage; exit 0 ;;
        *) die "unknown option: $1" ;;
    esac
done

[[ -n $base_image && -n $output_root && -n $ssh_key ]] || die "--base-image, --ssh-key, and --output are required"
[[ -f $base_image && ! -L $base_image ]] || die "--base-image must be a regular non-symlink file"
[[ -f $ssh_key && ! -L $ssh_key ]] || die "--ssh-key must be a regular non-symlink file"
[[ -d $output_root ]] || die "--output must be an existing directory"
safe_name "$guest_user" || die "unsafe --guest-user"
safe_name "$libvirt_network" || die "unsafe --network"
for duration in "$boot_timeout" "$ssh_timeout" "$test_timeout"; do positive "$duration" || die "timeouts must be positive integers"; done
[[ $revision =~ ^[A-Za-z0-9][A-Za-z0-9._/-]*$ && $revision != *..* && $revision != -* ]] \
    || die "unsafe --revision"

for program in git qemu-img virt-install virsh cloud-localds ssh scp ssh-keygen timeout python3; do
    command -v "$program" >/dev/null || die "required host tool is unavailable: $program"
done

base_image=$(realpath -e -- "$base_image")
output_root=$(realpath -e -- "$output_root")
ssh_key=$(realpath -e -- "$ssh_key")
commit=$(git -C "$project_dir" rev-parse --verify "${revision}^{commit}") \
    || die "revision is not a local commit: $revision"
[[ $commit =~ ^[0-9a-f]{40}$ ]] || die "Git returned an invalid commit identifier"
branch=$(git -C "$project_dir" branch --show-current || true)
[[ -n $branch ]] || branch=$revision

run_id="$(date -u +%Y%m%dT%H%M%SZ)-$(od -An -N6 -tx1 /dev/urandom | tr -d ' \n')"
domain="kavernis-it-$run_id"
run_dir="$output_root/network-vm-$run_id"
mkdir -m 0700 "$run_dir" || die "could not create unique results directory"
overlay="$run_dir/$domain.qcow2"
seed="$run_dir/$domain-seed.iso"
manifest="$run_dir/manifest.json"
known_hosts="$run_dir/known_hosts"
host_log="$run_dir/host.log"
remote_dir="/tmp/kavernis-network-vm-$run_id"
if [[ $reboot_scenarios == true ]]; then
    remote_dir="/var/tmp/kavernis-network-vm-$run_id"
fi
domain_created=false
run_result=1
cleanup_error=0

VIRSH=(virsh --connect "$libvirt_uri")
SSH=(ssh -i "$ssh_key" -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$known_hosts" -o ConnectTimeout="$ssh_timeout")
SCP=(scp -i "$ssh_key" -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$known_hosts" -o ConnectTimeout="$ssh_timeout")

write_manifest() {
    RUN_ID=$run_id DOMAIN=$domain OVERLAY=$overlay SEED=$seed BASE=$base_image RUN_DIR=$run_dir \
        COMMIT=$commit NETWORK=$libvirt_network URI=$libvirt_uri python3 - "$manifest" <<'PY'
import json, os, sys
json.dump({"format": 1, "run_id": os.environ["RUN_ID"], "domain": os.environ["DOMAIN"],
           "overlay": os.environ["OVERLAY"], "seed": os.environ["SEED"],
           "base_image": os.environ["BASE"], "run_directory": os.environ["RUN_DIR"],
           "commit": os.environ["COMMIT"], "network": os.environ["NETWORK"],
           "libvirt_uri": os.environ["URI"], "created_by": "run-network-vm-tests.sh"},
          open(sys.argv[1], "w", encoding="utf-8"), sort_keys=True, indent=2)
PY
}

owns_domain() {
    [[ $domain_created == true ]] || return 1
    "${VIRSH[@]}" dumpxml "$domain" 2>/dev/null | grep -F "file='$overlay'" >/dev/null
}

cleanup() {
    local status=$?
    trap - EXIT
    # Before the guest runner has set run_result, retain the original error
    # classification (for example unsafe input or a boot timeout).
    if ((run_result == 1 && status != 0)); then
        run_result=$status
    fi
    if [[ $keep_on_failure == true && $run_result != 0 ]]; then
        note "retaining failed disposable VM $domain; manifest: $manifest"
        exit "$status"
    fi
    if owns_domain; then
        "${VIRSH[@]}" shutdown "$domain" >>"$host_log" 2>&1 || true
        local deadline=$((SECONDS + 60))
        while "${VIRSH[@]}" domstate "$domain" 2>/dev/null | grep -E 'running|paused|in shutdown' >/dev/null; do
            ((SECONDS < deadline)) || break
            sleep 2
        done
        if "${VIRSH[@]}" domstate "$domain" 2>/dev/null | grep -E 'running|paused|in shutdown' >/dev/null; then
            "${VIRSH[@]}" destroy "$domain" >>"$host_log" 2>&1 || cleanup_error=1
        fi
        owns_domain && "${VIRSH[@]}" undefine "$domain" --nvram >>"$host_log" 2>&1 || cleanup_error=1
    elif [[ $domain_created == true ]]; then
        note "refusing cleanup: domain ownership cannot be established"
        cleanup_error=1
    fi
    # These are paths created under this unique run directory, never the backing image.
    [[ ! -e $overlay || -f $overlay ]] && rm -f -- "$overlay" || cleanup_error=1
    [[ ! -e $seed || -f $seed ]] && rm -f -- "$seed" || cleanup_error=1
    if ((cleanup_error != 0)); then
        note "cleanup failed; inspect manifest: $manifest"
        [[ $run_result != 0 ]] || run_result=72
    fi
    exit "$run_result"
}
trap cleanup EXIT

{
    printf 'run_id=%s\ndomain=%s\ncommit=%s\n' "$run_id" "$domain" "$commit"
    printf 'base_image=%s\n' "$base_image"
} >"$host_log"

qemu-img info --output=json "$base_image" | python3 -c '
import json, sys
info = json.load(sys.stdin)
assert info.get("format") == "qcow2", "base image must be qcow2"
' || die "base image is not a readable qcow2 image"
"${VIRSH[@]}" net-info "$libvirt_network" >/dev/null || die "libvirt network does not exist: $libvirt_network"
"${VIRSH[@]}" net-info "$libvirt_network" | grep -E '^Active:[[:space:]]+yes$' >/dev/null \
    || die "libvirt network is not active: $libvirt_network"
if "${VIRSH[@]}" dominfo "$domain" >/dev/null 2>&1; then
    die "refusing pre-existing domain collision: $domain"
fi

ssh_public_key=$(ssh-keygen -y -f "$ssh_key") || die "could not read SSH public key"
cat >"$run_dir/user-data" <<EOF
#cloud-config
users:
  - name: $guest_user
    sudo: ALL=(ALL) NOPASSWD:ALL
    shell: /bin/bash
    ssh_authorized_keys:
      - $ssh_public_key
runcmd:
  - [ /bin/sh, -ec, 'ip -j route show default | python3 -c "import json,sys; r=json.load(sys.stdin); print(next((x[\"dev\"] for x in r if x.get(\"dev\")), \"\"))" > /run/kavernis-network-vm-management-interface; printf "%s\\n" "$run_id" > /run/kavernis-network-vm-run-id; chmod 0644 /run/kavernis-network-vm-*' ]
EOF
cat >"$run_dir/meta-data" <<EOF
instance-id: kavernis-$run_id
local-hostname: $domain
EOF
cloud-localds "$seed" "$run_dir/user-data" "$run_dir/meta-data" >>"$host_log" 2>&1 \
    || die "could not create cloud-init seed"
qemu-img create -f qcow2 -F qcow2 -b "$base_image" "$overlay" >>"$host_log" 2>&1 \
    || die "could not create copy-on-write overlay"
write_manifest

virt-install --connect "$libvirt_uri" --name "$domain" --memory 2048 --vcpus 2 --import \
    --disk "path=$overlay,format=qcow2,bus=virtio" --disk "path=$seed,device=cdrom" \
    --network "network=$libvirt_network,model=virtio" \
    --network "type=user,model=e1000e,mac=52:54:00:4b:56:01" \
    --network "type=user,model=e1000e,mac=52:54:00:4b:56:02,link.state=down" \
    --os-variant debian13 --graphics none \
    --noautoconsole >>"$host_log" 2>&1 || die "VM provisioning/startup failed"
domain_created=true

guest_address=""
deadline=$((SECONDS + boot_timeout))
while ((SECONDS < deadline)); do
    # Use libvirt's DHCP lease data rather than hostname resolution. This keeps
    # the management path independent of the guest devices exercised by pytest.
    guest_address=$("${VIRSH[@]}" domifaddr "$domain" --source lease 2>>"$host_log" \
        | awk 'NR > 2 && $4 ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\// {sub(/\/.*/, "", $4); print $4; exit}')
    if [[ -n $guest_address ]] && timeout "$ssh_timeout" "${SSH[@]}" "$guest_user@$guest_address" true >>"$host_log" 2>&1; then
        break
    fi
    guest_address=""
    sleep 3
done
[[ -n $guest_address ]] || die "guest boot/readiness timeout after ${boot_timeout}s"
guest="$guest_user@$guest_address"

git -C "$project_dir" archive --format=tar "$commit" >"$run_dir/source.tar" \
    || die "could not archive requested revision"
COMMIT=$commit BRANCH=$branch python3 - >"$run_dir/revision.json" <<'PY'
import json, os, sys
json.dump({"commit": os.environ["COMMIT"], "branch": os.environ["BRANCH"]}, sys.stdout)
PY
timeout "$ssh_timeout" "${SSH[@]}" "$guest" "mkdir -p '$remote_dir/source' '$remote_dir/reports'" >>"$host_log" 2>&1 \
    || die "guest test setup failed"
timeout "$ssh_timeout" "${SCP[@]}" "$run_dir/source.tar" "$run_dir/revision.json" "$guest:$remote_dir/" >>"$host_log" 2>&1 \
    || die "source transfer failed"
timeout "$ssh_timeout" "${SSH[@]}" "$guest" "tar -xf '$remote_dir/source.tar' -C '$remote_dir/source' && mv '$remote_dir/revision.json' '$remote_dir/source/.kavernis-test-revision.json' && chmod +x '$remote_dir/source/scripts/test-network-vm.sh'" >>"$host_log" 2>&1 \
    || die "guest source preparation failed"

set +e
timeout "$((test_timeout + 120))" "${SSH[@]}" "$guest" \
    "sudo -n '$remote_dir/source/scripts/test-network-vm.sh' --source '$remote_dir/source' --output '$remote_dir/reports' --timeout '$test_timeout' --run-id '$run_id'" \
    >>"$host_log" 2>&1
run_result=$?
set -e

mkdir -p "$run_dir/reports"
set +e
timeout "$ssh_timeout" "${SCP[@]}" "$guest:$remote_dir/reports/*" "$run_dir/reports/" >>"$host_log" 2>&1
collect_status=$?
set -e
if ((collect_status != 0)); then
    note "artifact collection failed (guest may be unreachable); see $host_log"
    ((run_result != 0)) || run_result=71
fi

run_reboot_scenario() {
    local scenario=$1 phase_variable=$2 test_file=$3
    local old_boot guard runner phase outcome deadline destination="$run_dir/reboot-$1"
    mkdir -p "$destination" || return 71
    owns_domain || return 70
    guard="test \"\$(cat /var/lib/cloud/data/instance-id)\" = 'kavernis-$run_id' && systemd-detect-virt --vm >/dev/null && sudo -n grep -qx 'KAVERNIS_DISPOSABLE_NETWORKD_TEST_IMAGE=1' /etc/kavernis/disposable-networkd-test-image"
    runner="cd '$remote_dir/source' && sudo -n env PYTHONPATH='$remote_dir/source/backend' KAVERNIS_DISPOSABLE_NETWORKD_VM=1"
    old_boot=$(timeout "$ssh_timeout" "${SSH[@]}" "$guest" "$guard && cat /proc/sys/kernel/random/boot_id") || return 70
    [[ $old_boot =~ ^[0-9a-f-]{36}$ ]] || return 70
    printf '%s\n' "$old_boot" >"$destination/boot-before"
    for phase in prepare verify; do
        outcome=0
        timeout "$test_timeout" "${SSH[@]}" "$guest" \
            "$guard && $runner $phase_variable=$phase pytest -q '$test_file' --junitxml='$remote_dir/$scenario-$phase.xml'" \
            >"$destination/$phase.log" 2>&1 || outcome=$?
        timeout "$ssh_timeout" "${SCP[@]}" "$guest:$remote_dir/$scenario-$phase.xml" \
            "$destination/$phase.xml" >>"$host_log" 2>&1 || { ((outcome != 0)) || outcome=71; }
        timeout "$ssh_timeout" "${SSH[@]}" "$guest" \
            "$guard && sudo -n journalctl -b --no-pager -u systemd-networkd.service -u systemd-udevd.service -u kavernis-dhcpv6-pd.service -u kavernis-dhcpv6-pd-reconciler.service -u kavernis-dhcpv6-pd-ra.service" \
            >"$destination/$phase-journal.log" 2>>"$host_log" || { ((outcome != 0)) || outcome=71; }
        ((outcome == 0)) || return "$outcome"
        if [[ $phase == prepare ]]; then
            owns_domain || return 70
            timeout "$ssh_timeout" "${SSH[@]}" "$guest" "$guard && sudo -n systemctl --no-block reboot" \
                >>"$host_log" 2>&1 || return 70
            deadline=$((SECONDS + boot_timeout))
            until timeout "$ssh_timeout" "${SSH[@]}" "$guest" \
                "$guard && test \"\$(cat /proc/sys/kernel/random/boot_id)\" != '$old_boot' && cat /proc/sys/kernel/random/boot_id" \
                >"$destination/boot-after" 2>>"$host_log"; do
                ((SECONDS < deadline)) || return 70
                sleep 3
            done
        fi
    done
}

if ((run_result == 0)) && [[ $reboot_scenarios == true ]]; then
    run_reboot_scenario ethernet KAVERNIS_ETHERNET_REBOOT_PHASE tests/integration/test_ethernet_vm.py::test_ethernet_reboot \
        || run_result=$?
    if ((run_result == 0)); then
        run_reboot_scenario pd KAVERNIS_PD_REBOOT_PHASE tests/integration/test_pd_reboot_vm.py \
            || run_result=$?
    fi
    if ((run_result == 0)); then
        run_reboot_scenario ra KAVERNIS_RA_REBOOT_PHASE tests/integration/test_ra_reboot_vm.py \
            || run_result=$?
    fi
fi
if ((run_result == 0)); then
    note "native Debian 13 integration suite passed; reports: $run_dir/reports"
else
    note "native Debian 13 integration suite failed with status $run_result; reports: $run_dir/reports"
fi
exit "$run_result"
