#!/usr/bin/env bash
# Run only in the disposable Debian 13 VM that will become the golden image.
set -Eeuo pipefail
IFS=$'\n\t'

management_interface=""
allow_reboot=false

usage() {
    cat <<'EOF'
Usage: scripts/prepare-debian13-network-test-image.sh --management-interface IFACE \
       --yes-this-is-a-disposable-golden-image [--reboot]

Prepare a Debian 13 reference-image build VM to use systemd-networkd exclusively.
This command deliberately refuses non-VMs and requires an explicit acknowledgement.
It changes networking in the current guest; never run it on a development host.
EOF
}
die() { printf 'prepare-debian13-network-test-image: %s\n' "$*" >&2; exit 64; }

confirmed=false
while [[ $# -gt 0 ]]; do
    case $1 in
        --management-interface) [[ -n ${2-} ]] || die "missing interface"; management_interface=$2; shift 2 ;;
        --yes-this-is-a-disposable-golden-image) confirmed=true; shift ;;
        --reboot) allow_reboot=true; shift ;;
        -h|--help) usage; exit 0 ;;
        *) die "unknown option: $1" ;;
    esac
done
[[ $confirmed == true ]] || die "explicit disposable-golden-image acknowledgement is required"
[[ $EUID -eq 0 ]] || die "must run as root in the golden-image build VM"
[[ $management_interface =~ ^[A-Za-z0-9_.:-]{1,15}$ ]] || die "unsafe management interface"
[[ -e /sys/class/net/$management_interface ]] || die "management interface does not exist"
. /etc/os-release
[[ ${ID-} == debian && ${VERSION_ID-} == 13 ]] || die "requires Debian 13"
systemd-detect-virt --vm >/dev/null || die "refusing to modify a non-VM host"

backup_root=/var/lib/kavernis/golden-image-network-backup
backup_dir="$backup_root/$(date -u +%Y%m%dT%H%M%SZ)"
install -d -m 0700 "$backup_dir/interfaces.d" /etc/kavernis
install -d -m 0755 /etc/systemd/network
if [[ -e /etc/network/interfaces ]]; then
    cp -a /etc/network/interfaces "$backup_dir/interfaces"
fi
if [[ -d /etc/network/interfaces.d ]]; then
    cp -a /etc/network/interfaces.d/. "$backup_dir/interfaces.d/"
fi

# Preserve legacy files for administrators but neutralize them in this appliance
# image. A comment-only interfaces file leaves loopback to systemd/kernel handling.
if [[ -e /etc/network/interfaces ]]; then
    mv /etc/network/interfaces /etc/network/interfaces.kavernis-disabled
fi
if [[ -d /etc/network/interfaces.d ]] && compgen -G '/etc/network/interfaces.d/*' >/dev/null; then
    mkdir -p /etc/network/interfaces.d.kavernis-disabled
    mv /etc/network/interfaces.d/* /etc/network/interfaces.d.kavernis-disabled/
fi
printf '# Disabled for the Kavernis systemd-networkd golden image.\n' > /etc/network/interfaces

# Cloud-init generated .network files can win by lexical order or match broadly.
# Move only its generated network files aside; retain them verbatim for audit.
install -d -m 0700 "$backup_dir/cloud-init-network"
for file in /etc/systemd/network/*cloud-init*.network /run/systemd/network/*cloud-init*.network; do
    [[ -e $file ]] || continue
    cp -a "$file" "$backup_dir/cloud-init-network/$(basename "$file")"
    if [[ $file == /etc/* ]]; then
        mv "$file" "$file.kavernis-disabled"
    fi
done

# A golden image must have one intentional policy for its management NIC. Keep
# administrator-provided persistent networkd files as disabled backups rather
# than deleting them; broad matches would otherwise also configure test veths.
install -d -m 0700 "$backup_dir/networkd"
for file in /etc/systemd/network/*.network; do
    [[ -e $file ]] || continue
    cp -a "$file" "$backup_dir/networkd/$(basename "$file")"
    mv "$file" "$file.kavernis-disabled"
done
install -d -m 0755 /etc/cloud/cloud.cfg.d
cat > /etc/cloud/cloud.cfg.d/99-kavernis-disable-network-config.cfg <<'EOF'
network:
  config: disabled
EOF

apt-get update
DEBIAN_FRONTEND=noninteractive apt-get install -y \
    linux-image-amd64 systemd systemd-resolved iproute2 ethtool git python3 python3-pytest \
    python3-jinja2 python3-pydantic python3-yaml dhcpcd radvd dnsmasq-base

# The native campaign needs both vendor units to exercise boot conflicts.
systemctl disable --now dhcpcd.service radvd.service

cat > /etc/systemd/network/10-kavernis-management.network <<EOF
[Match]
Name=$management_interface

[Network]
DHCP=yes
IPv6AcceptRA=yes

[DHCPv4]
UseDNS=yes
EOF

# Bring up the replacement manager and its exact DHCP policy before stopping
# the incumbent managers, preserving the console/management recovery path.
systemctl enable systemd-networkd.service systemd-resolved.service
systemctl start systemd-networkd.service systemd-resolved.service
networkctl reload
networkctl reconfigure "$management_interface"

# NetworkManager and ifupdown's service must not compete with networkd. Packages
# are retained so this preparation is reversible from the saved backup.
systemctl disable --now NetworkManager.service 2>/dev/null || true
systemctl disable --now networking.service 2>/dev/null || true

deadline=$((SECONDS + 90))
while ! ip -j route show default | python3 -c 'import json,sys; print(any(x.get("dev") for x in json.load(sys.stdin)))' | grep -qx True; do
    ((SECONDS < deadline)) || die "management DHCP/default route did not become usable"
    sleep 2
done
getent hosts deb.debian.org >/dev/null || die "DNS resolution failed after networkd transition"
systemctl is-active --quiet systemd-networkd.service || die "systemd-networkd is inactive"
networkctl list
ip -j addr
ip -j route
networkctl status "$management_interface" |
    grep -F '/etc/systemd/network/10-kavernis-management.network' >/dev/null \
    || die "management interface is not controlled by Kavernis networkd configuration"
systemctl is-active NetworkManager.service >/dev/null 2>&1 && die "NetworkManager is still active"
systemctl is-active networking.service >/dev/null 2>&1 && die "ifupdown networking service is still active"
if ip -j link show | grep -E '"ifname":"kv-(test|rec)-' >/dev/null; then
    die "golden image must not contain test VLAN/bridge fixture links"
fi
install -o root -g root -m 0644 /dev/null /etc/kavernis/disposable-networkd-test-image
printf 'KAVERNIS_DISPOSABLE_NETWORKD_TEST_IMAGE=1\n' > /etc/kavernis/disposable-networkd-test-image

# A post-boot service makes reboot verification explicit and persistent. Its
# result is recorded, not inferred from this pre-reboot check.
cat > /usr/local/libexec/kavernis-verify-networkd-golden-image <<'EOF'
#!/bin/sh
set -eu
mkdir -p /var/lib/kavernis
systemctl is-active --quiet systemd-networkd.service
networkctl list >/dev/null
ip -j addr >/dev/null
ip -j route >/dev/null
printf '{"verified_after_boot":true}\n' > /var/lib/kavernis/golden-image-network-verify.json
EOF
chmod 0755 /usr/local/libexec/kavernis-verify-networkd-golden-image
cat > /etc/systemd/system/kavernis-golden-network-verify.service <<'EOF'
[Unit]
Description=Verify Kavernis golden image network stack after boot
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/libexec/kavernis-verify-networkd-golden-image

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable kavernis-golden-network-verify.service

printf 'Golden image preparation succeeded. Reboot and verify: systemctl reboot\n'
printf 'After reconnect: systemctl status kavernis-golden-network-verify.service && cat /var/lib/kavernis/golden-image-network-verify.json\n'
if [[ $allow_reboot == true ]]; then
    systemctl reboot
fi
