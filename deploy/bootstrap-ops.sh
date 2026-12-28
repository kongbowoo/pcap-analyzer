#!/usr/bin/env bash
set -euo pipefail
[[ $EUID == 0 && $# == 1 ]] || { echo "Usage: sudo bash deploy/bootstrap-ops.sh /path/to/pcap-ops.pub" >&2; exit 2; }
cd "$(dirname "$0")"
pubkey=$1
[[ -f "$pubkey" ]] || { echo "Public key file missing" >&2; exit 2; }
read -r kind key rest < "$pubkey"
[[ $kind == ssh-ed25519 && $key =~ ^[A-Za-z0-9+/]+={0,2}$ ]] || { echo "Expected one Ed25519 public key" >&2; exit 2; }
ssh-keygen -lf "$pubkey"
if ! id pcapops >/dev/null 2>&1; then
  useradd --system --user-group --home-dir /var/lib/pcap-ops --shell /bin/bash pcapops
fi
[[ $(getent passwd pcapops | cut -d: -f6) == /var/lib/pcap-ops ]] || { echo "pcapops exists with incompatible home" >&2; exit 2; }
install -d -m 0755 -o root -g root /var/lib/pcap-ops /var/lib/pcap-ops/.ssh
install -m 0755 -o root -g root pcap-ops /usr/local/sbin/pcap-ops
install -m 0755 -o root -g root pcap-ops-ssh /usr/local/bin/pcap-ops-ssh
cat > /etc/sudoers.d/pcapops.tmp <<'SUDOERS'
pcapops ALL=(root) NOPASSWD: /usr/local/sbin/pcap-ops status, /usr/local/sbin/pcap-ops health, /usr/local/sbin/pcap-ops resources
SUDOERS
chmod 0440 /etc/sudoers.d/pcapops.tmp
visudo -cf /etc/sudoers.d/pcapops.tmp
mv /etc/sudoers.d/pcapops.tmp /etc/sudoers.d/pcapops
printf 'restrict,command="/usr/local/bin/pcap-ops-ssh" %s %s\n' "$kind" "$key" > /var/lib/pcap-ops/.ssh/authorized_keys
chmod 0644 /var/lib/pcap-ops/.ssh/authorized_keys
echo "Read-only pcapops account prepared. No application service, firewall rule, or public port was changed."
