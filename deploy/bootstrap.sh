#!/usr/bin/env bash
set -euo pipefail
[[ $EUID == 0 && $# == 1 ]] || { echo "Usage: sudo bash deploy/bootstrap.sh /path/to/ci-deploy.pub" >&2; exit 2; }
cd "$(dirname "$0")"
pubkey=$1
[[ -f $pubkey ]] || { echo "Public key file missing" >&2; exit 2; }
# Accept exactly one Ed25519 public key, not options or multiple keys.
read -r kind key rest < "$pubkey"
[[ $kind == ssh-ed25519 && $key =~ ^[A-Za-z0-9+/]+={0,2}$ ]] || { echo "Expected an Ed25519 public key" >&2; exit 2; }
ssh-keygen -lf "$pubkey"
command -v docker >/dev/null
docker compose version
version=$(docker version --format '{{.Server.Version}}')
major=${version%%.*}
[[ $major =~ ^[0-9]+$ && $major -ge 28 ]] || { echo "Docker Engine >=28 is required for loopback port isolation" >&2; exit 2; }
if ! id pcapdeploy >/dev/null 2>&1; then
  useradd --system --user-group --home-dir /var/lib/pcap-deploy --shell /bin/bash pcapdeploy
fi
# Do not silently repurpose an unrelated account.
[[ $(getent passwd pcapdeploy | cut -d: -f6) == /var/lib/pcap-deploy ]] || { echo "pcapdeploy user already exists with incompatible home" >&2; exit 2; }
install -d -m 0755 -o root -g root /var/lib/pcap-deploy /var/lib/pcap-deploy/.ssh
install -d -m 0700 -o root -g root /opt/pcap-analyzer
install -m 0644 -o root -g root compose.yml /opt/pcap-analyzer/compose.yml
install -m 0755 -o root -g root pcap-deploy /usr/local/sbin/pcap-deploy
install -m 0755 -o root -g root pcap-deploy-ssh /usr/local/bin/pcap-deploy-ssh
if [[ ! -f /opt/pcap-analyzer/server.env ]]; then
  printf 'PCAP_PORT=18080\nMAX_RUNNING_TASKS=1\n' > /opt/pcap-analyzer/server.env
  chmod 0600 /opt/pcap-analyzer/server.env
fi
printf 'pcapdeploy ALL=(root) NOPASSWD: /usr/local/sbin/pcap-deploy *\n' > /etc/sudoers.d/pcapdeploy.tmp
chmod 0440 /etc/sudoers.d/pcapdeploy.tmp
visudo -cf /etc/sudoers.d/pcapdeploy.tmp
mv /etc/sudoers.d/pcapdeploy.tmp /etc/sudoers.d/pcapdeploy
printf 'restrict,command="/usr/local/bin/pcap-deploy-ssh" %s %s\n' "$kind" "$key" > /var/lib/pcap-deploy/.ssh/authorized_keys
chmod 0644 /var/lib/pcap-deploy/.ssh/authorized_keys
echo "Deployment account prepared. No application service or public port was started."
