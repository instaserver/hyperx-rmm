#!/usr/bin/env bash
# HyperX RMM installer for Debian 13. Run as root from an unpacked release:  sudo ./installer/install.sh
# Installs the packages HyperX RMM needs (Python, OpenSSH, Docker), runs Nginx Proxy Manager in Docker, lays out
# the services, and starts the browser setup wizard. Safe to run again: keys, accounts and settings are kept.
set -euo pipefail
cd "$(dirname "$0")/.."
SRC=$(pwd)

die(){ echo "HyperX RMM install: $*" >&2; exit 1; }
[[ $EUID -eq 0 ]] || die "run as root (sudo ./installer/install.sh)"
[[ -r /etc/os-release ]] || die "cannot identify the operating system"
. /etc/os-release
[[ ${ID:-} == debian && ${VERSION_ID:-} == 13 ]] || die "Debian 13 is required (found ${PRETTY_NAME:-unknown})"
[[ -f src/common/hxsettings.py && -f installer/provision.py ]] || die "run this from an unpacked HyperX RMM release"
systemctl is-system-running >/dev/null 2>&1 || [[ $(systemctl is-system-running 2>/dev/null) == degraded ]] || die "systemd must be running"

for port in 80 443 81; do
  if ss -Hltn "sport = :$port" | grep -q . && ! docker ps --format '{{.Names}}' 2>/dev/null | grep -qx hyperx-rmm-npm; then
    die "port $port is already in use; HyperX RMM needs 80, 443 and 81 for Nginx Proxy Manager"
  fi
done

echo "Installing packages..."
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -y -q --no-install-recommends \
  python3 python3-aiohttp python3-cryptography openssl openssh-server openssh-client sqlite3 curl ca-certificates iproute2 \
  docker.io docker-cli docker-compose wixl
systemctl enable --now docker.service ssh.service

echo "Setting up HyperX RMM..."
/usr/bin/python3 "$SRC/installer/provision.py" install "$SRC"
