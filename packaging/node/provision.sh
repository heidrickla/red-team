#!/usr/bin/env bash
# Provisions a red-team execution node: Ubuntu 24.04 amd64, run as a sudo-capable user, safe to run again.
# Usage: copy packaging/node (this script, node_tools.py and tools/) to the node, then: bash provision.sh
# The managed runs execute as the invoking user; the manifest it prints goes to packaging/node/node_manifest.toml.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd -P)
root=/opt/redteam
run_user=${SUDO_USER:-$(id -un)}
if [ "$(id -u)" -eq 0 ]; then sudo=(); else sudo=(sudo); fi

# shellcheck source=/dev/null
. /etc/os-release
if [ "${ID:-}" != ubuntu ] || [ "${VERSION_ID:-}" != 24.04 ] || [ "$(dpkg --print-architecture)" != amd64 ]; then
    echo "This node must be Ubuntu 24.04 amd64; found ${PRETTY_NAME:-unknown} $(dpkg --print-architecture)." >&2
    exit 2
fi
if [ "$run_user" = root ]; then
    echo "Run this as the node's unprivileged SSH user with sudo rights, not as root." >&2
    exit 2
fi

# Validate every pin before changing the host.
python3 "$here/node_tools.py" check --tools "$here/tools" --root "$root"

# A fresh Ubuntu runs unattended-upgrades at first boot; wait for its dpkg lock rather than fail.
"${sudo[@]}" apt-get -o DPkg::Lock::Timeout=900 update -q
"${sudo[@]}" env DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=900 install -y -q --no-install-recommends \
    docker.io python3 python3-venv ca-certificates coreutils util-linux procps git sudo libpam-systemd dbus-user-session
"${sudo[@]}" systemctl enable --now docker
# Membership lets the run user drive docker for image tools; it takes effect on the next SSH session.
"${sudo[@]}" usermod -aG docker "$run_user"
# Each step runs in a systemd user scope (systemd-run --user), which needs the run user's manager and session bus.

"${sudo[@]}" install -d -m 0755 -o root -g root "$root" "$root/bin" "$root/data" "$root/help" "$root/tools" "$root/venvs" "$root/cache"
"${sudo[@]}" install -d -m 0750 -o "$run_user" -g "$run_user" "$root/runs"

status=0
"${sudo[@]}" python3 "$here/node_tools.py" install --tools "$here/tools" --root "$root" --run-user "$run_user" || status=$?
echo "Manifest: $root/node_manifest.toml; help text: $root/help/" >&2
exit "$status"
