#!/usr/bin/env bash
# Set up the Samba share used by the Windows XP test VMs
# (isolated-network / virbr0, 192.168.100.0/24).
#
#   sudo bash tools/setup-vm-share.sh
#
# Idempotent: re-running replaces the SentinelXP block.  XP only speaks
# SMB1, so the share drops the protocol floor to NT1 and binds to the
# VM bridge only - it is NOT reachable from the physical LAN.
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
    echo "run with sudo:  sudo bash $0" >&2
    exit 1
fi

CONF=/etc/samba/smb.conf
SHARE_DIR="$(cd "$(dirname "$0")/.." && pwd)"   # repo root
BRIDGE=virbr0
RUN_USER="${SUDO_USER:-root}"

# The VM bridge must exist (virsh net-list should show isolated-network up).
if ! ip link show "$BRIDGE" >/dev/null 2>&1; then
    echo "warning: $BRIDGE not found - start the VM network first" >&2
fi

# One-time backup.
if [ ! -f "$CONF.pre-sentinelxp" ]; then
    cp "$CONF" "$CONF.pre-sentinelxp"
    echo "backed up $CONF -> $CONF.pre-sentinelxp"
fi

# Drop a previous block (idempotent re-runs), then append the fresh one.
sed -i '/^# >>> sentinelxp-vm-share/,/^# <<< sentinelxp-vm-share/d' "$CONF"

cat >> "$CONF" <<EOF
# >>> sentinelxp-vm-share
# Test share for the Windows XP VMs on isolated-network (virbr0).
# XP speaks SMB1 only: NT1 floor, bound to the VM bridge + loopback so
# the share is not exposed on the physical network.
[global]
   interfaces = lo $BRIDGE
   bind interfaces only = yes
   server min protocol = NT1
   map to guest = Bad User

[SentinelXP]
   path = $SHARE_DIR
   read only = no
   guest ok = yes
   force user = $RUN_USER
   create mask = 0664
   directory mask = 0775
# <<< sentinelxp-vm-share
EOF

if ! testparm -s "$CONF" >/dev/null 2>&1; then
    echo "testparm rejected the configuration - rolling back" >&2
    sed -i '/^# >>> sentinelxp-vm-share/,/^# <<< sentinelxp-vm-share/d' "$CONF"
    exit 1
fi

# ufw (when active) denies VM->host traffic by default; open 445 on the
# bridge only, so the share stays unreachable from the physical LAN.
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
    ufw allow in on "$BRIDGE" to any port 445 proto tcp comment 'SentinelXP VM share' >/dev/null
    echo "ufw: allowed 445/tcp on $BRIDGE"
fi

systemctl restart smbd
sleep 1

# Local verification through the bridge address.
if smbclient -N "//192.168.100.1/SentinelXP" -c "ls" >/dev/null 2>&1; then
    echo "share OK:  \\\\192.168.100.1\\SentinelXP  (guest access)"
else
    echo "share configured but local smbclient check failed - check: journalctl -u smbd" >&2
    exit 1
fi