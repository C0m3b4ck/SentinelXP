#!/usr/bin/env bash
# Deploy freshly built SentinelXP binaries to a Windows XP test VM
# (libvirt/virt-manager domains on the isolated-network bridge,
# 192.168.100.0/24, host bridge address 192.168.100.1).
#
#   tools/deploy-to-vm.sh [x86|x64] [options]
#
# Two delivery methods:
#
#   default (SMB pull)  The repo root IS the [SentinelXP] Samba share, so the
#                       built binaries are already published.  The script
#                       verifies smbd + the bridge, starts the VM if needed,
#                       waits for its address, and prints the exact commands
#                       to run inside the XP window.
#
#   --iso               Additionally builds a small deploy ISO (binaries +
#                       RUN_XP.txt) and swaps it into the VM's hdb CD-ROM
#                       slot.  Works with no network at all - just open the
#                       CD-ROM drive in XP and run the program.  The original
#                       install ISO can be restored with the printed command.
#
# Options:
#   x86|x64     target architecture (default: x86)
#   --vm NAME   libvirt domain name (default: winxp_x86 / winxp_x64)
#   --no-build  skip make; deploy the binaries as they are
#   --iso       also create + attach a deploy ISO (see above)
#   -h, --help  this text
#
# Prerequisites for the default mode: run `sudo bash tools/setup-vm-share.sh`
# once (installs the bridge-only SMB1 share for XP).
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
BRIDGE=virbr0
BRIDGE_IP=192.168.100.1
SHARE=SentinelXP
NET=isolated-network
ISO_DIR="$REPO/build/vm-iso"

ARCH=x86
VM=""
NO_BUILD=0
WANT_ISO=0

usage() { sed -n '2,30p' "$0" | sed 's/^# \{0,1\}//'; }

while [ $# -gt 0 ]; do
    case "$1" in
        x86|x64)   ARCH="$1" ;;
        --vm)      VM="${2:?--vm needs a domain name}"; shift ;;
        --no-build) NO_BUILD=1 ;;
        --iso)     WANT_ISO=1 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "error: unknown argument '$1' (see --help)" >&2; exit 2 ;;
    esac
    shift
done

if [ "$ARCH" = x86 ]; then
    CLI_BIN=SentinelXP_xp.exe
    GUI_BIN=SentinelXP_gui_xp.exe
    : "${VM:=winxp_x86}"
    XP_ISO="${XP_ISO:-$HOME/Downloads/Windows XP (x86).iso}"
else
    CLI_BIN=SentinelXP_xp64.exe
    GUI_BIN=SentinelXP_gui_xp64.exe
    : "${VM:=winxp_x64}"
    XP_ISO="${XP_ISO:-$HOME/Downloads/Windows XP (x64).iso}"
fi

echo "==> SentinelXP VM deploy: arch=$ARCH vm=$VM"

# ---------------------------------------------------------------- build ----
if [ "$NO_BUILD" = 0 ]; then
    if [ "$ARCH" = x86 ]; then
        make -C "$REPO" win32x86 win32x86gui
    else
        make -C "$REPO" win32x64 win32x64gui
    fi
else
    echo "==> --no-build: skipping make"
fi

for b in "$CLI_BIN" "$GUI_BIN"; do
    if [ ! -f "$REPO/$b" ]; then
        echo "error: $REPO/$b missing - build it (drop --no-build)" >&2
        exit 1
    fi
done
echo "==> binaries ready: $CLI_BIN, $GUI_BIN (repo root = share root)"

# ------------------------------------------------------------ VM checks ----
if ! virsh dominfo "$VM" >/dev/null 2>&1; then
    echo "error: libvirt domain '$VM' not found" >&2
    echo "       available:" >&2
    virsh list --all >&2
    exit 1
fi

VM_STATE="$(virsh dominfo "$VM" | awk '/^State:/ {print $2}')"

# ------------------------------------------------------- SMB share mode ----
smb_ready=0
if pgrep -x smbd >/dev/null 2>&1; then
    if python3 - "$BRIDGE_IP" <<'EOF' 2>/dev/null
import socket, sys
s = socket.create_connection((sys.argv[1], 445), timeout=3)
s.close()
EOF
    then
        smb_ready=1
    fi
fi

if [ "$smb_ready" = 1 ]; then
    echo "==> SMB share reachable at \\\\${BRIDGE_IP}\\${SHARE} (guest access)"
else
    echo "warning: smbd/share not reachable on ${BRIDGE_IP}:445" >&2
    echo "         run once:  sudo bash tools/setup-vm-share.sh" >&2
    if [ "$WANT_ISO" = 0 ]; then
        echo "         (or use --iso to deliver without networking)" >&2
        exit 1
    fi
fi

# ------------------------------------------------------------- ISO mode ----
# Attach while the domain is still off (--config) when possible; a running
# domain takes --live.
if [ "$WANT_ISO" = 1 ]; then
    STAGE="$(mktemp -d)"
    cp "$REPO/$CLI_BIN" "$REPO/$GUI_BIN" "$STAGE/"
    cat > "$STAGE/RUN_XP.txt" <<EOF
SentinelXP - $ARCH build
========================

GUI:  double-click (or run from cmd):  $GUI_BIN
CLI:  $CLI_BIN help
      $CLI_BIN scan C:\\            quick scan of C:
      $CLI_BIN status

Notes:
  - Packet capture needs Administrator rights.
  - Everything is local: no cloud, no online updates, telemetry stays on disk.
  - Full manual: docs/MANUAL.md (in the SentinelXP share folder).
EOF
    mkdir -p "$ISO_DIR"
    ISO="$ISO_DIR/deploy-$ARCH.iso"
    rm -f "$ISO"
    (cd "$STAGE" && genisoimage -quiet -V SENTINELXP -J -R -o "$ISO" .)
    rm -rf "$STAGE"
    echo "==> deploy ISO: $ISO"

    # Swap it into the hdb CD-ROM slot (live if running, config if shut off).
    if [ "$VM_STATE" = running ]; then
        virsh change-media "$VM" hdb "$ISO" --live
    else
        virsh change-media "$VM" hdb "$ISO" --config
    fi
    echo "==> ISO attached to $VM:hdb"
    echo "    In XP: open the CD-ROM drive (D: or E:) and run the program."
    echo "    To restore the install ISO afterwards:"
    echo "      virsh change-media $VM hdb '$XP_ISO' --live   (while running)"
    echo "      virsh change-media $VM hdb '$XP_ISO' --config (while off)"
fi

if [ "$VM_STATE" != running ]; then
    echo "==> starting $VM ..."
    virsh start "$VM"
fi

# ------------------------------------------------------ wait for address ----
echo "==> waiting for $VM to get an address (up to 90s) ..."
VM_IP=""
for _ in $(seq 1 18); do
    VM_IP="$(virsh domifaddr "$VM" 2>/dev/null | awk '/ipv4/ {print $4; exit}' | cut -d/ -f1)"
    [ -n "$VM_IP" ] && break
    sleep 5
done

if [ -n "$VM_IP" ]; then
    echo "==> $VM address: $VM_IP"
else
    echo "note: no address seen yet (static-IP guests do not always show up"
    echo "      here).  Not needed for the SMB pull - XP connects to the host."
fi

# ------------------------------------------------------------- summary -----
echo
echo "Done.  In the virt-manager window of '$VM':"
if [ "$smb_ready" = 1 ]; then
    cat <<EOF

    net use Z: \\\\${BRIDGE_IP}\\${SHARE}
    copy Z:\\${GUI_BIN} C:\\
    copy Z:\\${CLI_BIN} C:\\
    C:\\${GUI_BIN}

    (guest share - no password needed; if asked, user: guest)
EOF
fi
if [ "$WANT_ISO" = 1 ]; then
    echo
    echo "    ISO mode: open the CD-ROM drive in XP and run $GUI_BIN directly."
fi
echo