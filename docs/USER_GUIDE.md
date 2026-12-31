# SentinelXP User Guide

SentinelXP 0.2.0 ("Core Separation") — an antivirus and diagnostics toolkit
for Windows XP (and, via the same engine, other systems). The engine
(`SentinelEngine`) is shared by three front ends:

| Front end | Build target | Binary |
|---|---|---|
| FLTK GUI (Linux dev build) | `make linuxgui` | `sentinelxp-gui` |
| FLTK GUI (Windows XP) | `make win32x86gui` / `win32x64gui` | `SentinelXP_gui_xp.exe` / `SentinelXP_gui_xp64.exe` |
| ncurses TUI (Linux only) | `make tui` | `sentinelxp-tui` |
| CLI | `make linux` | `sentinelxp` |

All destructive operations follow the same pattern: **preview → confirm →
apply**. Nothing is deleted, blocked or changed without an explicit action.

> **Want to know what a specific function does?** See `docs/MANUAL.md` — the
> full function manual, including which settings are implemented and which are
> saved preferences only (§12 there is the honest status ledger).

---

## 1. Building

```sh
make linux        # host CLI        -> sentinelxp
make linuxgui     # host GUI        -> sentinelxp-gui
make tui          # host TUI        -> sentinelxp-tui
make win32x86gui  # XP 32-bit GUI   -> SentinelXP_gui_xp.exe
make win32x64gui  # XP x64 GUI      -> SentinelXP_gui_xp64.exe
make test         # full unit-test suite
make fl           # regenerate sentinelxp.fl (see section 6)
```

Cross builds need MinGW-w64 with the POSIX thread model
(`i686-w64-mingw32-g++-posix`, `x86_64-w64-mingw32-g++-posix`).

---

## 2. GUI — navigation

* **Toolbar**: Back / Forward history buttons, then a light button per page
  (Home, Scan, Quarantine, Shields, Tools, Investigate, Settings, About).
  The lit button is the current page.
* **Status bar** (bottom): progress messages and engine status.
* **Menu bar**: *File* → Save settings / Exit; *Help* → About.
* The window is resizable; browsers, tabs and scrolls stretch with it.
  Window position/size and the last page are remembered between runs.

## 3. GUI — pages and their options

### Home
Protection badges (Real-time / Network / Watchdog — red = off), scan and
threat counters, and one-click actions: toggle real-time protection, quick
scan, full system scan, open Quarantine, open Settings.

### Scan
* **Mode**: Quick / Full system / Custom... (custom asks for a path).
* **Path** box + *recursive* checkbox + *Browse...* for custom scans.
* **Options row** (persisted in `settings.ini`, see section 5):
  *Hidden files* — include hidden/system files;
  *Archives* — scan inside archives;
  *PE heuristics* — executable inspection;
  *Fuzzy hashing* — ssdeep-style similarity;
  *Auto-quarantine threats* — move high-confidence threats to quarantine
  without asking (off by default; when off, every threat is review-only).
* Progress bar + *Start scan* / *Stop*.
* Results browser lists threats and review-only findings (clean files are
  never listed); selecting an entry shows details; *Quarantine...* moves the
  selected file, *Re-scan file* checks it again.

### Quarantine
All quarantined files with original path, threat name and date.
*Restore...* puts a file back where it came from; *Delete...* removes the
selected entry permanently; *Delete all...* empties the quarantine;
*Refresh* reloads the list.

### Shields — six tabs
* **Real-time**: directory to watch (box + *Refresh*), the real-time light
  button, *Clear events*, and the event browser (new/modified/deleted files).
* **Clipboard**: clipboard-protection light button, *Clear events*, and the
  event browser. Every clipboard text change is recorded and checked: URLs
  against the phishing list, IP addresses against the blacklist (flagged
  entries are marked with the reason). Read-only — the clipboard itself is
  never modified. Disabled here when *Clipboard protection* is off in
  Settings.
* **Network**: monitor light button, *Refresh*, connection browser
  (suspicious connections highlighted), URL/domain checker box, and list
  loaders: *Load IP blacklist...* / *Load phishing list...*. Blacklist
  matching needs *Enable blacklist* on; URL checks need *Anti-phishing* on
  (both in Settings — the hint line shows their state).
* **Lists**: manage the two lists permanently — IP blacklist (IP, country,
  reason) and phishing domains (domain, target, severity) with add/remove
  inputs, *Save lists* / *Reload lists*. Entries persist to
  `data/blacklist.txt` / `data/phishing.txt` and load automatically at
  startup; add/remove saves immediately.
* **Capture**: packet capture — interface box (empty = all interfaces),
  capturing light button, *Clear*, and the packet browser (flagged packets
  marked with the reason: blacklisted IP or well-known trojan port).
  **Requires root on Linux / Administrator on Windows**; without the rights
  the start fails with an explanation. Disabled when *Packet inspector* is
  off in Settings.
* **Ports**: rule browser (port | name | state | description), port number
  box with *Block port* / *Unblock port*, *Apply all rules...* /
  *Restore all...* (both ask for confirmation), exploit/patch status browser.
  Blocking ports below 1024 may require administrator rights; the fortifier
  never blocks anything on its own.

### Tools — eight tabs
* **Cache**: source checkboxes (IE cache, user temp, Windows temp,
  thumbnails), minimum-age-in-days box, extra-directories browser with
  *Add.../Remove*, *Analyze (preview)* and *Clean...*. Analyze only lists
  what would be deleted; Clean asks for confirmation. Extra directories are
  validated by the engine — sensitive system paths are rejected.
* **PUP**: *Scan for PUPs* + minimum-confidence box (0–100). Scope
  checkboxes (persisted): *Startup entries*, *Installed programs*, *Browser
  settings*, *Scheduled tasks*, *File names*. PUP findings are
  **review-only** — the scanner never removes anything by itself.
* **Integrity**: *Run integrity check* / *Stop*, checklist box with
  *Load.../Save...* (pick the expected-file list to check against), results
  browser comparing actual vs expected sizes/hashes.
* **Watchdog**: extra system directories to watch (*Add.../Remove*),
  *Watch process starts* checkbox, poll interval (ms, 250–60000), Start /
  Stop, and the event browser.
* **Cleaners**: temp-file minimum age + *Preview* / *Clean...*; metadata
  wiper (EXIF/timestamps) with file box, *Browse...*, *Dry-run* light and
  *Wipe metadata...*; activity traces (*Recent documents...*, *Prefetch...*,
  *Windows history...*, *Clear EVERYTHING...*) — each trace action previews
  first and confirms before deleting; last report box on the right.
* **Rootkit**: *Scan for rootkits* — heuristic checks for hidden processes,
  API hooking and masked drivers; results browser.
* **Telemetry**: *Refresh* / *Export...* / *Clear...*, recorded-event and
  session counters, and two live limits: *In-memory events* (50–100000,
  default 500) and *Rotate log after* lines (100–1000000, default 5000).
  Both apply immediately. Telemetry stays on this machine.
* **Hardening**: the XP hardening questionnaire — answer every question
  ("unchecked" = "I do NOT use this"); *Save answers*, *Build report*,
  *Dry-run apply* (default) and *Apply for real...* (asks for
  confirmation). Services/ports you do not use get disabled only on apply.

### Investigate — five tabs
* **Sandbox**: file box + *Browse...*, timeout (ms, 1000–600000), *Dry-run
  (observe only)* light, risk-acknowledgement checkbox, *Run in sandbox*,
  extra watch directories (*Add directory.../Remove selected*) and the
  observed-events browser. **The sandbox is a behaviour-observation aid,
  not a security boundary** — only run samples you intend to analyse,
  preferably in a throwaway VM.
* **PE info**: static analysis of PE/ELF headers, sections and imports —
  no execution.
* **Filename**: detects double extensions, homoglyphs and other deceptive
  filenames.
* **Hash DB**: known-file hash database — *Look up a file...*,
  *Import hash list...*, results browser.
* **YARA**: rules directory box + *Load rules.../Clear*, file box +
  *Scan file*, match browser.

### Settings
Every persisted option in one place (protection, network, scanning, PUP
scope, interface, telemetry) plus *Save settings* and *Reset to defaults...*.
The box at the bottom shows the active configuration, quarantine and log
paths. Changes take effect on save.

### About
Version, codename, build info and licence summary.

---

## 4. CLI quick reference

`sentinelxp help` prints the full usage. Highlights (all preview commands
are the default; destructive flags are explicit):

```
scan <path> [--recursive] | scan quick | scan full     check <file> | hash <file>
hashdb count | hashdb lookup <file> | hashdb import <file>
quarantine list | add <file> <threat> | restore <i> | delete <i> | deleteall
realtime start <dir> | realtime stop | realtime status
net start | net stop | net status
net block <port> | net unblock <port> | net blocked <port>
net rules | net apply | net restore
integrity run
pup scan [--threshold N] | pup rules <file>
cache analyze [--min-age N] | cache clean [--min-age N] [--extra <dir> --force-extra]
sysdir watch <dir> <seconds> | sysdir status
yara compile <rulesdir> | yara scan <rulesdir> <file>
sandbox run <file> <timeout_ms> [--execute]           # dry-run unless --execute
peinfo <file> | filename <path>
telemetry status | report | clear
hardening report | set <id> yes|no | hardening apply [--no-dry-run]
tools temp [--delete] | tools metadata <path> [--apply] | tools recent [--delete]
```

Exit codes: 0 success, 1 runtime error, 2 bad usage.

---

## 5. Configuration file

`settings/settings.ini` (INI format; `1`/`0` for booleans, `yes`/`true`
also accepted). Every key can also be edited in the GUI's Settings page.

| Section | Keys |
|---|---|
| `[Protection]` | `real_time_protection`, `file_monitor`, `behaviour_blocker`, `clipboard_protector`, `port_fortifier`, `auto_quarantine`, `vigilant_mode`, `anti_lockout` |
| `[Network]` | `network_monitor`, `anti_phishing`, `mitm_detector`, `packet_inspector`, `download_prevention`, `enable_blacklist`, `block_suspicious_countries` |
| `[Scan]` | `scan_hidden_files`, `scan_archives`, `inspect_executables`, `fuzzy_hash` |
| `[PUP]` | `pup_scan_startup`, `pup_scan_installed`, `pup_scan_browser`, `pup_scan_scheduled`, `pup_scan_files` |
| `[Interface]` | `play_alert_sound`, `start_with_windows`, `minimize_to_tray`, `check_updates`, `current_panel` |
| `[Window]` | `win_x`, `win_y`, `win_w`, `win_h` (restored on next start) |

Defaults: all protection/network/scan/PUP keys on except
`auto_quarantine=0`, `vigilant_mode=0`, `download_prevention=0`,
`block_suspicious_countries=0`, `scan_archives=0`,
`pup_scan_scheduled=0`.

Runtime-only settings (not persisted): telemetry limits (Tools →
Telemetry), sandbox watch directories, integrity checklists, loaded
blacklist/phishing lists.

---

## 6. The FLUID design file (`sentinelxp.fl`)

The GUI is built programmatically in C++; `sentinelxp.fl` is a **derived
snapshot** of the live widget tree, for inspecting or prototyping the
layout with FLUID:

```sh
make fl                          # rebuild + regenerate sentinelxp.fl
fluid sentinelxp.fl              # open in the FLUID designer
fluid -c sentinelxp.fl           # regenerate C++ code from a edited .fl
```

Regenerate it after any GUI layout change. The file is validated against
FLUID 1.3.x (`fluid -u` normalises without errors; `fluid -c` generates
code). Editing the .fl does **not** change the running program — port edits
back by hand, or use the generated code as a reference.

---

## 7. Testing in the Windows XP VMs

Two XP test VMs are configured in virt-manager: `winxp_x86` and
`winxp_x64`, both on the `isolated-network` libvirt network
(192.168.100.0/24, host side = virbr0 = 192.168.100.1). The network is
isolated: the VMs reach the host but not the internet.

### One-time host setup (needs sudo)

```sh
sudo bash tools/setup-vm-share.sh
```

The script backs up `/etc/samba/smb.conf`, adds a guest-readable share of
the repository root, opens 445/tcp on virbr0 in ufw (when the firewall is
active) and restarts Samba. Windows XP only speaks SMB1, so the share sets
`server min protocol = NT1` and binds Samba to virbr0 + loopback only — the
share is **not** reachable from the physical LAN. Re-running the script is
safe (it replaces its own block).

### Using the share from XP

1. Boot the VM (`virsh start winxp_x86` or via virt-manager).
2. In XP: Start → Run → `\\192.168.100.1\SentinelXP` (or map it as a
   network drive in Windows Explorer). Guest access, no password.
3. Copy the XP build (`SentinelXP_gui_xp.exe`, built with
   `make win32x86gui`) into the VM and run it there.
4. Files written from the VM into the share appear on the host owned by
   your user; files dropped on the host are visible in the VM immediately.

Both VMs see the same share, so it also doubles as the transfer point
between `winxp_x86` and `winxp_x64`.

If the VMs need internet during a test, attach a second interface to the
`nat-internet` network in virt-manager; the share keeps working over
virbr0 regardless.

---

## 8. Safety notes

* **Dry-run everywhere by default**: cache/temp cleaners, metadata wiper,
  activity-trace clearing and hardening apply all preview first; deletion
  or system changes happen only after an explicit confirmation.
* **PUP findings are review-only** — SentinelXP never removes adware/toolbars
  automatically.
* **Low-confidence detections are never auto-quarantined**; auto-quarantine
  (off by default) only acts on high-confidence threats.
* **The sandbox is not a security boundary.** Dry-run observes; real
  execution requires ticking the risk acknowledgement, and should only be
  done for samples you intend to run, ideally in a throwaway VM.
* Quarantine *delete* is permanent; *restore* is the safe reversal.
* Port blocking is always an explicit button press; bulk actions confirm.