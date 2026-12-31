# SentinelXP
![GitHub All Releases](https://img.shields.io/github/downloads/C0m3b4ck/SentinelXP/total)
<br><b>🇪🇺🇪🇺🇪🇺Made in Europe🇪🇺🇪🇺🇪🇺
<br>
<br>An antivirus for Windows XP focusing on diagnostics and user choice. Free, forever, no spyware, no bloatware, open-source, light, maximum compatibility.
# What is it?
A bunch of modules that help you stay safe on your legacy (and by extention, modern) Microsoft Windows operating system.

**SentinelXP never phones home.** There is no cloud service, no online virus
database and no telemetry upload: every detection list, rule set and report
stays as a plain file on your disk. The program works fully offline; the few
features that touch the network only ever inspect *your own* machine's traffic.

# The Sentinel Project
SentinelXP will have compatibility with all Windows versions from 95 to 11, including:
95, 98, 98 SE, 2000, ME, NT 4.0, XP, Vista, 7, 8, 8.1, 10, 11 and after

# Features — offline and online

Everything below runs on your machine alone. "Offline" features need no
network at all; "network" features observe your network stack but still make
no outgoing connections.

## Offline features (fully local)
* **Threat scanning** — quick/full directory scans, single-file checks,
  built-in hash database plus your own locally managed hash DB.
* **PUP scanner** — potentially unwanted programs, configurable scope and
  threshold.
* **YARA rules** — local rule files for custom detection.
* **Quarantine** — isolate, inspect, restore or delete caught files.
* **Real-time file monitor** — watches a directory for new/modified/deleted
  files and hashes changes against the database.
* **Clipboard protector** — watches copied text and flags phishing URLs and
  blacklisted IPs found in it (read-only; the clipboard is never modified).
* **Integrity checker** — verifies system file hashes.
* **EXE inspector** — PE header/content analysis of executables.
* **Filename analyzer** — heuristic verdicts on suspicious names.
* **Cache / temp cleaners** — browser, recent-items and temp-file cleaning.
* **System directory monitor** — watches critical system paths.
* **Metadata wiper** — strips JPEG EXIF data (dry-run by default).
* **Activity wipe** — recent documents, prefetch and history cleanup.
* **Rootkit indicator scan** — user-mode indicator checks.
* **Behavioural sandbox** — dynamic analysis with dry-run default; explicitly
  *not* a security boundary.
* **Hardening survey** — read-only system hardening audit with critical-service
  guard.
* **Port fortifier** — blocks/exploits-lists local firewall rules; never
  blocks anything on its own.
* **Telemetry** — local-only, anonymized, bounded; written to a file you own.
* **IP blacklist / phishing lists** — plain-text files you manage; loaded and
  matched locally.
* **Three front-ends** — FLTK GUI, ncurses TUI and a full CLI over the same
  `SentinelEngine` API.
* **Restore defaults** — one click/command rewrites the settings file; your
  quarantine, lists and hash DB are never touched.

## Network features (observe your traffic, no cloud contact)
* **Network monitor** — enumerates active TCP connections (Windows IP helper
  API; Linux `/proc/net/tcp`) and flags suspicious ones: blacklisted IPs and
  well-known trojan ports.
* **Packet inspector** — raw-socket capture into a bounded ring buffer; flags
  packets touching blacklisted IPs or trojan ports. Requires Administrator
  (Windows) / root (Linux).
* **URL / domain phishing check** — checks URLs against your local phishing
  list; no online lookups are performed.

## Planned, not yet implemented
Saved as preferences only, no engine consumer yet: MITM detector, download
prevention, country-based blocking. See the [status ledger in
docs/MANUAL.md](docs/MANUAL.md) (§12) and [ROADMAP.md](ROADMAP.md).

# Roadmap
<b>For the roadmap, check here: </b> <a href=https://github.com/C0m3b4ck/SentinelXP/blob/main/ROADMAP.md>https://github.com/C0m3b4ck/SentinelXP/blob/main/ROADMAP.md</a>
# Original Author 
Development in C++ was started on April 13th, 2025, by C0m3b4ck, with an XP-only version intended.
# Contributors 
 <br>***Code***<br>
As of now, there are no more contributors than the original author.
 # How can you contribute?
 Simply make a contribution here, on Github. Another, better way, would be to send me links to malware repositories and hash databases so that I can train the antivirus on them. You can also inform me of your experience and any bugs that occur.
 <br>**You can also join the conversation here:** <a href=https://www.xpforums.com/threads/sentinel-xp-development.935395/>https://www.xpforums.com/threads/sentinel-xp-development.935395/</a>
# Disclaimer!!!
**We are not viable for any damages you sustain due to malware or this program. However, we will try to help you recover and fix any problems you encounter.**
**The best antivirus is staying vigilant with what you do on the internet and your device, especially with what you download.**
# Using the engine from a GUI
The command-line tool and any GUI use the same `SentinelEngine` API. See
[docs/gui-integration.md](docs/gui-integration.md) for the command-to-API map,
lifecycle/threading rules, data structures and the safe preview/confirm/apply
patterns for destructive operations.

# How to use
  **Portable version**
  Just unpack the compressed archive, then run SentinelXP[versionhere].exe from the <b>unpacked archive</b>.
  The GUI (`SentinelXP_gui_xp.exe` / `_gui_xp64.exe`) and the CLI
  (`SentinelXP_xp.exe` / `_xp64.exe`) are standalone — no installer, no
  services, nothing written outside the program folder.
  Full documentation: [docs/MANUAL.md](docs/MANUAL.md) (every function, every
  flag, what is and is not implemented) and [docs/USER_GUIDE.md](docs/USER_GUIDE.md).

# Build from source
Will use MinGW and GCC.

| Target | Output | Notes |
|---|---|---|
| `make linux` | `sentinelxp` | native CLI (also builds the core) |
| `make tui` | `sentinelxp-tui` | native ncurses front-end |
| `make linuxgui` | `sentinelxp-gui` | native FLTK GUI |
| `make win32x86` | `SentinelXP_xp.exe` | XP 32-bit CLI (MinGW-w64 posix) |
| `make win32x64` | `SentinelXP_xp64.exe` | XP x64 CLI |
| `make win32x86gui` | `SentinelXP_gui_xp.exe` | XP 32-bit GUI |
| `make win32x64gui` | `SentinelXP_gui_xp64.exe` | XP x64 GUI |
| `make fl` | `sentinelxp.fl` | re-export the FLUID design snapshot |
| `make -C tests test` | — | unit test suite |

**Testing on a real XP VM** (libvirt/virt-manager):

```sh
tools/deploy-to-vm.sh x86          # build + deliver to the winxp_x86 VM
tools/deploy-to-vm.sh x64 --iso    # ... or deliver via a boot CD image, no network
```

The script builds the right binaries, publishes them through the bridge-only
SMB share (set up once with `sudo bash tools/setup-vm-share.sh`) or — with
`--iso` — burns them onto a CD-ROM image attached to the VM, starts the VM and
prints the exact commands to run inside XP.

**XP NIC gotcha**: the 2008-era XP install ISOs only carry the 2001 Intel
e1000 driver, which does not cover QEMU's e1000 (82540EM). The `winxp_x86`
VM therefore uses the `rtl8139` NIC model with the Realtek driver slipstreamed
into its install ISO (`netrtsnt.inf` + `rtl8139.sys`), which Windows XP
installs automatically. If a fresh XP VM shows no network at all, check the
NIC model and that a matching driver is on the VM's CD.

**Editing the GUI layout**: see [docs/MANUAL.md](docs/MANUAL.md) §13 (FLUID
1.1.10 workflow).

# Future Additions (not all listed, check plan.txt)
* all previous features from C++ and python versions
* A LOT MORE

For more, check out plan.txt: <a href=https://github.com/C0m3b4ck/SentinelXP/blob/main/Source/plan.txt>https://github.com/C0m3b4ck/SentinelXP/blob/main/Source/plan.txt</a>

<b>Old README here</b>: <a href=https://github.com/C0m3b4ck/SentinelXP/blob/main/archive/README_OLD.md>https://github.com/C0m3b4ck/SentinelXP/blob/main/archive/README_OLD.md</a>