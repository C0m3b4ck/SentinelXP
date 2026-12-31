# SentinelXP — Full Function Manual

This manual explains **what every function does**: what it is for, how it works,
where you find it (GUI page / CLI command), what its options mean, and — where a
feature is not fully implemented yet — what it does *not* do.

Companion document: `docs/USER_GUIDE.md` covers building, navigation and daily
operation. This document is the reference for the functions themselves.

Every claim below was checked against the source. Where a control saves a
preference but no engine code acts on it yet, that is stated plainly — see the
honesty ledger in §12.

---

## 1. What SentinelXP is

SentinelXP is an antivirus / anti-malware toolkit written in C++98 that targets
**Windows XP** first (it also builds and runs on modern Linux and Windows).
It ships three front-ends on top of one engine:

- **GUI** (`sentinelxp-gui`, FLTK) — the main desktop application.
- **CLI** (`sentinelxp` / `SentinelXP_cli`) — scripted and headless use.
- **TUI** (ncurses) — terminal interaction.

The architectural rule: **the core contains no GUI code**. Everything lives in
`SentinelEngine` (`include/sentinel/engine.h`), a single facade that owns ~20
modules and exchanges plain C++98 structs. The CLI, the GUI and any third-party
front-end all call the same API and get the same data.

Safety defaults are a design requirement, not an afterthought:

- Destructive actions (quarantine, cache cleaning, wipes) ask for confirmation.
- "Dangerous" tools (sandbox execution, metadata wipe, hardening apply)
  **default to dry-run** — they must be explicitly enabled before they change
  anything.
- Low-confidence (heuristic/fuzzy) detections are shown as **REVIEW** and can
  **never** be auto-quarantined.
- Telemetry is local-only and contains no network code; it cannot transmit
  anything.

---

## 2. Function map

### GUI pages

| Page | Tabs / contents | What it is for |
|---|---|---|
| **Home** | status summary | One-glance state: version, scan status, shield state, recent activity |
| **Scan** | options + results | On-demand scans (quick/full) and per-file checks |
| **Quarantine** | list | Inspect, restore, delete quarantined files |
| **Shields** | Real-time \| Clipboard \| Network \| Lists \| Capture \| Ports | Always-on protection toggles, list management, event feeds |
| **Tools** | Cache \| PUP \| Integrity \| Watchdog \| Cleaners \| Rootkit \| Telemetry \| Hardening | Maintenance, hardening and local-analysis tools |
| **Investigate** | Sandbox \| PE info \| Filename \| Hash DB \| YARA | Deep inspection of a single file or URL |
| **Settings** | sectioned checkboxes | Persistent preferences (`settings.ini`) |
| **About** | — | Version and credits |

### CLI

22 commands (`help` lists them all): `version`, `status`, `scan`, `check`,
`hash`, `hashdb`, `quarantine`, `realtime`, `net`, `clip`, `settings`,
`integrity`, `pup`, `cache`, `sysdir`, `yara`, `sandbox`, `peinfo`, `filename`,
`telemetry`, `hardening`, `tools`. Full reference in §11.

---

## 3. Scanning and detection

### 3.1 Hash database (`HashDatabase`)

The local knowledge base of known-bad files. Scanning is primarily a hash
lookup against it.

- **Algorithms**: SHA-256 (primary), MD5 and SHA-1 indexes, plus *fuzzy*
  matching (ssdeep when available, otherwise a conservative hex-distance
  fallback). Fuzzy matching catches near-identical variants of a known sample.
- **Built-in entries** are compiled in; you can add more by import.
- **Import formats**:
  - Native pipe format: `sha256|md5|sha1|ssdeep|name|category|severity`
    (older 5-field files `sha256|md5|name|category|severity` still load).
  - **MalwareBazaar CSV** (dedicated importer).
  - Generic "one hash per line" files.
- **Where**: Investigate → *Hash DB* tab (count, lookup by file, import);
  CLI `hashdb count | lookup <file> | import <file>`.

### 3.2 On-demand scan (`Scanner`)

Walks files and checks each one: hash lookup (SHA-256 first, then MD5), then —
for executables — the PE heuristics (§4.1), then fuzzy matching if enabled.

Two presets:

- **Quick scan** — a fixed set of high-risk locations (the engine's
  `get_quick_scan_paths()`).
- **Full scan** — everything under the chosen root, optionally recursive.

**Scan options** (Scan page row; persisted in `settings.ini`):

| Option | What it does | Status |
|---|---|---|
| Hidden files | Also scans files with the hidden attribute | Implemented |
| Archives | *Intended*: inspect inside archive files | **Saved only — the scanner does not currently open archives** (§12) |
| Inspect executables | Runs the PE heuristic pass on executable files (packer score, suspicious imports, entropy) | Implemented |
| Fuzzy hashing | Also runs fuzzy/ssdeep matching against the hash DB | Implemented |
| Auto-quarantine threats | Quarantines confirmed threats without asking. **Low-confidence (REVIEW) results are never auto-quarantined**, even with this on | Implemented |

Progress, current file, counters and stop are all live (the GUI polls
`scan_in_progress()` / `scan_progress()` / `scan_current_file()` on a timer;
`stop_scan()` is safe from the UI thread).

### 3.3 Results: THREAT vs REVIEW

Every scanned file produces a `ScanResult`: path, hash, `is_threat`,
threat name, action taken, and `low_confidence`.

- **THREAT** — a confident match (exact hash hit, or a YARA/PUP rule with
  sufficient confidence). May be auto-quarantined.
- **REVIEW** — a fuzzy/heuristic match. Shown to the user, **never**
  auto-quarantined. You decide: quarantine, keep, or delete.

### 3.4 YARA rules (`YaraEngine`)

A small, self-contained YARA-*style* rule engine — no libyara dependency, so it
works on XP with no extra DLLs. It parses a useful subset of the YARA language:

```
rule Name : tags {
    meta:
        description = "text"
        author      = "someone"
        severity    = 8
    strings:
        $a   = "literal" nocase
        $b   = "wide" wide
        $hex = { 4D 5A ?? 00 [4-6] }
    condition:
        any of them and filesize < 1048576
}
```

Supported conditions: `$id`, `them`, `any/all/N of them`, `and`, `or`, `not`,
parentheses, and `filesize` / numeric comparisons. Malformed rules are skipped
with a logged warning — a corrupt rule file never crashes a scan.

- **Where**: Investigate → *YARA* tab (load a rules directory or file, then
  scan a target); CLI `yara compile <rulesdir> | yara scan <rulesdir> <file>`.
- Matches report the rule, its meta (description/author/severity) and which
  strings matched.

### 3.5 Quarantine (`QuarantineManager`)

Quarantining **moves** the file into the quarantine directory and records an
index entry: original path, quarantine path, hash, threat name, timestamp.
The file is no longer executable from its original location.

- Restore puts it back to its original path; delete removes it permanently;
  *delete all* empties the store.
- Every GUI action asks for confirmation first.
- **Where**: Quarantine page; CLI `quarantine list | add <file> <threat> |
  restore <i> | delete <i> | deleteall`.

---

## 4. File inspection

### 4.1 PE/ELF inspector (`PeParser`, `ExeInspector`)

"Opening an .exe and looking inside" — a dependency-free parser for Windows PE
files (and minimal ELF recognition). It walks the DOS stub, NT headers, section
table, data directories and the import directory, and reports:

- **Sections** with per-section entropy (0..8), executable/writable flags —
  high entropy + writable + executable is a classic packer smell.
- **Imports** (which DLLs and functions the file calls) — e.g. heavy
  `WinExec`/`URLDownloadToFile` usage is suspicious in some contexts.
- **Overall entropy** and a **packer score (0..100)** — heuristic indication
  that the file is packed/obfuscated.
- **Suspicious reasons** — a plain list of what triggered suspicion.
- Format facts: 32/64-bit, .NET (COM descriptor present), TLS/debug/resource
  directories, timestamp, entry point.

Every read is bounds-checked: malformed or hostile files yield an "invalid"
report, never a crash.

- **Where**: Investigate → *PE info* tab (pick a file, read the report);
  CLI `peinfo <file>`; also runs automatically during scans when *Inspect
  executables* is on.

### 4.2 Filename analyzer (`FilenameAnalyzer`)

Backs the "Executable warning": Windows hides known extensions by default, so
attackers craft names that look harmless while the real type is an executable:

```
IamNotMalware.mp4<braille padding>.exe
invoice.pdf.exe
photo.jpg<U+202E>gpj.exe      (RTL override flips the displayed tail)
doc.txt.exe
```

The analyzer scores the name 0..100 and explains every red flag:

- **Double extension** (`a.b.exe` where the displayed part is not the real one).
- **RTL override / bidi controls** (U+202E etc.) that flip how the tail
  renders.
- **Zero-width characters** (U+200B..200D, U+FEFF, U+2060) used to pad names.
- Reports the *real* extension vs the *displayed* extension.

- **Where**: Investigate → *Filename* tab; CLI `filename <path>`.

---

## 5. Real-time protection

### 5.1 Real-time monitor (`RealtimeMonitor`)

Watches a directory for file changes and checks changed files against the hash
DB as they appear.

- **How**: Windows uses `ReadDirectoryChangesW` (event-driven); POSIX uses
  inotify with a polling fallback. Changed files are hashed and matched;
  events (`FileChangeEvent`: path, event type, timestamp, flagged) are queued
  and surfaced in the GUI event list.
- **Where**: Shields → *Real-time monitor* tab (start/stop, watch directory,
  event feed); CLI `realtime start <dir> | stop | status`.

### 5.2 System-directory watchdog (`SysDirMonitor`)

Detects the classic persistence move: malware copying or dropping itself into
system directories (system32 and friends), and processes whose image lives in a
system directory but is **not** a known system binary.

- **Events**: `system_new_file`, `system_file_modified`,
  `system_file_deleted`, `suspicious_process` — each with severity and detail.
  New files are classified by heuristics (`classify_new_file`); known system
  binaries are ignored; paths under temp dirs are never alerted on.
- **How**: Windows — `ReadDirectoryChangesW` per watched dir plus a periodic
  process sweep (Toolhelp32, XP-safe APIs); POSIX — recursive polling
  snapshots.
- **Config**: extra watch dirs, process-sweep on/off, ignore-inside-temp, poll
  interval (default 2000 ms), event queue cap (default 500).
- **Scope note**: it watches the *vector* (files appearing in system dirs,
  sysdir-resident processes). True user-mode API-hook injection detection is
  explicitly out of scope.
- **Where**: Tools → *Watchdog* tab; CLI `sysdir watch <dir> <seconds> |
  status`.

### 5.3 Clipboard protector (`ClipboardProtector`)

Watches the system clipboard text and analyzes what you copy. It is strictly
**read-only** — it never writes to the clipboard.

- **Windows**: polls the clipboard every 500 ms and reacts when the text
  content changes. **Linux/Unix**: reads the X11 `CLIPBOARD` selection via
  Xlib (passive read; the requestor window is never mapped, nothing appears
  on screen).
- Every change is recorded as an event: timestamp, 120-character preview and
  length. The last **200 events** are kept in memory (oldest dropped); they
  are not written to disk and disappear when the protector stops.
- **Analysis** of each changed text:
  - URLs (`http://`, `https://`, `www.` prefixes) are matched against the
    **phishing list** (§6.2) — requires *Anti-phishing* enabled in Settings.
  - IPv4 literals are matched against the **IP blacklist** (§6.2) — requires
    *Enable blacklist* in Settings.
  - Flagged events carry the reason; the event list marks them.
- Gated by Settings → **Clipboard protection** (`clipboard_protector`,
  default on). When off, start refuses with an explanatory error.
- **Where**: Shields → *Clipboard* tab (start/stop light, event list,
  clear); CLI `clip start | stop | status | events | clear`.

---

## 6. Network protection

### 6.1 Network monitor (`NetworkMonitor`)

Enumerates active TCP connections (Windows: IP helper API; Linux:
`/proc/net/tcp` + `/proc/net/tcp6` with a best-effort socket→PID/process-name
map) and flags the suspicious ones.

- A connection is **suspicious** when its remote address matches a loaded
  **blacklist** entry, or its remote port is one of the well-known trojan/RAT
  ports: **4444** (Metasploit default), **5555**, **6666** (IRC/backdoor),
  **31337** (Back Orifice), **12345** (NetBus), **27374** (SubSeven).
  Loopback/empty addresses are never flagged.
- Events fire through a callback; the GUI shows the connection list with
  BLOCKED/FLAGGED markers.
- **Where**: Shields → *Network monitor* tab (start/stop, connection list,
  list loaders); CLI `net start | stop | status`.

### 6.2 IP blacklist and phishing list

Two plain-text lists, persisted to `data/blacklist.txt` and
`data/phishing.txt` (below the executable) and **auto-loaded at startup** when
they exist:

- **IP blacklist**: one entry per line, `ip|country|reason`. The `country`
  column is parsed and stored but **not used in matching** — see §6.3.
- **Phishing list**: `domain|target_site|severity`. `check_url()` /
  `check_domain()` compare a URL/domain against the list; the Investigate
  area's *Check URL/domain* tool and the clipboard analyzer (§5.3) use them.
- **Managing entries**: Shields → *Lists* tab (browse, add, remove, save,
  reload) or CLI `net blacklist …` / `net phishing …` (§11). Add/remove
  through the engine **auto-saves** the file; `save`/`reload` are also
  available. Duplicate adds replace the existing entry.
- **Matching gates**: blacklist matching in the network monitor and packet
  flagging requires *Enable blacklist*; phishing checks require
  *Anti-phishing* (see §6.4). List management always works.

### 6.3 "Block suspicious countries" — what it actually is

The Settings → Network checkbox **"Block suspicious countries"** (the label
some users remember as "block malicious countries") saves the preference
`block_suspicious_countries` in `settings.ini`.

**What it does today: nothing.** No engine code reads the flag, and there is
no GeoIP code anywhere in the tree — the blacklist's `country` column is
parsed but never matched (§6.2). It is a saved preference reserved for a
future feature.

**What it would do when implemented**: block or flag connections whose remote
IP geolocates to a country you consider hostile — which requires an
IP→country database (e.g. a MaxMind GeoLite country CSV) that SentinelXP does
not currently ship or download.

If you want country-based blocking today, the practical equivalent is an IP
blacklist (§6.2) containing the specific ranges you care about.

### 6.4 MITM detector, packet inspector, download prevention

| Checkbox | What it does |
|---|---|
| **MITM detector** (`mitm_detector`) | No implementation exists. Saved only. |
| **Packet inspector** (`packet_inspector`) | **Implemented** — real raw-socket capture (Linux: `AF_PACKET`; Windows: `AF_INET` raw socket, **requires Administrator**). Gated by this checkbox: when off, capture refuses to start. Packets go into a bounded ring (5000, oldest dropped) and are flagged when they touch a blacklisted IP (if *Enable blacklist*) or use a well-known trojan port (§6.1 list). **Capture requires root (Linux) / Administrator (Windows)**; without it, start fails with an explanatory error. |
| **Download prevention** (`download_prevention`) | No implementation exists. Saved only. |
| **Anti-phishing** (`anti_phishing`) | **Gates the feature**: when off, URL/domain checks (Investigate tool, clipboard analysis) are disabled. |
| **Enable blacklist** (`enable_blacklist`) | **Gates blacklist matching**: when off, the network monitor skips blacklist comparison (the hardcoded trojan-port checks still apply) and packet flagging by IP is disabled. List management keeps working. |
| **Network monitor** (`network_monitor`) | Not an input at all — it is a *status mirror*: the engine sets it when the monitor starts/stops so the Home page can show the state across restarts. |

### 6.5 Port fortifier (`Fortifier`)

Blocks network ports to shrink the attack surface.

- **Port rules**: `port|name|description|block|enabled` — block or unblock
  individual ports, or *apply all* / *restore all* in one action.
- **How it blocks**: Windows — firewall rules; POSIX — iptables.
- **Exploit status**: a built-in list of exploit rules (name, CVE id,
  severity, patched flag) you can review — informational.
- Rules persist to a rules file (load/save).
- **Where**: Shields → *Port fortifier* tab; CLI `net block <port> | unblock |
  blocked | rules | apply | restore`.

---

## 7. Tools page

Eight tabs, in order: **Cache | PUP | Integrity | Watchdog | Cleaners |
Rootkit | Telemetry | Hardening**.

### 7.1 Cache tab (`CacheCleaner`)

Reclaims disk space from known cache locations — **IE/WinINET Temporary
Internet Files, user temp, Windows temp, thumbnail caches**, plus any extra
folders you add. Every source is off by default; you enable the ones you want.

- **Two phases**: *Analyze* enumerates and qualifies files, deleting nothing;
  *Clean* re-enumerates with the same rules and deletes.
- **Minimum age** (default 1 day): only files older than this qualify.
- **Layered safety**: only explicitly resolved source directories are ever
  considered; well-known OS regions are blocked; boot/swap/system files and
  office lock files are blocked; safety is re-checked immediately before every
  delete.

### 7.2 PUP tab (`PupScanner`)

Finds **potentially unwanted programs by behaviour, not by hash** — a PUP is
recognised by *where it lives and what it is called*:

- ad-serving toolbars, coupon/deals/savings adware,
- fake "optimizers"/"boosters"/"registry cleaners",
- fake security tools ("XP Antivirus 2012", "Windows Security Tool"),
- browser homepage hijacks to known PUP domains,
- silent auto-start entries (registry Run keys, Startup folders).

**Scanned surfaces** (Windows): registry Run/RunOnce keys, Uninstall product
names, IE start page, Startup folders, user-supplied directories, optional
best-effort scheduled-task scan. The **scope checkboxes** on the tab map
one-to-one onto these surfaces (Startup / Installed programs / Browser
settings / Scheduled tasks / File names) and persist in `settings.ini`.

- **Confidence threshold** (default 50): findings below it are dropped, to
  keep reports quiet.
- **Rules**: substring patterns in a simple text file,
  `pattern|kind|confidence`; kinds include `adware`, `toolbar`,
  `fake_optimizer`, `browser_hijack`, `bundleware`, `spam`, `generic`. You can
  load/save your own rule files.
- Each finding reports location, kind, evidence, confidence (0..100) and
  whether it auto-starts across reboot.
- **Where**: Tools → *PUP* tab; CLI `pup scan [--threshold N] | pup rules
  <file>`.

### 7.3 Integrity tab (`IntegrityChecker`)

Verifies that critical system files have not been modified.

- A **checklist** maps file → expected hash (+ required flag + description);
  the default checklist is built in, or you load/save your own
  (`filepath|expected_hash|...` per line, `#` comments allowed).
- A check reports per file: exists?, readable?, size correct?, expected vs
  actual hash — then pass/fail counts and an overall **score**.
- **Where**: Tools → *Integrity* tab (custom checklist load/save);
  CLI `integrity run`.

### 7.4 Watchdog tab

The system-directory watchdog from §5.2, with its config (watch dirs, process
sweep, poll interval) exposed as controls.

### 7.5 Cleaners tab (`TempCleaner`)

Three one-click cleaners, each with a preview before anything is deleted:

- **Temp files** — OS temp directories (configurable), minimum age 24 h by
  default.
- **Browser cache** — known browser cache locations.
- **Recent files** — the Recent Documents trail.

The preview list is capped (default 5000 entries) and tells you when it was
truncated. **Where**: Tools → *Cleaners* tab; CLI `tools temp [--delete] |
tools recent [--delete]` (preview unless `--delete`).

### 7.6 Rootkit tab (`RootkitScanner`)

Best-effort rootkit indicator checks (XP-safe user-mode APIs only):

- **hidden processes** (process list vs. kernel view discrepancies),
- **SSDT hooks**, **inline hooks**, **IDT hooks**.

Each check reports name, description, detected flag and severity. This is an
*indicator* scan, not a kernel-mode rootkit hunter.

### 7.7 Telemetry tab (`Telemetry`)

A **local-only** statistics and event recorder — deliberately the opposite of
cloud telemetry:

- **No network code exists in the module; it cannot transmit anything.**
- Records what SentinelXP has been doing: scans, detections, quarantines,
  blocked connections, errors — with module, category, subject, detail,
  severity (0..10).
- **Opt-in**: recording is off until enabled; *Clear* wipes memory **and** the
  on-disk log.
- **Anonymize** (optional): the sensitive subject field (a path/URL/process)
  is replaced by a stable one-way `anon:<sha256-prefix>` token before storage.
  Counters and threat names are not sensitive.
- **Bounded storage**: fixed-size in-memory ring (default 500 events) plus a
  rotating file (rotates past 5000 lines by default) — both limits are live
  controls on the tab.
- **Where**: Tools → *Telemetry* tab (status, report, clear, limits);
  CLI `telemetry status | report | clear`.

### 7.8 Hardening tab (`HardeningSurvey`)

Turns **plain-language usage questions** into concrete hardening actions.
Instead of asking "disable the Print Spooler *service*?" it asks *"Do you use
a printer with this computer?"* — and a "no" answer maps to disabling the
services and blocking the ports that exist only for that feature.

Safety rules (by design):

- **Unanswered questions change nothing.**
- A "yes" answer recommends nothing for that feature.
- **Critical services are never touched**, even when a question maps to them
  (RPC, EventLog, PlugPlay, DCOM, SAM, DHCP, …).
- **Apply is dry-run by default** — *Dry-run apply* reports exactly what would
  change without touching the OS; real application needs `--no-dry-run` /
  turning dry-run off.
- Answers persist in `settings/hardening.conf` (`<id>=yes|no` per line).

- **Where**: Tools → *Hardening* tab (question list, build report, dry-run,
  apply); CLI `hardening report | set <id> yes|no | apply [--no-dry-run]`.

---

## 8. Investigate page

Five tabs: **Sandbox | PE info | Filename | Hash DB | YARA**. (PE info,
Filename, Hash DB and YARA are documented in §4.1, §4.2, §3.1 and §3.4.)

### 8.1 Sandbox tab (`Sandbox`) — read this before using it

**What it is**: a user-mode *behavioural observation* aid. A target is
**copied** into an isolated working directory and the copy is launched with
that directory as its working directory. The filesystem (sandbox dir + temp +
your watch dirs) and, on NT-based Windows, a capped set of registry keys are
snapshotted **before and after**; the diff becomes a behaviour report:
files created/modified/deleted, registry writes, processes spawned, a **risk
score 0..100** and a verdict (`clean` / `suspicious` / `malicious` /
`unsupported` / `error`).

**What it is NOT**: **not a security boundary.** The sample runs under the
same user account — it can still read/write anything that user can, leave the
working directory and touch the real registry. Never rely on it to contain
malware; run untrusted samples on a throwaway VM. The module only guarantees
that *this code* never executes the original file in place.

**Safety mechanics**:

- **Dry-run is the default.** Nothing is copied or launched until you
  explicitly turn dry-run off — and the GUI additionally requires an *"I
  understand this is NOT a security boundary"* acknowledgement plus a
  confirmation, with a permanent warning on the page.
- On Windows the child is created **suspended**, confined to a Job Object with
  `KILL_ON_JOB_CLOSE` and a process-memory cap, then terminated with the job
  on timeout/exit. Every launch uses a fresh, uniquely named work directory
  that is removed afterwards.
- **Watch directories**: folders you add are snapshotted too, so you can see
  what the sample would touch outside its box.
- **Timeout** is configurable; reports include duration and exit code.

- **Where**: Investigate → *Sandbox* tab; CLI `sandbox run <file>
  <timeout_ms> [--execute]` (dry-run unless `--execute`).

---

## 9. Shields page

Six tabs: **Real-time | Clipboard | Network | Lists | Capture | Ports** —
documented in §5.1, §5.3, §6.1, §6.2, §6.4 and §6.5. This page is where the
always-on protection is started and stopped, where blacklist/phishing entries
are managed, where packet capture is run, and where port rules are applied.
Tabs whose feature is disabled in Settings show a hint and deactivate their
start control.

---

## 10. Settings page and `settings.ini`

The Settings page is a list of sectioned checkbox rows; every change writes
`settings/settings.ini` immediately (and on GUI exit). The full key table with
defaults lives in `docs/USER_GUIDE.md` §"settings.ini".

**Which keys actually drive behaviour** (verified against the source):

| Drives behaviour | Saved only (no engine consumer yet) |
|---|---|
| All `[Scan]` options **except** `scan_archives` | `scan_archives` |
| All `[PUP]` scope flags + `pup_threshold` | — |
| `network_monitor` (status mirror, written by the engine) | `mitm_detector`, `download_prevention`, `block_suspicious_countries` |
| `clipboard_protector`, `anti_phishing`, `enable_blacklist`, `packet_inspector` (gating, §5.3/§6.2/§6.4) | — |
| Telemetry limits (`telemetry_max_events`, `telemetry_max_file_events`) — applied live | — |
| Window geometry (`win_x/y/w/h`) | — |

The "saved only" column is the honest ledger of §12 condensed — these
checkboxes remember your choice for a future version; today nothing acts on
them.

**Restore defaults**: the Settings page has a **"Reset to defaults..."**
button (with confirmation) that rewrites `settings.ini` from the built-in
defaults; the CLI equivalent is `settings reset` (§11). Neither touches your
quarantine, hash database or list files.

---

## 11. CLI reference

`sentinelxp <command>` — exit codes: 0 success, 1 runtime error, 2 bad usage.

| Group | Commands |
|---|---|
| Info | `version` · `status` · `help` |
| Scanning | `scan <path> [--recursive]` · `scan quick` · `scan full` · `check <file>` · `hash <file>` |
| Hash DB | `hashdb count` · `hashdb lookup <file>` · `hashdb import <file>` |
| Quarantine | `quarantine list` · `add <file> <threat>` · `restore <i>` · `delete <i>` · `deleteall` |
| Shields | `realtime start <dir>` · `realtime stop` · `realtime status` · `net start` · `net stop` · `net status` |
| Clipboard | `clip start` · `clip stop` · `clip status` · `clip events` · `clip clear` |
| Firewall | `net block <port>` · `net unblock <port>` · `net blocked <port>` · `net rules` · `net apply` · `net restore` |
| Blacklist | `net blacklist list` · `add <ip> [country] [reason]` · `remove <ip>` · `save` · `reload` |
| Phishing | `net phishing list` · `add <domain> [target] [severity]` · `remove <domain>` · `save` · `reload` |
| Capture | `net capture start [iface]` · `stop` · `status` · `list` · `clear` (root/Admin required) |
| Settings | `settings show` · `settings reset` (restore defaults) |
| Integrity | `integrity run` |
| PUP | `pup scan [--threshold N]` · `pup rules <file>` |
| Cache | `cache analyze [--min-age N]` · `cache clean [--min-age N] [--extra <dir> --force-extra]` (preview: analyze) |
| Watchdog | `sysdir watch <dir> <seconds>` · `sysdir status` |
| YARA | `yara compile <rulesdir>` · `yara scan <rulesdir> <file>` |
| Sandbox | `sandbox run <file> <timeout_ms> [--execute]` (dry-run unless `--execute`; NOT a security boundary) |
| Inspection | `peinfo <file>` · `filename <path>` |
| Telemetry | `telemetry status` · `report` · `clear` |
| Hardening | `hardening report` · `hardening set <id> yes\|no` · `hardening apply [--no-dry-run]` (dry-run by default) |
| Tools | `tools temp [--delete]` · `tools metadata <path> [--apply]` · `tools recent [--delete]` (preview unless `--delete`) |

---

## 12. Implementation status ledger

The complete, verified list of what is implemented versus what is a saved
preference, a stub, or unwired code. This section exists so no user is ever
misled by a control's label.

| Feature | Where it appears | Status |
|---|---|---|
| Hash DB (lookup, import, fuzzy) | Investigate, CLI | **Implemented** |
| On-demand scan (quick/full) + hidden-files option | Scan, CLI | **Implemented** |
| PE heuristic inspection during scan | Scan option | **Implemented** |
| Fuzzy hashing during scan | Scan option | **Implemented** |
| Auto-quarantine (with REVIEW guard) | Scan option | **Implemented** |
| *Archives* scan option | Scan page | **Saved only** — the scanner does not open archives |
| YARA rule engine | Investigate, CLI | **Implemented** (self-contained subset) |
| Quarantine / restore / delete | Quarantine page, CLI | **Implemented** |
| PE/ELF inspector | Investigate, CLI | **Implemented** |
| Filename analyzer | Investigate, CLI | **Implemented** |
| Real-time monitor | Shields, CLI | **Implemented** |
| System-dir watchdog | Tools, CLI | **Implemented** |
| Clipboard protector (events + URL/IP analysis) | Shields, CLI | **Implemented** — read-only; gated by `clipboard_protector` |
| Network monitor + suspicious-connection logic | Shields, CLI | **Implemented** (Windows IP helper; Linux `/proc/net/tcp{,6}` + pid map) |
| IP blacklist / phishing list loading + checks | Shields, Investigate | **Implemented** |
| List management (add/remove/save/reload, auto-load) | Shields, CLI | **Implemented** — persists to `data/blacklist.txt`, `data/phishing.txt` |
| *Block suspicious countries* | Settings | **Saved only** — no GeoIP code; blacklist `country` column parsed but unused |
| *MITM detector* | Settings | **Saved only** — no implementation |
| *Download prevention* | Settings | **Saved only** — no implementation |
| Packet inspector (raw-socket capture + flagging) | Shields, CLI | **Implemented** — requires root (Linux) / Administrator (Windows); gated by `packet_inspector` |
| *Enable blacklist* / *Anti-phishing* flags | Settings | **Implemented** — they gate blacklist matching / phishing checks respectively |
| Restore default settings | Settings page, CLI | **Implemented** — "Reset to defaults..." / `settings reset` |
| Port fortifier (block/apply/restore, exploit list) | Shields, CLI | **Implemented** |
| Cache cleaner | Tools, CLI | **Implemented** |
| PUP scanner (behaviour-based, rules, scopes) | Tools, CLI | **Implemented** |
| Integrity checker | Tools, CLI | **Implemented** |
| Temp/browser/recent cleaners | Tools, CLI | **Implemented** |
| Rootkit indicator scan | Tools | **Implemented** (user-mode indicators only) |
| Telemetry (local-only, anonymize, bounded) | Tools, CLI | **Implemented** |
| Hardening survey (dry-run, critical-service guard) | Tools, CLI | **Implemented** |
| Metadata wiper (JPEG EXIF) | Tools, CLI | **Implemented** (dry-run default) |
| Activity wipe (recent/prefetch/history) | Tools, CLI | **Implemented** |
| Behavioural sandbox | Investigate, CLI | **Implemented** — *not a security boundary*; dry-run default |

---

## 13. Advanced: editing the GUI layout

`sentinelxp.fl` (repository root) is a FLUID design snapshot of the live GUI.
The GUI itself builds its widgets programmatically in C++ (`src/gui/*.cpp`);
the `.fl` file exists so layouts can be inspected and rearranged visually.

1. **Regenerate the snapshot** from the current GUI:

   ```sh
   make fl          # or: ./sentinelxp-gui --export-fl sentinelxp.fl
   ```

2. **Edit it with FLUID 1.1.10** — the version matching the vendored FLTK the
   GUI links against (`third_party/fltk-1.1.10`):

   ```sh
   ~/.local/bin/fluid-1.1.10 sentinelxp.fl
   ```

   (The system-wide `fluid` 1.3.x also opens the file; 1.1.10 is the exact
   match. Both were verified against the committed `sentinelxp.fl`.)

   On a machine that doesn't have it yet (e.g. an MX Linux laptop), build it
   from the official FLTK 1.1.10 sources with the helper script — it installs
   to `~/.local/bin/fluid-1.1.10` and never modifies your FLTK tree:

   ```sh
   tools/build-fluid-1.1.10.sh        # auto-detects the FLTK 1.1.10 tree
   ```

3. **Check the result** by generating code from it:

   ```sh
   ~/.local/bin/fluid-1.1.10 -c sentinelxp.fl   # writes sentinelxp.cxx/.h
   ```

Layout changes made in fluid are the design reference: apply them to the
widget builders in `src/gui/*.cpp`, rebuild, and re-export the snapshot.

---

*Generated from source at version 0.2.0 ("Core Separation"). When a feature's
status changes, update §12 in the same commit.*