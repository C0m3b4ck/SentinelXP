# SentinelXP Roadmap

**Last updated:** 2026-10-11

This roadmap is the single source of truth for what gets built, in what order, and
how it is verified. It is intentionally written *before* the implementation work so
that every module has a fixed interface, a compatibility target and a test.

---

## 0. Vision & Principles

SentinelXP is a **diagnostic-first, user-controlled antivirus** for legacy Windows
(95 → 11, XP is a first-class target). It is not a cloud scanner and must never spy
on the user. It is a collection of small, independent modules that a **host can
drive** — either the future GUI or the bundled command-line interface (CLI).

Design rules, in priority order:

1. **No GUI in the core.** The engine (`src/core`) must never include a windowing
   toolkit. The GUI is a *consumer* of the core, exactly like the CLI.
2. **Plain data in, plain data out.** Every module exposes C++98 `struct`s and
   `std::string`/`std::vector`; no callbacks required to get results. Optional
   callbacks exist for streaming events but are never mandatory.
3. **C++98 only.** GCC/MinGW-w64 compatible, statically linkable.
4. **XP is the reference machine.** Any API used must exist on XP RTM or be
   resolved dynamically at runtime with a fallback. Vista+ APIs are forbidden in
   the import table (see §5).
5. **Deterministic & offline.** Modules work with no network. Network features are
   additive and degrade gracefully.
6. **Testable.** Each module has unit tests that run on the host (Linux) *and*
   compile for Windows.

---

## 1. Architecture

### 1.1 Directory layout (target)

```
SentinelXP/
├── include/sentinel/        # PUBLIC API — the only thing a GUI/CLI includes
│   ├── sentinel.h           # umbrella header + Engine facade
│   ├── engine.h
│   ├── ... one header per module ...
│   └── types.h              # shared structs/enums
├── src/core/                # engine implementation (NO GUI CODE)
│   └── *.cpp
├── src/cli/                 # command-line front-end (menu + commands)
│   └── main.cpp
├── data/
│   ├── yara/                # shipped YARA-style rules
│   ├── hashes/              # sample hash DB (EICAR etc.)
│   └── lists/               # phishing / blacklist / whitelist samples
├── tests/                   # host unit tests (g++), one binary per module
├── docs/                    # instruction manual, compatibility notes
├── Makefile
└── ROADMAP.md
```

### 1.2 The Engine facade

A single class, `SentinelEngine`, owns every module and is the *only* entry point
a front-end needs. It gives both the GUI and the CLI identical capabilities:

```cpp
SentinelEngine engine;
engine.init("data");                        // load settings, hashes, rules, lists

// get a module
engine.scanner().scan_quick();              // run
ScanReport r = engine.scanner().last_report();  // read plain data

// stream events without polling (optional)
engine.file_monitor().set_callback(on_file_event, this);

// unified status for a dashboard
engine.refresh_status();
const EngineStatus& s = engine.status();
```

This guarantees the requirement: **"the GUI can use the modules (pass and get
data) just as a CMD user can."** No module lives behind GUI-only types.

### 1.3 Async model

Long-running monitors (`file_monitor`, `network_monitor`, `packet_inspector`) run on
their own thread and expose:
- `start(...) / stop() / is_running()`
- `get_*()` snapshots (poll-friendly)
- `set_callback(fn, user)` (push-friendly)

The CLI polls; the GUI may use either. Callbacks are always invoked from the
monitor thread and must be treated as such.

---

## 2. Module Catalog (ideas.txt → module → status)

Legend: **DONE** = implemented + tested · **IMPROVE** = exists, needs work ·
**NEW** = to be written · **BEST-EFFORT** = OS limits, documented fallback.

### 2.1 Core infrastructure

| ideas.txt item | module | status |
|---|---|---|
| (foundation) | `platform` — OS detect + capability flags + paths | NEW (extract from compat.h) |
| (foundation) | `logger` — leveled log to file + callback | NEW |
| (foundation) | `settings` — per-module `.cfg` files | IMPROVE |
| `.cfg files … FOR EVERY SCRIPT` | `settings` module-grouped cfg | IMPROVE |
| `.cfg` + confidence | `confidence` — false-positive suppression / reputation | NEW |
| (foundation) | `version` — version + build metadata | NEW |
| (privacy / learning) | `telemetry` — **local-only** event log + counters (no network) | NEW |

### 2.2 Offline / on-demand

| ideas.txt item | module | status |
|---|---|---|
| Hash comparer (fuzzy hashes) | `hash_db` | IMPROVE (add ssdeep-style fuzzy) |
| Hash maker | `hash_db` | DONE |
| MalwareBazaar import (later DB) | `hash_db::import_malwarebazaar()` | NEW |
| Windows Integrity Check | `integrity` | IMPROVE (presets, state.conf, success.wav) |
| Opening .exe and inspecting contents | `exe_inspector` | IMPROVE (real PE parse: sections, imports, entropy, packer) |
| PUP / bloatware detection | `pup_scanner` | NEW (behavior-based: ads/bundles/hijacks + hash lookup) |
| Rootkit scanner | `rootkit_scanner` | IMPROVE (user-mode heuristics) |
| Executable warning (double ext / RTL) | `filename_analyzer` | NEW |
| Install Check (Hitman Pro-like) | `install_check` | NEW |
| Pinpoint Uninstaller | `uninstaller` | NEW |
| Dependencies + bad system policy | `policy_checker` | NEW |
| Usage survey → close unused ports/services | `hardening_survey` | **NEW** |
| **YARA rules** | `yara` | **NEW** |
| **Sandbox (offline active)** | `sandbox` | **NEW** |
| Learning / teeny ML | `ml` | NEW |
| Molly the Mole chatbot | `molly` | NEW |

### 2.3 Active monitoring & protection

| ideas.txt item | module | status |
|---|---|---|
| File Monitor | `file_monitor` | DONE (rename from realtime) |
| Realtime protection (on-access scan) | `scanner` + `file_monitor` | IMPROVE |
| Behaviour blocker | `behaviour` | NEW |
| Process file-access tracking | `behaviour` | NEW |
| Quarantine | `quarantine` | DONE |
| Directory Protector | `directory_protector` | BEST-EFFORT (user-mode ACL) |
| System-dir watchdog (new files / self-copying processes) | `sysdir_monitor` | NEW |
| Clipboard Protector | `clipboard` | DONE (split from realtime) |
| Vigilant Mode | `settings` + `policy_checker` | NEW |

### 2.4 Network

| ideas.txt item | module | status |
|---|---|---|
| Connection Console (call-home) | `network_monitor` | IMPROVE (PID→name, allow/deny) |
| Whitelist/blacklist for connections | `network_monitor` | NEW |
| Anti-phishing (URL similarity) | `anti_phishing` | IMPROVE |
| MITM detector | `mitm_detector` | NEW (BEST-EFFORT) |
| Packet inspection | `packet_inspector` | IMPROVE (BEST-EFFORT) |
| Sneaky/side download prevention | `download_guard` | NEW |
| Detect machine scanning internet/LAN | `scan_detector` | NEW |
| Proxy through another OS | `proxy` | BEST-EFFORT (local forward proxy) |

### 2.5 Cleaners & utilities

| ideas.txt item | module | status |
|---|---|---|
| Metadata wiper | `metadata_wiper` | IMPROVE (JPEG/PNG/GIF/PDF/ID3/OOXML) |
| Temp file clearance | `temp_cleaner` | DONE |
| Simple cache cleaner (IE cache, %TEMP%, thumbnails, Windows\Temp) | `cache_cleaner` | NEW |
| Activity Wipe | `activity_wiper` | IMPROVE |
| Intrusive cookie clearance | `cookie_cleaner` | NEW |
| RAM checker | `ram_checker` | NEW |
| No-antivirus popup remover | `popup_remover` | NEW |
| GUID generator | `popup_remover` / `guid` | NEW |
| Installer | docs + config bootstrap | NEW |
| Get Update | `updater` | NEW |
| Instruction manual | `docs/manual.md` (+ PDF export) | NEW |

### 2.6 Front-ends

| item | module | status |
|---|---|---|
| Menu module + Security Tip of the Day | `src/cli` | NEW |
| Presets / templates (run N modules) | `src/cli` + `settings` | NEW |
| GUI (Light/Dark mode) | *out of scope — user-owned* | dropped |

### 2.7 Local telemetry (privacy)

`telemetry` is an **on-device** statistics and event recorder. It exists so the
engine, the CLI and the future GUI share one picture of what SentinelXP has been
doing — scans, detections, quarantines, blocked connections, errors — and so the
`ml`/Security-Tip modules have real local data to learn from.

It is deliberately the *opposite* of cloud telemetry. Hard guarantees:

1. **No network, ever.** The module contains no socket/HTTP code and cannot
   transmit anything. "Local" is not a setting; it is the whole design.
2. **Opt-in and erasable.** Collection is opt-in, and `clear()` wipes the
   in-memory data *and* the on-disk log in one call.
3. **Anonymizable.** With anonymization on, the only sensitive field (`subject`:
   a path/URL/process) is replaced by a stable one-way `anon:<sha256-prefix>`
   token *before* it is stored or handed back. Threat names, categories and
   counters are never sensitive and stay readable.
4. **Bounded.** A fixed-size in-memory ring plus a rotating log file, so a
   long-running monitor can never fill the disk or leak memory.
5. **Plain data out.** `TelemetrySnapshot`/`TelemetryEvent` are plain structs, so
   a GUI dashboard and the CLI read the same values; an optional callback is
   provided for push-style live feeds.

Recipe used by both front-ends:

```cpp
engine.telemetry().set_enabled(true);        /* opt-in */
engine.telemetry().set_anonymize(true);      /* hide paths/URLs */
engine.telemetry().set_path("logs/telemetry.log");
engine.telemetry().load("logs/telemetry.log");

ScanReport r = engine.scanner().scan_quick();
engine.telemetry().record_scan("quick", r.files_scanned, r.threats_found);

TelemetrySnapshot snap = engine.telemetry().snapshot();   /* dashboard */
```

### 2.8 Hardening survey (usage questionnaire)

`hardening_survey` reduces the attack surface by turning a user's **plain-language
usage answers** into concrete hardening actions. Instead of asking "disable the
Print Spooler *service*?" it asks **"Do you use a printer with this computer?"** —
a question any person can answer. Every answer maps to the Windows services and
ports that exist *only* for that feature:

| Plain-language question | Service(s) touched on "no" | Ports blocked on "no" |
|---|---|---|
| "Do you use a printer with this computer?" | `Spooler` (Print Spooler) | — |
| "Do you share files/folders with other computers on a network?" | `lanmanserver`, `NetBT` | 139, 445 |
| "Do you use Remote Desktop to control this computer from another PC?" | `TermService` | 3389 |
| "Do you browse Network Neighborhood to see other computers?" | `Browser` | — |
| "Do you use NetMeeting to share your screen?" | `mnmsrvc` | — |
| "Do you host a website on this computer?" | `W3SVC`, `IISADMIN` | 80, 443 |
| "Do you let people download files from this computer (FTP)?" | `MSFTPSVC` | 21 |
| "Do you run a mail server on this computer?" | `SMTPSVC` | 25 |
| "Do you connect to this computer with Telnet?" | `TlntSvr` | 23 |
| "Do other programs/persons edit this computer's registry over the network?" | `RemoteRegistry` | — |
| "Do you use Universal Plug-and-Play devices…?" | `upnphost`, `SSDPSRV` | 2869 |
| "Do you receive Windows Messenger pop-up messages?" | `Messenger`, `Alerter` | — |
| "Do you connect Bluetooth devices…?" | `bthsvcs` | — |
| "Do you connect to Wi-Fi networks…?" | `WZCSVC` | — |
| "Do you use 'Run as…' or run programs as a different user?" | `seclogon` | — |

Safety rules (hard guarantees, same spirit as telemetry):

1. **Plain answers in, plain actions out.** `HardeningReport`/`ApplyResult` are
   plain data; a GUI wizard and the CLI run the identical logic. The panel never
   needs to know what a service is — it asks the usage question and shows the
   human-readable consequence.
2. **Safe by default.** Unanswered questions change nothing. Services flagged
   `critical` (RPC/EventLog/PlugPlay/DCOM/SAM/DHCP etc.) are **never** touched,
   even if a question maps to them.
3. **Dry-run first.** `apply(report, dry_run=true)` computes exactly what would
   change; the front-end can show the "before I touch anything" list.
4. **Admin awareness.** Service changes need elevation on XP; the module detects
   the failure and reports `requires_admin` + the failed action instead of
   pretending success.
5. **Persistent.** Answers live in `settings/hardening.conf` so the survey is a
   one-time wizard plus an editable checklist.
6. **Local.** Everything stays on the machine — no phoning home. Recommended
   port blocking reuses `Fortifier` (`block_port`), so one firewall code path
   serves both.

### 2.9 PUP / adware behavior scanner

`pup_scanner` finds *potentially unwanted programs* by behaviour, not just by
hash: ad-serving toolbars, coupon spam, fake "optimizers", browser-homepage
hijacks and silent auto-start entries. Inputs are the places a PUP lives; output
is a plain `PupScanReport` a GUI table or CLI list can render.

Scanned surfaces:
- **Auto-start:** HKCU/HKLM `...\CurrentVersion\Run*` values + Startup folders.
- **Installed programs:** `Uninstall` registry keys whose *product names* trip the
  name classifiers.
- **Browser:** IE Start Page / search scopes compared to a known hijack-domain
  list (pure function → unit-testable).
- **Scheduled tasks:** best-effort (`schtasks /query` parse), degrades silently.
- **Files:** user-supplied scan dirs (tests inject temp dirs) classified by name.

Classifiers are **pure** (`classify_name`, `is_known_pup_name`,
`looks_like_fake_security`, `looks_like_adware`) so every rule can be unit-tested
on the host. Confidence threshold (default 50) keeps reports quiet. A small rule
file (`pup_rules.conf`) extends the built-in patterns.

### 2.10 Simple cache cleaner

`cache_cleaner` reclaims space from the places caches actually live: the IE /
WinINet Temporary Internet Files cache, the user and Windows temp folders,
thumbnail caches, plus user-specified extra folders.

- **Two-phase:** `analyze()` enumerates and reports (GUI preview), `clean()`
  deletes. Both return the same plain `CacheCleanReport`.
- **Safe:** `is_safe_to_delete()`/`is_system_protected()` refuse to touch
  non-cache system areas; an optional minimum-age filter (default 1 day) leaves
  recently used temp files alone; in-use files that fail to delete are listed as
  errors, never swallowed.
- **Cross-platform:** Windows uses CSIDL for IE cache & XP thumbnail paths; POSIX
  uses `$XDG_CACHE_HOME`/`~/.cache`. Tests verify analyze+clean on injected dirs.

### 2.11 System-directory watchdog

`sysdir_monitor` answers the question *"did something just move itself into a
system directory, or drop a new file there?"* — the classic persistence move of
self-copying malware.

- **New/changed/deleted files** in system directories (`system32`,
  `SysWOW64`, `drivers`, `config`, Program Files) are caught live with
  `ReadDirectoryChangesW` (available since Win2K — **XP-safe**); POSIX and 9x use
  a polling snapshot-diff fallback so tests run anywhere.
- **Self-copying processes:** a periodic process sweep flags processes whose
  image lives in a system directory but are **not** in the known-system-binary
  whitelist (`is_known_system_binary()`).
- **Temp sanity:** files inside temp directories are ignored by default
  (`ignore_inside_temp`) because legitimate installers stage there; the module
  still reports what the user asked for: *new files in non-temp system folders*.
- **Push & pull:** `set_callback()` for live alerts, `take_events()` for the GUI
  to drain. Queue is capped (`max_events`) — bounded memory, same rule as
  telemetry.
- True API-hook **injection detection is a documented non-goal** (user-mode);
  this module detects the *vector* (sysdir residency + unexpected new files).

---

## 3. Compatibility Matrix

| OS | Kernel | Target support |
|---|---|---|
| Windows 95 / 98 / 98SE / ME | 9x | Best-effort user-mode; no Unicode-only APIs; poll-based monitoring; ANSI paths only |
| Windows NT 4.0 | NT 4 | Best-effort; no `GetTcpTable` (IPHLPAPI absent → connections unavailable) |
| Windows 2000 | NT 5.0 | Full core; `GetTcpTable` via IPHLPAPI available |
| **Windows XP (RTM/SP1/SP2/SP3)** | **NT 5.1** | **Reference target — must work** |
| XP x64 | NT 5.2 | Full |
| Vista / 7 / 8 / 8.1 / 10 / 11 | NT 6+ | Full, modern paths |

**Rules to guarantee XP support**

1. `compat.h` defines `WINVER/_WIN32_WINNT = 0x0400` unless overridden.
2. Never call a Vista+ API directly. Resolve via `GetProcAddress`, detect with
   `platform::os()` and fall back:
   - Condition Variables → event-based shim (`wincompat_shim.c`)
   - `GetThreadId` → `GetProcessIdOfThread` → 0
   - `SHGetFolderPathA` → `SHGetSpecialFolderPathA` → registry
   - `GetFileAttributesExA` → `CreateFile`/`GetFileSize`
   - Firewall (INetFwPolicy2, Vista+) → `netsh firewall` on XP, `netsh advfirewall` on Vista+
   - `GetTcpTable2`/`GetExtendedTcpTable` (XP has `GetExtendedTcpTable` w/ `TCP_TABLE_OWNER_PID_ALL`? **no** — only Vista+) → `GetTcpTable` + `GetProcessId` fallback / degrade
   - SHA-256 CryptoAPI is **Vista+**. On XP use SHA-1 fallback *or* bundle a small
     SHA-256 implementation so hashes are correct. **Decision: bundle `sha256.cpp`** (public-domain style) so the scanner works identically on XP and gives real SHA-256 (MalwareBazaar compatibility is mandatory).
3. Build with `-D_WIN32_WINNT=0x0400`, link statically, then **audit imports**:
   every DLL import must be present on XP. Run `scripts/check_imports.py` in CI.
4. Test matrix: compile `i686-w64-mingw32-g++-posix` (XP x86) and
   `x86_64-w64-mingw32-g++-posix` (XP x64) with zero Vista+ imports.

> NOTE: C++98 is kept for 9x/NT4 friendliness. Any C++11 helper (e.g. `std::unordered_map`)
> is forbidden; use `std::map`.

---

## 4. Optimization Plan

Tracked as measurable goals, applied after correctness:

1. **Hashing:** stream in 64 KB chunks (already), add a single-pass hasher that
   computes MD5+SHA-256 together to avoid reading a file twice.
2. **Scan I/O:** avoid hashing files that cannot be malware (already filter by
   extension); add size cap + skip unchanged files by `(size, mtime)` cache.
3. **Hash DB:** replace linear fuzzy scan with an indexed candidate bucket
   (by first N hex chars / length) — currently O(n) per file.
4. **YARA:** compile rules once at load; Aho-Corasick for literal prefilter; only
   run the expensive pattern matcher on files that pass the prefilter.
5. **Monitoring:** coalesce duplicated FS events; debounce.
6. **Memory:** cap per-module history buffers (events, packets) and make
   configurable.
7. **Startup:** lazy-load the hash DB and YARA rule set on first scan, not at init.

---

## 5. Verification & Testing

1. **Host unit tests** (`tests/`, g++): one binary per module, run by `make test`.
2. **Windows cross-compile smoke test**: `make win32x86 win32x64` must succeed.
3. **Import audit**: `python3 scripts/check_imports.py SentinelXP_xp.exe` fails if any
   forbidden (Vista+) symbol is imported.
4. **EICAR integration test**: scanner must detect the EICAR test file by hash.
5. **Fuzzy/format tests** with generated samples (double extension, fake PE, etc.).
6. **Telemetry privacy tests**: recording is a no-op when disabled; anonymization is
   stable and one-way; the ring *and* the log file stay bounded under sustained
   recording; `clear()` truncates the file; a save/load round-trip preserves
   counters and the anonymized flag.
7. **Hardening-survey tests**: a "no" answer on a usage question recommends the
   mapped services and ports; a "yes" answer recommends nothing; unanswered
   questions change nothing; critical services are never recommended; answers
   persist through `hardening.conf`; dry-run changes nothing on the host.
8. **PUP/cache/watchdog tests**: classifiers flag adware/toolbar/fake-AV names;
   `cache_cleaner` analyze→clean on injected dirs frees bytes and never touches
   protected paths; `sysdir_monitor` emits `system_new_file` for a file dropped
   in a watched dir, ignores temp paths, and whitelists known system binaries.
9. **Manual XP checklist** in `docs/xp-test-plan.md` for on-device verification.

---

## 6. Milestones

`v0.2.0 — "Core Separation"` (target: 2026-10-31) — **beta 1 released**
- [x] Remove all GUI code from the tree; move engine to `src/core`, public API to `include/sentinel`.
- [x] `Engine` facade + `platform` + `logger` + bundled SHA-256.
- [x] `telemetry` local-only event log + counters (opt-in, anonymizable, bounded).
- [x] CLI rebuilt on top of the engine; `make test` green.
- [x] XP cross-build + import audit script.

`v0.3.0 — "Detection"` (target: 2026-11-30)
- [ ] `yara` engine (subset) + rule loader + tests.
- [ ] `exe_inspector` PE parser rewrite.
- [ ] `hash_db` MalwareBazaar import + indexed fuzzy matching.
- [ ] `integrity` presets + `system_state.conf` + `success.wav`.
- [ ] `filename_analyzer`, `pup_scanner` (behavior-based PUP/adware scan, rules file).
- [ ] `hardening_survey` usage questionnaire → close unused services/ports
      (dry-run, critical-service guard, `hardening.conf`, Fortifier integration).

`v0.4.0 — "Active"` (target: 2026-12-31)
- [ ] `sandbox` (filesystem/registry diff + process job control).
- [ ] `sysdir_monitor` system-dir watchdog (ReadDirectoryChangesW + process sweep).
- [ ] `behaviour` blocker + process file-access tracking.
- [ ] `install_check` before/after snapshot diff.
- [ ] `quarantine` integration across scanner/sandbox.

`v0.5.0 — "Network"` (target: 2027-01-31)
- [ ] `network_monitor` PID mapping + allow/deny lists.
- [ ] `anti_phishing` URL similarity; `mitm_detector`; `scan_detector`.
- [ ] `download_guard`; `packet_inspector` (Npcap-optional).

`v0.6.0 — "Tools & Polish"` (target: 2027-02-28)
- [ ] Cleaners: metadata (multi-format), activity, cookies, temp, `cache_cleaner`.
- [ ] `ram_checker`, `popup_remover` + GUID, `updater`, `uninstaller`, `molly`.
- [ ] `ml` tiny on-device learner.
- [ ] Instruction manual + XP test plan.

`v1.0.0 — "XP Ready"` (target: 2027-04-30)
- [ ] Full test matrix green on 9x/2000/XP/Vista/7/10/11.
- [ ] MalwareBazaar hash DB integrated (user-supplied).
- [ ] Signed release builds for XP x86/x64.

---

## 7. Non-goals / documented limits

- **Kernel-mode** features (true directory protection, SSDT/IDT hook removal) are
  **out of scope** for the user-mode engine; modules fall back to user-mode
  heuristics and say so in their reports.
- **Remote/cloud telemetry is a non-goal.** SentinelXP never phones home. The
  `telemetry` module is local-only and cannot transmit by construction; any
  future "send this report" action is a manual, user-initiated file export.
- **Packet capture on 9x** depends on a packet driver / WinPcap; without it the
  inspector reports statistics only.
- **MITM detection** is heuristic (ARP/gateway anomalies), not cryptographic proof.
