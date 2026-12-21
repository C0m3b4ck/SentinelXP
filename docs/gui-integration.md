# Calling SentinelXP from a GUI

SentinelXP has **no GUI code and no CLI-only code**. `SentinelEngine`
(`include/sentinel/sentinel.h` → `include/sentinel/engine.h`) is the single
public interface. The command-line front end in `src/cli/main.cpp` is only one
consumer of that interface; a GUI is another. Both see the same modules, the
same plain C++98 structs and the same safety defaults.

This document maps every CLI command to the engine/module calls it uses, and
describes the safety contract a GUI must preserve.

---

## 1. Lifecycle

```cpp
#include "sentinel/sentinel.h"

SentinelEngine engine;
if (!engine.init()) {            // optional app_dir; "" = dirs under the exe
    /* show a fatal error screen */
}
/* ... use engine ... */
engine.shutdown();               // stop threads, save settings/telemetry, close log
```

`init()`:

* creates `settings/`, `data/`, `logs/` and `quarantine/` next to the
  executable (or under `app_dir` when provided),
* fills `AppState` paths (`settings_path`, `quarantine_dir`, `log_path`,
  `hash_db_path`) — a GUI must let the engine own these,
* applies safe defaults, then loads `settings/sentinel.ini` if present,
* loads the built-in hash database, then `data/hash_db.txt`,
* loads the quarantine index.

`shutdown()` is idempotent and is also called by the destructor. Call it on the
same thread that called `init()`.

### Threading

* `init()` / `shutdown()` / settings changes: main/UI thread.
* `scan_file`, `scan_directory`, `scan_quick`, `scan_full`: **blocking**.
  The CLI calls them synchronously. A GUI must run them on a worker thread and
  poll `engine.scan_progress()`, `engine.scan_current_file()`,
  `engine.scan_in_progress()`; `engine.stop_scan()` is safe from the UI thread.
* `RealtimeMonitor`, `NetworkMonitor`, `SysDirMonitor`, `Telemetry` use internal
  native locks. Use their callback setters for push-style UI updates, or poll
  the getters from a timer.
* `Sandbox::run` is blocking and may take `timeout_ms`. Run it off the UI
  thread.
* Do not share one `SentinelEngine` between unrelated threads for mutation;
  construct one engine per process, as the CLI does.

---

## 2. Command → API map

### Identity / status

| CLI | Engine / module API | Notes |
|---|---|---|
| `version` | `SentinelEngine::version()`, `codename()`, `platform_name()` | static, no engine instance needed |
| `status` | `engine.status_summary()` | pre-formatted plain text; a GUI should prefer the individual getters |

### Scanning

| CLI | Engine / module API | Notes |
|---|---|---|
| `scan <path> [--recursive]` | `engine.scan_directory(path, recursive)` or `engine.scan_file(path)` | blocking; results in `engine.scan_results()` |
| `scan quick` | `engine.scan_quick()` | blocking; `Scanner::get_quick_scan_paths()` for the target list |
| `scan full` | `engine.scan_full()` | blocking; `Scanner::get_system_directories()` |
| `check <file>` | `engine.check_file(path, ScanResult&)` | single file, does not append to `scan_results()` |
| `hash <file>` | `Sha256::file()`, `Md5::file()` | `HashDatabase::compute_sha256_file()` / `compute_md5_file()` also exist |
| `stop scan` (not a CLI verb) | `engine.stop_scan()` | UI-thread safe |

Result access: `engine.scan_results()` returns
`const std::vector<ScanResult>&`; counters via `engine.files_scanned()` and
`engine.threats_found()`.

`ScanResult`:

```cpp
struct ScanResult {
    std::string filepath;
    std::string hash;
    bool        is_threat;
    std::string threat_name;
    std::string action_taken;   // e.g. "Detected by hash match"
    bool        low_confidence; // fuzzy hash / heuristic: display only
};
```

**Important:** `low_confidence == true` means the finding is a fuzzy-hash or
heuristic guess. The engine never auto-quarantines such results. A GUI should
show them as "review recommended", not as confirmed malware.

### Hash database

| CLI | Engine / module API |
|---|---|
| `hashdb count` | `engine.hash_db().count()` |
| `hashdb lookup <file>` | `HashDatabase::compute_sha256_file()`, `compute_md5_file()`, `engine.hash_db().lookup(sha, md5, HashEntry&)` |
| `hashdb import <file>` | `engine.hash_db().import_hash_file(path, ImportStats&)` |

Related: `HashDatabase::import_malwarebazaar()`, `add_entry()`, `remove_entry()`,
`save()`, `load()`, `fuzzy_match()`.

### Quarantine

| CLI | Engine / module API | Notes |
|---|---|---|
| `quarantine list` | `engine.quarantine_list()` | `std::vector<QuarantineEntry>` |
| `quarantine add <file> <threat>` | `engine.quarantine_file(path, threat)` | explicit user action |
| `quarantine restore <i>` | `engine.quarantine_restore(i)` | index into the current list |
| `quarantine delete <i>` | `engine.quarantine_delete(i)` | permanently deletes the stored copy |
| `quarantine deleteall` | `engine.quarantine_delete_all()` | permanently deletes every stored copy |

`QuarantineEntry`:

```cpp
struct QuarantineEntry {
    std::string original_path;
    std::string quarantine_path;
    std::string hash;
    std::string threat_name;
    std::string timestamp;       // "YYYY-MM-DD HH:MM:SS"
};
```

Quarantine safety contract (`QuarantineManager`):

* only regular, non-symlink files can be quarantined;
* destination names are sanitised and uniquified (`<safe-name>.<random>.quarantine`);
* moves are no-clobber — an existing file is never overwritten;
* restore/delete refuse entries whose stored path is outside the configured
  quarantine directory;
* restore refuses to overwrite an existing file or restore into a missing
  directory;
* the index is written to a sibling temp file and swapped in atomically.

A GUI must **not** call restore/delete blindly from a double-click. Present the
index, the original path and the threat name, then require confirmation for
`delete`/`deleteall` (both are permanent).

### Shields / network

| CLI | Engine / module API |
|---|---|
| `realtime start <dir>` | `engine.realtime_start(dir)` → `RealtimeMonitor::start_monitoring()` |
| `realtime stop` | `engine.realtime_stop()` → `stop_monitoring()` |
| `realtime status` | `engine.realtime_running()` → `is_running()` |
| `net start/stop/status` | `engine.network_start()`, `network_stop()`, `network_running()` |
| `net block <port>` | `engine.port_block(port)` → `Fortifier::block_port()` |
| `net unblock <port>` | `engine.port_unblock(port)` → `unblock_port()` |
| `net blocked <port>` | `engine.port_is_blocked(port)` |
| `net rules` | `engine.port_rules()` → `Fortifier::get_rules()` |
| `net apply` | `engine.fortify_apply_all()` → `apply_all_rules()` |
| `net restore` | `engine.fortify_restore_all()` → `restore_all_rules()` |

`PortRule` carries `port`, `name`, `description`, `block`, `enabled`.
Firewall/service changes may require administrator rights; check the boolean
return and show the platform error, do not assume success.

Event push: `RealtimeMonitor::set_callback()` (`FileChangeEvent`),
`NetworkMonitor::set_callback()` (`ConnectionInfo`). Live data:
`RealtimeMonitor::get_recent_events()`, `NetworkMonitor::get_connections()`,
`get_suspicious_connections()`.

### Integrity

| CLI | Engine / module API |
|---|---|
| `integrity run` | `IntegrityChecker::load_default_checklist()` then `run_check()` |

Read `get_results()` (`IntegrityResult`), `get_pass_count()`,
`get_fail_count()`, `is_running()`. Use `run_check_custom(list_path)` for a
vendor-supplied checklist. This operation is read-only.

### PUP / adware

| CLI | Engine / module API |
|---|---|
| `pup scan [--threshold N]` | `engine.pup_scanner().set_threshold(N)`, `scan()` |
| `pup rules <file>` | `engine.pup_scanner().load_rules(file)` |

`PupScanReport` contains `PupFinding`s (`location`, `kind`, `evidence`,
`confidence`, `auto_start`). By default the scanner examines startup entries,
installed programs, IE start pages and file names. Use the `set_scan_*()`
methods to narrow it for a GUI wizard.

### Cache cleaner

| CLI | Engine / module API |
|---|---|
| `cache analyze [--min-age N] [--extra <dir> --force-extra]` | configure `engine.cache_cleaner()`, then `analyze()` |
| `cache clean [--min-age N] [--extra <dir> --force-extra]` | configure, then `clean()` |

Configuration: `set_clean_ie_cache()`, `set_clean_user_temp()`,
`set_clean_windows_temp()`, `set_clean_thumbnails()`, `set_min_age_days()`,
`add_extra_dir()` / `clear_extra_dirs()`.

`CacheCleanReport` contains `items` (`CacheItem`: `path`, `source`, `root`,
`bytes`, `will_delete`, `deleted`, `error`), `files_found`, `files_deleted`,
`failed`, `freed_bytes`, `errors`.

Safety contract:

* `analyze()` deletes nothing; always call it first and show the preview.
* built-in sources only; `add_extra_dir()` returns `false` for a missing dir,
  a symlink, or an OS/user-sensitive location (`/`, `/usr`, `/etc`, `$HOME`,
  Windows/Program Files/etc.).
* default minimum age is 1 day (CLI default `--min-age 1`).
* symlinks are skipped and each item is re-checked for containment under its
  scan root immediately before deletion.

The CLI requires `--force-extra` for `--extra` as an explicit destructive
opt-in. A GUI should use a native folder picker, then show a second
confirmation that names the extra folder.

### System-directory watchdog

| CLI | Engine / module API |
|---|---|
| `sysdir watch <dir> <seconds>` | `SysDirMonitorConfig`, `engine.sysdir_monitor().start(cfg)` |
| `sysdir status` | `engine.sysdir_monitor().is_running()`, `pending_events()` |

Drain with `take_events()` (thread-safe, removes events) or use
`set_callback()`. `SysDirEvent` has `action`, `path`, `process_name`,
`timestamp`, `severity`, `detail`.

### YARA-like rules

| CLI | Engine / module API |
|---|---|
| `yara compile <rulesdir>` | `engine.yara().load_directory(dir)` / `load_file()` / `load_string()` |
| `yara scan <rulesdir> <file>` | `load_directory(dir)`, `scan_file(path)` |

Matches are `YaraEngine::Match` (`rule`, `description`, `author`, `tag`,
`severity`, `matched_strings`). Read-only.

### Sandbox

| CLI | Engine / module API |
|---|---|
| `sandbox run <file> <timeout_ms>` | `engine.sandbox()`: `set_dry_run(true)`, `init(base)`, `run(file, timeout)` |
| `sandbox run <file> <timeout_ms> --execute` | same with `set_dry_run(false)` |

`SandboxReport` contains `executed`, `timed_out`, `exit_code`, `duration_ms`,
`files_created/modified/deleted`, `registry_writes`, `processes_spawned`,
`risk_score` (0–100), `verdict` (`clean`, `suspicious`, `malicious`,
`unsupported`, `error`), `error`, `events`.

Safety contract:

* **dry-run is the default** (`Sandbox::dry_run() == true`). Nothing is copied
  or launched until the caller explicitly calls `set_dry_run(false)`.
* symlink targets and non-regular files are rejected;
* each launch uses a fresh unique work directory below the base directory and
  removes it afterwards;
* the base directory may not be an OS/user-sensitive location (the OS temp
  area is allowed);
* the sandbox is **not a security boundary**. The CLI prints this warning. A GUI
  must show the same warning before offering an "execute" button, ideally with
  a checkbox such as "I understand this is not a VM".

### Inspection helpers

| CLI | API |
|---|---|
| `peinfo <file>` | `PeParser::parse_file(path)`, `PeParser::list_imported_dlls(path)` |
| `filename <path>` | `FilenameAnalyzer::analyze(path)` |

`PeInfo` (sections, imports, entropy, `packer_score`, suspicious reasons) and
`FilenameAnalysis` (`suspicious`, `risk`, real/displayed extension, reasons) are
plain structs. Read-only.

### Telemetry

| CLI | Engine / module API |
|---|---|
| `telemetry status` | `engine.telemetry().counters()`, `enabled()`, `anonymize()`, `path()` |
| `telemetry report` | `engine.telemetry().format_report()` |
| `telemetry clear` | `engine.telemetry().clear()` |

Telemetry is local-only by design. `clear()` wipes memory and the file; confirm
first. `begin_session()` / `save()` are handled by engine init/shutdown.

### Hardening

| CLI | Engine / module API |
|---|---|
| `hardening report` | `HardeningSurvey::load_answers()`, `HardeningSurvey::questions()`, `engine.hardening_report()` |
| `hardening set <id> yes\|no` | `engine.survey().set_answer(id, yes)` + `save_answers(path)` |
| `hardening apply` | `engine.hardening_apply(report, true)` |
| `hardening apply --no-dry-run` | `engine.hardening_apply(report, false)` |

`HardeningReport` lists `services`, `critical_refused`, `ports_to_block`,
`questions_answered`, `questions_total`, `requires_admin`.
`ApplyResult` separates `*_would_*` (plan) from actually applied counts.

**Dry-run is the default in both the CLI and the API**
(`hardening_apply(report, dry_run = true)`). A GUI must show the report and
require an explicit confirmation before passing `false`. Services marked
critical are refused by the engine.

### Tools (metadata / temp / recent)

| CLI | Engine / module API | Safety default |
|---|---|---|
| `tools temp` | `TempCleaner::get_temp_files()`, `min_age_seconds()` | preview only |
| `tools temp --delete` | `TempCleaner::clean_temp_files()` | deletes files older than the configured age |
| `tools metadata <path>` | `MetadataWiper::set_dry_run(true)`, `wipe_file()` / `wipe_directory()` | preview only |
| `tools metadata <path> --apply` | `set_dry_run(false)`, then wipe | rewrites JPEGs |
| `tools recent --delete` | `ActivityWiper::clear_recent_documents()` | refuses without `--delete` |

`TempCleaner` defaults to the OS temp areas and a **24-hour** minimum age.
`set_min_age_seconds()` and `set_scan_dirs()` allow a GUI to preview a custom
set. `get_last_report()` is a human-readable summary.

`MetadataWiper` is JPEG-only. It removes APP1–APP15 (EXIF/XMP/IPTC/…) and COM
segments while preserving APP0/JFIF, DQT, DHT, SOFn, DRI, SOS and the
entropy-coded scan data. It refuses malformed JPEGs and files over 64 MB, skips
symlinks and non-regular files, writes through a sibling temp file and swaps it
in atomically. `MetadataResult` has `filepath`, `success`, `message`.

`tools recent` is destructive; a GUI must put it behind a confirmation dialog.

---

## 3. Data structures overview

All public types live in headers under `include/sentinel/` and are C++98:

| Type | Header | Purpose |
|---|---|---|
| `AppState` | `app_state.h` | all mutable settings + counters + paths |
| `ScanResult` | `app_state.h` | one scan finding (incl. `low_confidence`) |
| `QuarantineEntry` | `app_state.h` | one quarantined file |
| `ConnectionInfo` | `app_state.h` | one network connection |
| `IntegrityResult` | `app_state.h` | one integrity check result |
| `CacheCleanReport`, `CacheItem` | `cache_cleaner.h` | cache preview/cleanup |
| `MetadataResult` | `tools.h` | metadata wipe result |
| `SandboxReport`, `SandboxEvent` | `sandbox.h` | sandbox run |
| `HardeningReport`, `ApplyResult`, `LocalServiceState` | `hardening_survey.h` | hardening plan/apply |
| `PupScanReport`, `PupFinding` | `pup_scanner.h` | PUP scan |
| `YaraEngine::Match` | `yara.h` | rule match |
| `PeInfo`, `PeSection`, `PeImport` | `pe_parser.h` | executable inspection |
| `FilenameAnalysis` | `filename_analyzer.h` | extension spoofing |
| `TelemetrySnapshot`, `TelemetryEvent` | `telemetry.h` | local counters/report |
| `PortRule` | `fortifier.h` | firewall rule |

A GUI reads these directly; there is no serialization layer to keep in sync.

---

## 4. Safe GUI patterns

### Preview → confirm → apply

Destructive operations expose both a preview and an apply call. Never wire a
button straight to the apply call.

```cpp
// Cache
CacheCleanReport preview = engine.cache_cleaner().analyze();
if (user_confirmed(preview)) {
    CacheCleanReport done = engine.cache_cleaner().clean();
}

// Metadata
engine.metadata_wiper().set_dry_run(true);
MetadataResult preview = engine.metadata_wiper().wipe_file(path);
if (preview.success && user_confirmed(preview.message)) {
    engine.metadata_wiper().set_dry_run(false);
    engine.metadata_wiper().wipe_file(path);
}

// Hardening
HardeningReport report = engine.hardening_report();
ApplyResult plan = engine.hardening_apply(report, true);   // dry run
if (user_confirmed(plan)) {
    ApplyResult done = engine.hardening_apply(report, false);
}
```

### Keep auto-quarantine off unless the user opts in

`AppState::auto_quarantine` defaults to `false`. Even when enabled, the scanner
skips `ScanResult::low_confidence` matches. A GUI should:

* show `low_confidence` findings with a "review" badge,
* expose auto-quarantine as an explicitly labelled setting,
* never silently enable it during migration from an old settings file.

### Validate paths in the UI too

The engine refuses unsafe roots, but a GUI should still:

* pass absolute paths from a native picker,
* show the resolved path before a destructive action,
* reject empty input and warn when the chosen folder is a drive root,
  `$HOME`, `/`, `C:\Windows`, `Program Files`, etc.

### Surface partial failure

Most operations return counts and an `errors`/`failed` field. Show "N of M
succeeded" plus the first few errors instead of a binary success toast.
Quarantine restore can fail because the original path is occupied; do not
delete the entry in that case.

### Long operations

Run scanning, sandboxing and integrity checks on a worker thread. Poll
`scan_progress()` / `scan_current_file()` or use callbacks. Provide a Cancel
button wired to `stop_scan()` (or `Sandbox` timeout), and keep the UI
responsive.

### Never fork engine state

Do not copy `SentinelEngine` (copying is disabled). One engine instance owns the
settings file, log, hash DB and quarantine index. If a GUI needs a temporary
read-only view, use the const accessors rather than creating a second engine
with different paths.

---

## 5. Build / compatibility notes

* The engine and CLI are C++98 and Windows XP compatible.
* No Vista+ import may be added; new filesystem code goes through
  `Platform` (`is_symlink`, `normalize_path`, `is_within`,
  `is_sensitive_path`, `replace_file`).
* Destructive filesystem operations must be safe-by-default: preview unless an
  explicit opt-in flag/argument is present, never follow symlinks, re-check
  containment immediately before deleting, and refuse OS/user-sensitive roots.

Run `make test` for the safety regression suite and
`python3 scripts/check_imports.py` (when cross-builds are available) before
shipping a GUI against a new engine revision.
