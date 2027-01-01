# SentinelXP — TODO

Status notes for the next session. `v0.3.0-beta` ("Detection"): version
constants bumped; GUI shows "SentinelXP Beta 0.3.0" (window title + home
banner, per the sentinelxp.fl design).

## Done

- **Behavior-based PUP scanner** — `include/sentinel/pup_scanner.h`,
  `src/core/pup_scanner.cpp`, `tests/test_pup_scanner.cpp`.
- **Engine facade** — `include/sentinel/engine.h`, `src/core/engine.cpp`,
  umbrella `include/sentinel/sentinel.h` (`SentinelEngine` owns every module).
- **CLI front-end** — `src/cli/main.cpp` (console, no GUI) with commands:
  version/status/scan/check/hash/hashdb/quarantine/realtime/net/integrity/pup/
  cache/sysdir/yara/sandbox/peinfo/filename/telemetry/hardening/tools.
- **GUI removed** — the old FLTK stub (`src/gui`) is gone; the engine lives in
  `src/core`, the public API in `include/sentinel`.
- **Quarantine** honors `state.quarantine_dir` and falls back to copy+delete
  across filesystems (EXDEV), matching Windows `MoveFileA`.
- **Build system** — core + CLI only, per-arch build dirs (`build/host`,
  `build/xp32`, `build/xp64`) through a recursive `_build`; XP targets use
  `--wrap` shims + `patch_pe.py` IAT patch.
- **XP import audit** — `scripts/check_imports.py`; both XP binaries report no
  Vista+ API imports.
- **Full test suite green** (`make test`).

## Remaining

1. **`README.md`**: document the CLI commands and the headless console build
   (`linux` / `win32x86` / `win32x64` targets).
2. **`data/`**: populate `data/{hashes,yara,lists}` with sample hash DB / YARA
   rules / lists, or add `.gitkeep` (empty dirs are not tracked by git).
3. **`docs/xp-test-plan.md`**: manual XP verification checklist (XP RTM/SP3,
   2000, Win9x caveats; smoke the CLI on a real XP box or Wine).
4. **`tests/test_framework.h`**: silence the pre-existing unused
   `get_passed()` warning that appears in every suite.
5. **MalwareBazaar licensing write-up**: confirm whether importing a hash list
   requires attribution/licence and what must be displayed.
6. Optional: run the XP binaries under Wine / real XP and smoke-test the CLI.

## Caveats to remember

- `Scanner::check_file()` returns **true = threat found** (not "readable").
  Detect read failure via `result.hash.empty()`. The CLI `check` and the engine
  test both rely on this.
- The engine `init()` writes runtime dirs next to the executable
  (`settings/`, `data/`, `logs/`, `quarantine/`).
- `HashDatabase::load_builtin_hashes()` must keep exactly the 2 EICAR entries or
  `tests/test_hash_db.cpp` fails.
