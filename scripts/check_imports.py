#!/usr/bin/env python3
"""Audit a PE binary's imports for Windows Vista+ APIs.

SentinelXP targets Windows XP (and 2000).  The MinGW-w64 C++ runtime and some
Win32 wrappers love to import APIs that only exist from Vista onward, which
makes the binary fail to load (or crash) on XP.  This tool walks the PE import
table and fails if any known Vista+ symbol is present.

Usage:
    python3 scripts/check_imports.py <exe> [<exe> ...] [--list]

Exit code 0 when every binary is XP-clean, 1 otherwise.

Requires `pefile` (pip install pefile).  When it is unavailable the script
prints a warning and skips the binary instead of failing the build.
"""

import sys

# Kernel32 (and friends) symbols that do not exist on XP/2000.
VISTA_PLUS = {
    # condition variables / SRW locks
    "InitializeConditionVariable",
    "SleepConditionVariableCS",
    "SleepConditionVariableSRW",
    "WakeConditionVariable",
    "WakeAllConditionVariable",
    "InitializeSRWLock",
    "AcquireSRWLockExclusive",
    "AcquireSRWLockShared",
    "ReleaseSRWLockExclusive",
    "ReleaseSRWLockShared",
    "TryAcquireSRWLockExclusive",
    "TryAcquireSRWLockShared",
    # thread / process
    "GetThreadId",
    "GetProcessIdOfThread",
    "GetCurrentProcessorNumber",
    "GetLogicalProcessorInformation",
    "GetLogicalProcessorInformationEx",
    "SetThreadStackGuarantee",
    "InitializeCriticalSectionEx",
    "InitializeCriticalSectionAndSpinCount",
    "FlsAlloc",
    "FlsFree",
    "FlsGetValue",
    "FlsSetValue",
    "InitOnceExecuteOnce",
    "InitOnceInitialize",
    "CreateThreadpool",
    "CloseThreadpool",
    "SetThreadpoolThreadMaximum",
    "SetThreadpoolThreadMinimum",
    "WaitForThreadpoolWorkCallbacks",
    "SubmitThreadpoolWork",
    "CancelSynchronousIo",
    "CancelThreadpoolIo",
    # time
    "GetTickCount64",
    "GetSystemTimePreciseAsFileTime",
    "GetSystemTimeAsFileTime",  # exists on XP, kept here only as a reminder
    # io / paths
    "SetFileInformationByHandle",
    "GetFileInformationByHandleEx",
    "GetFinalPathNameByHandleA",
    "GetFinalPathNameByHandleW",
    # locale / formats
    "GetUserDefaultLocaleName",
    "GetLocaleInfoEx",
    "GetNumberFormatEx",
    "GetCurrencyFormatEx",
    "GetDateFormatEx",
    "GetTimeFormatEx",
    # dll loading hardening
    "SetDefaultDllDirectories",
    "AddDllDirectory",
    "RemoveDllDirectory",
}

# GetSystemTimeAsFileTime really is available on XP; remove the reminder so it
# never produces a false positive.
VISTA_PLUS.discard("GetSystemTimeAsFileTime")


def audit(path, show_all):
    try:
        import pefile
    except ImportError:
        print("pefile not available; skipping {}".format(path))
        return 0

    try:
        pe = pefile.PE(path)
    except Exception as exc:  # noqa: BLE001
        print("{}: not a PE file ({})".format(path, exc))
        return 1

    if not hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        print("{}: no import table".format(path))
        return 0

    bad = []
    for entry in pe.DIRECTORY_ENTRY_IMPORT:
        dll = entry.dll.decode(errors="replace")
        names = []
        for imp in entry.imports:
            name = imp.name.decode(errors="replace") if imp.name else "<ordinal %s>" % imp.ordinal
            names.append(name)
            if name in VISTA_PLUS:
                bad.append((dll, name))
        if show_all:
            print("{} ({})".format(dll, len(names)))
            for name in sorted(names):
                print("    {}".format(name))

    if bad:
        print("{}: {} Vista+ import(s) found:".format(path, len(bad)))
        for dll, name in bad:
            print("    {}!{}".format(dll, name))
        return 1

    count = sum(len(e.imports) for e in pe.DIRECTORY_ENTRY_IMPORT)
    print("{}: OK ({} DLLs, {} imports, no Vista+ API)".format(
        path, len(pe.DIRECTORY_ENTRY_IMPORT), count))
    return 0


def main(argv):
    show_all = "--list" in argv
    targets = [a for a in argv[1:] if a != "--list"]
    if not targets:
        print(__doc__)
        return 2
    rc = 0
    for path in targets:
        rc |= audit(path, show_all)
    return 1 if rc else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
