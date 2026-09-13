#!/usr/bin/env python3
"""Strip Vista+ API imports from a PE binary's IAT.

The MinGW-w64 static C++ runtime imports Condition Variable and GetThreadId
from kernel32.dll. These don't exist on XP RTM/2000/9x.
We provide runtime-shim implementations (--wrap) and then strip the dead
import entries from the IAT so the loader doesn't try to resolve them.

Usage: python3 patch_pe.py <executable>
"""
import sys
import struct
import shutil

try:
    import pefile
except ImportError:
    print("pefile not available, skipping patch")
    sys.exit(0)

SHIM_APIS = {
    b"GetThreadId",
    b"InitializeConditionVariable",
    b"SleepConditionVariableCS",
    b"WakeConditionVariable",
    b"WakeAllConditionVariable",
}

def patch(path):
    pe = pefile.PE(path)

    for imp in pe.DIRECTORY_ENTRY_IMPORT:
        if b"KERNEL32.dll" not in imp.dll:
            continue

        remove = set()
        for i, func in enumerate(imp.imports):
            if func.name in SHIM_APIS:
                remove.add(i)
                print(f"  strip: {func.name.decode()}")

        if not remove:
            print("Nothing to patch")
            return

        ilt_rva = imp.struct.OriginalFirstThunk
        iat_rva = imp.struct.FirstThunk
        num = len(imp.imports)

        data = bytearray(open(path, "rb").read())

        # Compact: shift entries left, fill end with zeros
        write_idx = 0
        for read_idx in range(num):
            if read_idx in remove:
                continue
            if write_idx != read_idx:
                # Shift ILT
                src = pe.get_offset_from_rva(ilt_rva + read_idx * 4)
                dst = pe.get_offset_from_rva(ilt_rva + write_idx * 4)
                struct.pack_into('<I', data, dst, struct.unpack_from('<I', data, src)[0])
                # Shift IAT
                src = pe.get_offset_from_rva(iat_rva + read_idx * 4)
                dst = pe.get_offset_from_rva(iat_rva + write_idx * 4)
                struct.pack_into('<I', data, dst, struct.unpack_from('<I', data, src)[0])
            write_idx += 1

        # Zero remaining slots
        for i in range(write_idx, num):
            struct.pack_into('<I', data, pe.get_offset_from_rva(ilt_rva + i * 4), 0)
            struct.pack_into('<I', data, pe.get_offset_from_rva(iat_rva + i * 4), 0)

        open(path, "wb").write(data)
        print(f"Patched: {len(remove)} imports removed, {write_idx} remain")
        return

    print("KERNEL32.dll not found in imports")

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <exe>", file=sys.stderr)
        sys.exit(1)
    patch(sys.argv[1])
