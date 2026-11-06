# SentinelXP - Antivirus engine for Windows XP
#
# Engine (src/core) + console CLI (src/cli). There is no GUI anywhere.
# The CLI is just one consumer of SentinelEngine, the same API a GUI would use.
#
# Targets:
#   all / linux    - host build (Linux) -> sentinelxp
#   win32x86       - XP/2003 32-bit cross-build -> SentinelXP_xp.exe (+ IAT patch)
#   win32x64       - XP x64/2003/2008 64-bit cross-build -> SentinelXP_xp64.exe
#   test           - build + run the full unit-test suite (tests/Makefile)
#   clean / rebuild
#
# Each architecture builds into its own directory (build/host, build/xp32,
# build/xp64) through a recursive `_build` invocation, so switching targets can
# never reuse objects of the wrong architecture.
#
# Cross-compilers must be MinGW-w64 with the POSIX thread model so we never pull
# the Vista+ Condition Variable / GetThreadId imports from the C++ runtime:
#   i686-w64-mingw32-g++-posix   (XP 32-bit)
#   x86_64-w64-mingw32-g++-posix (XP x64)
# `--wrap` redirects those APIs to src/core/wincompat_shim.c and patch_pe.py
# strips the (now dead) IAT entries so the XP loader never resolves them.

CXX      ?= g++
CC       ?= gcc
CXXFLAGS  = -std=c++98 -O2 -DNDEBUG -Wall -DWIN32_LEAN_AND_MEAN -Iinclude
CFLAGS    = -O2 -DWIN32_LEAN_AND_MEAN -Iinclude

BUILD_DIR = build/host
TARGET    = sentinelxp
LIBS      = -lpthread
LDFLAGS   =

# Recursive so the per-target CORE_C / BUILD_DIR overrides take effect.
CORE_CPP := $(wildcard src/core/*.cpp)
CORE_C    =
SOURCES   = $(CORE_CPP) src/cli/main.cpp $(CORE_C)
OBJECTS   = $(patsubst %.cpp,$(BUILD_DIR)/%.o,$(filter %.cpp,$(SOURCES))) \
            $(patsubst %.c,$(BUILD_DIR)/%.o,$(filter %.c,$(SOURCES)))

WIN_LIBS = -lws2_32 -liphlpapi -ladvapi32 -lshell32 -lole32 -loleaut32 \
           -luuid -lshlwapi

# --wrap redirects the C++ runtime's Vista+ calls to our shims.
WRAP_FLAGS = -Wl,--wrap=GetThreadId \
             -Wl,--wrap=InitializeConditionVariable \
             -Wl,--wrap=SleepConditionVariableCS \
             -Wl,--wrap=WakeConditionVariable \
             -Wl,--wrap=WakeAllConditionVariable

.PHONY: all linux win32x86 win32x64 test clean rebuild dirs _build _patch

all: linux

linux:
	@$(MAKE) --no-print-directory _build \
		BUILD_DIR=build/host TARGET=sentinelxp LIBS="-lpthread" \
		CXXFLAGS="$(CXXFLAGS) -D_LARGEFILE64_SOURCE"

# --- Windows XP 32-bit -----------------------------------------------------
win32x86:
	@$(MAKE) --no-print-directory _build \
		BUILD_DIR=build/xp32 TARGET=SentinelXP_xp.exe \
		CORE_C=src/core/wincompat_shim.c \
		CXX=i686-w64-mingw32-g++-posix CC=i686-w64-mingw32-gcc-posix \
		CXXFLAGS="$(CXXFLAGS) -D_WIN32_WINNT=0x0501 -DWINVER=0x0501 -D_WIN32_IE=0x0501" \
		CFLAGS="$(CFLAGS)" \
		LDFLAGS="-static -static-libgcc -static-libstdc++ $(WRAP_FLAGS)" \
		LIBS="$(WIN_LIBS)"
	@$(MAKE) --no-print-directory _patch TARGET=SentinelXP_xp.exe

# --- Windows x64 (XP x64 / Server 2003/2008) -------------------------------
win32x64:
	@$(MAKE) --no-print-directory _build \
		BUILD_DIR=build/xp64 TARGET=SentinelXP_xp64.exe \
		CORE_C=src/core/wincompat_shim.c \
		CXX=x86_64-w64-mingw32-g++-posix CC=x86_64-w64-mingw32-gcc-posix \
		CXXFLAGS="$(CXXFLAGS) -D_WIN32_WINNT=0x0502 -DWINVER=0x0502 -D_WIN32_IE=0x0600" \
		CFLAGS="$(CFLAGS)" \
		LDFLAGS="-static -static-libgcc -static-libstdc++ $(WRAP_FLAGS)" \
		LIBS="$(WIN_LIBS)"
	@$(MAKE) --no-print-directory _patch TARGET=SentinelXP_xp64.exe

_patch:
	@if python3 -c "import pefile" 2>/dev/null; then \
		python3 patch_pe.py $(TARGET); \
	else \
		echo "pefile not installed - IAT patch skipped (only --wrap shims applied)"; \
	fi

_build: dirs $(TARGET)
	@echo "Build complete: $(TARGET)"

dirs:
	@mkdir -p $(BUILD_DIR)

$(TARGET): $(OBJECTS)
	$(CXX) $(CXXFLAGS) $(LDFLAGS) -o $@ $(OBJECTS) $(LIBS)

$(BUILD_DIR)/%.o: %.cpp
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) -c -o $@ $<

$(BUILD_DIR)/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c -o $@ $<

test:
	@$(MAKE) -C tests test

clean:
	rm -rf build sentinelxp SentinelXP_xp.exe SentinelXP_xp64.exe

rebuild: clean all