# SentinelXP - Antivirus engine for Windows XP
#
# Engine (src/core) + console CLI (src/cli) + FLTK 1.1.x GUI (src/gui).
# The CLI and the GUI are just two consumers of SentinelEngine, the same API.
#
# Targets:
#   all / linux       - host build (Linux) -> sentinelxp
#   linuxgui          - host GUI build -> sentinelxp-gui (FLTK bundled)
#   tui               - host ncurses TUI -> sentinelxp-tui (host only)
#   win32x86          - XP/2003 32-bit cross-build -> SentinelXP_xp.exe (+ IAT patch)
#   win32x64          - XP x64/2003/2008 64-bit cross-build -> SentinelXP_xp64.exe
#   win32x86gui       - XP 32-bit GUI -> SentinelXP_gui_xp.exe (+ IAT patch)
#   win32x64gui       - XP x64 GUI -> SentinelXP_gui_xp64.exe
#   fl                - no-op: sentinelxp.fl is now the source of truth for the
#                       GUI design (the old --export-fl re-export was removed)
#   test              - build + run the full unit-test suite (tests/Makefile)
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
SOURCES   = $(CORE_CPP) $(CLI_SRC) $(GUI_SOURCES) $(TUI_SOURCES) $(CORE_C)
OBJECTS   = $(patsubst %.cpp,$(BUILD_DIR)/%.o,$(filter %.cpp,$(SOURCES))) \
            $(patsubst %.cxx,$(BUILD_DIR)/%.o,$(filter %.cxx,$(SOURCES))) \
            $(patsubst %.c,$(BUILD_DIR)/%.o,$(filter %.c,$(SOURCES)))
ifeq ($(WITH_FLTK),1)
OBJECTS  += $(FLTK_OBJS)
endif

WIN_LIBS = -lws2_32 -liphlpapi -ladvapi32 -lshell32 -lole32 -loleaut32 \
           -luuid -lshlwapi
# Extra libraries for the GUI builds (FLTK 1.1 needs these on Windows; the
# host GUI needs X11).
WIN_GUI_LIBS = $(WIN_LIBS) -lcomctl32 -lwinmm
HOST_GUI_LIBS = -lX11 -lXext -lpthread

# Header dependency tracking.  Without it, editing a header (e.g. adding an
# AppState field) left stale objects behind and produced ODR-level crashes.
# -MMD -MP in the compile rules below emit build/**.d; include them here so
# the next make sees the new edges.  (BUILD_DIR may come from the command
# line via the recursive _build invocation, hence the parse-time shell find.)
DEP_FILES := $(shell find $(BUILD_DIR) -name '*.d' 2>/dev/null)
ifneq ($(DEP_FILES),)
include $(DEP_FILES)
endif

# --- bundled FLTK 1.1.10 ---------------------------------------------------
# Compiled straight from source (no CMake: FLTK 1.1's build files predate
# modern CMake).  SOURCES.mk lists the units; platform *_win32/_mac/_x files
# are #include-d by their dispatch files, so the flat list builds everywhere.
FLTK_DIR = third_party/fltk-1.1.10
include $(FLTK_DIR)/SOURCES.mk

FLTK_OBJS = \
  $(patsubst $(FLTK_DIR)/src/%.cxx,$(BUILD_DIR)/fltk/%.o,$(addprefix $(FLTK_DIR)/,$(FLTK_SRC_CXX))) \
  $(patsubst $(FLTK_DIR)/src/%.c,$(BUILD_DIR)/fltk/%.o,$(addprefix $(FLTK_DIR)/,$(FLTK_SRC_C)))

# --- fluid design -> generated GUI code ------------------------------------
# sentinelxp.fl (the user's design) is the source of truth for how the GUI
# looks.  The *gui targets compile build/gen/sentinelxp_gen.cxx, which
# tools/fluid_gen.py generates from it using the pinned FLUID 1.1.x.  The
# design file is only ever COPIED, never modified.  FLUID is pinned to 1.1.x
# because FLUID 1.3.x emits code that will not compile against the bundled
# FLTK 1.1.10.
FLUID   ?= $(HOME)/.local/bin/fluid-1.1.10
GEN_DIR  = build/gen
GEN_CXX  = $(GEN_DIR)/sentinelxp_gen.cxx
GEN_H    = $(GEN_DIR)/sentinelxp_gen.h

$(GEN_CXX) $(GEN_H): sentinelxp.fl tools/fluid_gen.py
	python3 tools/fluid_gen.py --fluid "$(FLUID)" sentinelxp.fl $(GEN_DIR)

# WITH_FLTK=1 (passed on the command line by the *gui targets) pulls the
# FLTK objects into the link.  The CLI_SRC override drops src/cli/main.cpp
# (the GUI has its own main) and GUI_SOURCES adds src/gui/*.cpp.
WITH_FLTK =
GUI_SOURCES =
TUI_SOURCES =
CLI_SRC = src/cli/main.cpp

# --wrap redirects the C++ runtime's Vista+ calls to our shims.
WRAP_FLAGS = -Wl,--wrap=GetThreadId \
             -Wl,--wrap=InitializeConditionVariable \
             -Wl,--wrap=SleepConditionVariableCS \
             -Wl,--wrap=WakeConditionVariable \
             -Wl,--wrap=WakeAllConditionVariable

.PHONY: all linux linuxgui tui fl win32x86 win32x64 win32x86gui win32x64gui \
        test clean rebuild dirs _build _patch

all: linux

linux:
	@$(MAKE) --no-print-directory _build \
		BUILD_DIR=build/host TARGET=sentinelxp LIBS="-lpthread -lX11" \
		CXXFLAGS="$(CXXFLAGS) -D_LARGEFILE64_SOURCE"

# --- host GUI (Linux dev build; same code as the Windows GUIs) -------------
linuxgui:
	@$(MAKE) --no-print-directory _build \
		BUILD_DIR=build/host TARGET=sentinelxp-gui \
		WITH_FLTK=1 CLI_SRC= GUI_SOURCES="$(wildcard src/gui/*.cpp) $(GEN_CXX)" \
		CXXFLAGS="$(CXXFLAGS) -D_LARGEFILE64_SOURCE -I$(FLTK_DIR) -I$(FLTK_DIR)/src" \
		LDFLAGS="$(LDFLAGS)" \
		LIBS="$(HOST_GUI_LIBS)"

# --- FLUID design file -------------------------------------------------------
# sentinelxp.fl is now the SOURCE OF TRUTH for the GUI's appearance: the *gui
# targets generate their widget tree from it (see the fluid_gen rule above).
# Edit the design in fluid, then run a *gui target to rebuild.  The old
# --export-fl re-export (which overwrote the design from the live GUI) is gone
# so it can never clobber the design.
fl:
	@echo "sentinelxp.fl is the source of truth for the GUI design."
	@echo "Edit it with fluid, then run 'make win32x86gui' (or linuxgui) to rebuild."
	@echo "The old --export-fl re-export was removed so it cannot overwrite the design."

# --- host TUI (ncurses; host only - the XP console has no ncurses) ---------
tui:
	@$(MAKE) --no-print-directory _build \
		BUILD_DIR=build/host TARGET=sentinelxp-tui \
		CLI_SRC= TUI_SOURCES="$(wildcard src/tui/*.cpp)" \
		CXXFLAGS="$(CXXFLAGS) -D_LARGEFILE64_SOURCE" \
		LIBS="-lpthread -lX11 -lncurses"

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

# --- Windows XP 32-bit GUI ---------------------------------------------------
win32x86gui:
	@$(MAKE) --no-print-directory _build \
		BUILD_DIR=build/xp32 TARGET=SentinelXP_gui_xp.exe \
		WITH_FLTK=1 CLI_SRC= GUI_SOURCES="$(wildcard src/gui/*.cpp) $(GEN_CXX)" \
		CORE_C=src/core/wincompat_shim.c \
		CXX=i686-w64-mingw32-g++-posix CC=i686-w64-mingw32-gcc-posix \
		CXXFLAGS="$(CXXFLAGS) -DWIN32 -D_WIN32_WINNT=0x0501 -DWINVER=0x0501 -D_WIN32_IE=0x0501 -I$(FLTK_DIR) -I$(FLTK_DIR)/src" \
		CFLAGS="$(CFLAGS) -DWIN32" \
		LDFLAGS="-static -static-libgcc -static-libstdc++ -mwindows $(WRAP_FLAGS)" \
		LIBS="$(WIN_GUI_LIBS)"
	@$(MAKE) --no-print-directory _patch TARGET=SentinelXP_gui_xp.exe

# --- Windows XP x64 GUI -------------------------------------------------------
win32x64gui:
	@$(MAKE) --no-print-directory _build \
		BUILD_DIR=build/xp64 TARGET=SentinelXP_gui_xp64.exe \
		WITH_FLTK=1 CLI_SRC= GUI_SOURCES="$(wildcard src/gui/*.cpp) $(GEN_CXX)" \
		CORE_C=src/core/wincompat_shim.c \
		CXX=x86_64-w64-mingw32-g++-posix CC=x86_64-w64-mingw32-gcc-posix \
		CXXFLAGS="$(CXXFLAGS) -DWIN32 -D_WIN32_WINNT=0x0502 -DWINVER=0x0502 -D_WIN32_IE=0x0600 -I$(FLTK_DIR) -I$(FLTK_DIR)/src" \
		CFLAGS="$(CFLAGS) -DWIN32" \
		LDFLAGS="-static -static-libgcc -static-libstdc++ -mwindows $(WRAP_FLAGS)" \
		LIBS="$(WIN_GUI_LIBS)"
	@$(MAKE) --no-print-directory _patch TARGET=SentinelXP_gui_xp64.exe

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
	$(CXX) $(CXXFLAGS) -MMD -MP -c -o $@ $<

# Generated GUI code: build/gen/sentinelxp_gen.cxx is the only non-FLTK .cxx
# unit in SOURCES.  FLTK's own .cxx units are built by the fltk/-prefixed rule
# below (a non-fltk object path never contains a "fltk/" segment), so this
# general rule cannot hijack them.
$(BUILD_DIR)/%.o: %.cxx
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) -MMD -MP -c -o $@ $<

$(BUILD_DIR)/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -MMD -MP -c -o $@ $<

# FLTK units (vendored, -w silences the 2003-era warning noise).
$(BUILD_DIR)/fltk/%.o: $(FLTK_DIR)/src/%.cxx
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) -w -MMD -MP -c -o $@ $<

$(BUILD_DIR)/fltk/%.o: $(FLTK_DIR)/src/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -I$(FLTK_DIR) -I$(FLTK_DIR)/src -w -MMD -MP -c -o $@ $<

test:
	@$(MAKE) -C tests test

clean:
	rm -rf build sentinelxp SentinelXP_xp.exe SentinelXP_xp64.exe \
	       sentinelxp-gui SentinelXP_gui_xp.exe SentinelXP_gui_xp64.exe \
	       sentinelxp-tui

rebuild: clean all