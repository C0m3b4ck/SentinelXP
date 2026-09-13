# SentinelXP - Antivirus for Windows XP
# Build with MinGW-w64 (posix thread model) for XP-compatible static builds

# Use posix thread model - avoids Vista+ kernel32 imports (Condition Variables, GetThreadId)
CXX ?= i686-w64-mingw32-g++-posix
CC  ?= i686-w64-mingw32-gcc-posix

CXXFLAGS = -std=c++98 -Wall -O2 -DNDEBUG -DWIN32_LEAN_AND_MEAN
CFLAGS   = -O2
LDFLAGS  = -static -static-libgcc -static-libstdc++ -mwindows

FLTK_PREFIX ?= /tmp/fltk-win32
FLTK_CXXFLAGS = -I$(FLTK_PREFIX)/include
FLTK_LDFLAGS  = -L$(FLTK_PREFIX)/lib -lfltk -lfltk_images -lfltk_forms

WIN_LIBS = -lws2_32 -liphlpapi -lole32 -loleaut32 -luuid -ladvapi32 -lshell32 \
           -lshlwapi -lcomdlg32 -lcomctl32 -lwinmm -lgdi32

SRC_DIR   = src/gui
BUILD_DIR = build
SOURCES   = $(SRC_DIR)/main.cpp $(SRC_DIR)/app_state.cpp $(SRC_DIR)/settings.cpp \
            $(SRC_DIR)/hash_db.cpp $(SRC_DIR)/scanner.cpp $(SRC_DIR)/realtime.cpp \
            $(SRC_DIR)/network.cpp $(SRC_DIR)/fortifier.cpp $(SRC_DIR)/integrity.cpp \
            $(SRC_DIR)/quarantine.cpp $(SRC_DIR)/tools.cpp $(SRC_DIR)/gui.cpp
OBJECTS   = $(patsubst $(SRC_DIR)/%.cpp,$(BUILD_DIR)/%.o,$(SOURCES))

TARGET = SentinelXP.exe

all: dirs $(TARGET)
	@echo "Build complete: $(TARGET)"

dirs:
	@mkdir -p $(BUILD_DIR)

$(TARGET): $(OBJECTS)
	$(CXX) $(CXXFLAGS) $(LDFLAGS) -o $@ $^ $(FLTK_LDFLAGS) $(WIN_LIBS)

$(BUILD_DIR)/%.o: $(SRC_DIR)/%.cpp
	$(CXX) $(CXXFLAGS) $(FLTK_CXXFLAGS) -c -o $@ $<

clean:
	rm -rf $(BUILD_DIR) $(TARGET)

rebuild: clean all

# XP x86 (32-bit)
win32x86: CXX = i686-w64-mingw32-g++-posix
win32x86: CC  = i686-w64-mingw32-gcc-posix
win32x86: CXXFLAGS += -D_WIN32_WINNT=0x0501 -DWINVER=0x0501 -D_WIN32_IE=0x0501
win32x86: TARGET = SentinelXP_xp.exe
win32x86: all

# XP x64 (64-bit)
win32x64: CXX = x86_64-w64-mingw32-g++-posix
win32x64: CC  = x86_64-w64-mingw32-gcc-posix
win32x64: CXXFLAGS += -D_WIN32_WINNT=0x0502 -DWINVER=0x0502 -D_WIN32_IE=0x0600
win32x64: TARGET = SentinelXP_xp64.exe
win32x64: all

# Native Linux build
linux: CXX = g++
linux: CC  = gcc
linux: LDFLAGS = -static-libgcc -static-libstdc++ -lpthread
linux: WIN_LIBS = -lpthread -lX11 -lXext -lXft -lXrender -lXcursor -lXinerama -lXfixes -lfontconfig -lcrypto -lssl
linux: TARGET = SentinelXP
linux: all

.PHONY: all clean rebuild dirs win32x86 win32x64 linux
