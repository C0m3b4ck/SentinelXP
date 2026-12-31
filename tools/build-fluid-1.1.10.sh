#!/usr/bin/env bash
#
# build-fluid-1.1.10.sh — build FLUID 1.1.10, the FLTK 1.1.10 GUI designer.
#
# FLUID 1.1.10 is the version that matches the FLTK 1.1.10 SentinelXP links
# against, so .fl designs you edit here round-trip exactly with the GUI.
# The finished binary is installed to ~/.local/bin/fluid-1.1.10.
#
# Usage:
#   tools/build-fluid-1.1.10.sh [options]
#
# Options:
#   --fltk DIR   FLTK 1.1.10 source tree (default: auto-detect, see below)
#   --out  PATH  where to install the binary
#                (default: ~/.local/bin/fluid-1.1.10)
#   -j N         parallel compile jobs (default: number of CPUs)
#   -h, --help   this help
#
# The FLTK source tree is located in this order:
#   1. --fltk DIR, or the FLTK_DIR environment variable
#   2. third_party/fltk-1.1.10   (the in-repo copy)
#   3. fltk11/fltk-1.1.10        (an already-extracted download)
#   4. fltk11/fltk-1.1.10-source.tar.gz  (extracted automatically)
#
# Requirements: a C and a C++ compiler, the X11 development headers, python3.
#   On Debian / MX Linux:
#       sudo apt install build-essential libx11-dev libxext-dev python3
#
# Your FLTK source tree is NEVER modified: the whole tree is copied to a
# scratch directory, the two small modern-GCC compatibility fixes are applied
# to the copy (fl_draw.cxx min-macro, Fl_Type.h default argument), a
# configure-style config.h is generated, and everything is built there.  The
# scratch directory is removed when the script finishes.
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"

FLTK=""
OUT="$HOME/.local/bin/fluid-1.1.10"
JOBS="$(nproc 2>/dev/null || echo 2)"

usage() {
    # Print the leading documentation comment block (everything between the
    # shebang and the first non-comment line), with the "# " prefix stripped.
    awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); print; next } NR > 1 { exit }' "$0"
}

while [ $# -gt 0 ]; do
    case "$1" in
        --fltk)     FLTK="${2:?--fltk needs a directory}"; shift 2 ;;
        --out)      OUT="${2:?--out needs a path}";        shift 2 ;;
        -j)         JOBS="${2:?-j needs a number}";        shift 2 ;;
        -h|--help)  usage; exit 0 ;;
        *) echo "error: unknown option '$1' (try --help)" >&2; exit 2 ;;
    esac
done

# Scratch directory (created first so a tarball can be extracted into it).
WORK="$(mktemp -d "${TMPDIR:-/tmp}/fluidbuild.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

# ------------------------------------------------------------ locate FLTK --
# Echoes the path to a FLTK 1.1.10 tree.  If only a tarball is available it
# is extracted into the scratch directory — never into the repo.
find_fltk() {
    if [ -n "$FLTK" ]; then (cd "$FLTK" && pwd); return 0; fi
    if [ -n "${FLTK_DIR:-}" ] && [ -d "$FLTK_DIR/fluid" ]; then
        (cd "$FLTK_DIR" && pwd); return 0
    fi
    local c
    for c in "$REPO/third_party/fltk-1.1.10" "$REPO/fltk11/fltk-1.1.10"; do
        [ -d "$c/fluid" ] && { (cd "$c" && pwd); return 0; }
    done
    local tgz d
    for tgz in "$REPO"/fltk11/fltk-1.1.10*.tar.gz "$REPO"/fltk11/*.tar.gz; do
        [ -f "$tgz" ] || continue
        echo "==> extracting $tgz ..." >&2
        mkdir -p "$WORK/extract"
        tar -xzf "$tgz" -C "$WORK/extract"
        for d in "$WORK/extract"/*/; do
            [ -d "${d}fluid" ] && { (cd "$d" && pwd); return 0; }
        done
    done
    return 1
}

FLTK_SRC="$(find_fltk)" || {
    echo "error: could not find a FLTK 1.1.10 source tree." >&2
    echo "       extract fltk-1.1.10-source.tar.gz into fltk11/, or pass --fltk DIR." >&2
    exit 1
}
[ -d "$FLTK_SRC/fluid" ] && [ -f "$FLTK_SRC/src/Makefile" ] && [ -f "$FLTK_SRC/fluid/Makefile" ] || {
    echo "error: '$FLTK_SRC' is not a FLTK 1.1.10 tree (need fluid/, src/ and fluid/ Makefiles)." >&2
    exit 1
}
echo "==> FLTK tree: $FLTK_SRC"

# ------------------------------------------------------- toolchain check --
CXX="${CXX:-g++}"
CC="${CC:-gcc}"
command -v "$CXX" >/dev/null 2>&1 || {
    echo "error: no C++ compiler '$CXX'.  Install one, e.g.:" >&2
    echo "       sudo apt install build-essential" >&2; exit 1; }
command -v "$CC" >/dev/null 2>&1 || {
    echo "error: no C compiler '$CC' (needed for FLTK's .c files).  Install it:" >&2
    echo "       sudo apt install build-essential" >&2; exit 1; }
command -v python3 >/dev/null 2>&1 || {
    echo "error: python3 is required (to apply the compat fixes).  Install it:" >&2
    echo "       sudo apt install python3" >&2; exit 1; }
if ! printf '#include <X11/Xlib.h>\nint main(){return 0;}\n' |
        "$CXX" -x c++ - -o /tmp/.fluid_x11_$$.out >/dev/null 2>&1; then
    rm -f /tmp/.fluid_x11_$$.out
    echo "error: X11 development headers missing.  Install them, e.g.:" >&2
    echo "       sudo apt install libx11-dev libxext-dev" >&2; exit 1
fi
rm -f /tmp/.fluid_x11_$$.out

# --------------------------------------------- work on a scratch copy -------
TREE="$WORK/fltk"
case "$FLTK_SRC" in
    "$WORK"/*) TREE="$FLTK_SRC" ;;   # already extracted into scratch
    *)
        echo "==> copying tree to scratch (your source is left untouched) ..."
        cp -a "$FLTK_SRC" "$TREE"
        ;;
esac

# ------------------------------------------- configure-style config.h -------
if [ ! -f "$TREE/config.h" ]; then
    cat > "$TREE/config.h" <<'CONFIG_H'
/* SentinelXP bundled FLTK 1.1.10 configuration (native Linux build). */
#define FLTK_DATADIR ""
#define FLTK_DOCDIR  ""
#define BORDER_WIDTH 2
#define HAVE_GL 0
/* #undef HAVE_GL_GLU_H */
#define USE_COLORMAP 1
#define HAVE_XINERAMA 0
#define USE_XFT 0
#define HAVE_XDBE 0
#define USE_XDBE HAVE_XDBE
#define USE_QUARTZ 0
#define HAVE_OVERLAY 0
#define HAVE_GL_OVERLAY HAVE_OVERLAY
#define WORDS_BIGENDIAN 0
#define U16 unsigned short
#define U32 unsigned
#define HAVE_DIRENT_H 1
/* #undef HAVE_SCANDIR */
/* #undef HAVE_SCANDIR_POSIX */
#define HAVE_VSNPRINTF 1
#define HAVE_SNPRINTF 1
#define HAVE_STRINGS_H 1
#define HAVE_STRCASECMP 1
#define HAVE_LOCALE_H 1
#define HAVE_LOCALECONV 1
#define USE_POLL 0
#define HAVE_LONG_LONG 1
#ifdef HAVE_LONG_LONG
#  define FLTK_LLFMT	"%lld"
#  define FLTK_LLCAST	(long long)
#else
#  define FLTK_LLFMT	"%ld"
#  define FLTK_LLCAST	(long)
#endif
#define HAVE_STRTOLL 1
#ifndef HAVE_STRTOLL
#  define strtoll(nptr,endptr,base) strtol((nptr), (endptr), (base))
#endif
CONFIG_H
fi

# ------------------------- apply the two modern-GCC compat fixes to copy ---
python3 - "$TREE" <<'PY'
import os, sys
root = sys.argv[1]

def rd(p):
    with open(p) as f: return f.read()
def wr(p, s):
    with open(p, 'w') as f: f.write(s)

# 1) src/fl_draw.cxx — FLTK 1.1.10 defines min() *before* the includes;
#    modern libstdc++ "#undef min" from <math.h>, clobbering it.  Move the
#    define below the includes so it survives.  (SentinelXP patch.)
p = os.path.join(root, 'src', 'fl_draw.cxx')
t = rd(p)
if 'SentinelXP patch' not in t:
    DEFINE = '#define min(a,b) ((a)<(b)?(a):(b))'
    lines = [l for l in t.split('\n') if l.strip() != DEFINE]
    t = '\n'.join(lines)
    note = ('/* SentinelXP patch: modern libstdc++ #undef min from <math.h>;\n'
            ' * define it after the includes so it survives. */\n' + DEFINE)
    if '#include <math.h>' in t:
        t = t.replace('#include <math.h>', '#include <math.h>\n' + note, 1)
    else:                                   # fallback: still after all includes
        t = t.rstrip('\n') + '\n' + note
    wr(p, t)

# 2) fluid/Fl_Type.h — a default argument on a friend declaration is a hard
#    error on modern GCC.  Drop it (the function is never declared anyway).
p = os.path.join(root, 'fluid', 'Fl_Type.h')
t = rd(p)
old = 'friend Fl_Widget *make_type_browser(int,int,int,int,const char *l=0);'
new = 'friend Fl_Widget *make_type_browser(int,int,int,int,const char *l);'
if old in t:
    wr(p, t.replace(old, new, 1))
PY

# ------------------------------- source lists from FLTK's own Makefiles ----
# mkvar VAR MAKEFILE — prints a make variable's value, joining backslash
# line continuations.  Using the trees' own Makefiles keeps the file list in
# sync with whatever FLTK 1.1.10 tree we were given.
mkvar() {
    awk -v want="$1" '
        BEGIN { collecting = 0; buf = "" }
        collecting == 0 && $0 ~ "^" want "[ \t]*=" {
            line = $0
            sub("^" want "[ \t]*=[ \t]*", "", line)
            if (line ~ /\\$/) { buf = substr(line, 1, length(line) - 1); collecting = 1 }
            else { print line; exit }
            next
        }
        collecting == 1 {
            if ($0 ~ /\\$/) buf = buf " " substr($0, 1, length($0) - 1)
            else { buf = buf " " $0; print buf; exit }
        }
    ' "$2"
}

: > "$WORK/cxx.lst"
: > "$WORK/c.lst"

# C++ sources: FLTK library (.cxx) + the forms-compat shim fluid needs.
for f in $(mkvar CPPFILES "$TREE/src/Makefile") $(mkvar IMGCPPFILES "$TREE/src/Makefile"); do
    printf '%s\0' "$TREE/src/$f" >> "$WORK/cxx.lst"
done
printf '%s\0' "$TREE/src/forms_compatability.cxx" >> "$WORK/cxx.lst"
# fluid's own C++ sources — from its Makefile, which deliberately omits the
# stale print_panel.cxx (fluid.cxx #includes it; compiling it twice = dupes).
for f in $(mkvar CPPFILES "$TREE/fluid/Makefile"); do
    printf '%s\0' "$TREE/fluid/$f" >> "$WORK/cxx.lst"
done
# C sources: FLTK's .c files.  These MUST be built with a C compiler so their
# symbols stay unmangled (the C++ code references them via extern "C").
for f in $(mkvar CFILES "$TREE/src/Makefile"); do
    printf '%s\0' "$TREE/src/$f" >> "$WORK/c.lst"
done

NCXX="$(tr -dc '\0' < "$WORK/cxx.lst" | wc -c)"
NC="$(tr -dc '\0' < "$WORK/c.lst" | wc -c)"
echo "==> compiling $NCXX C++ + $NC C files with $JOBS jobs ..."

# ------------------------------------------------------------ compile ------
OBJ="$WORK/obj"; mkdir -p "$OBJ"
export CXX CC OBJ
export CXXFLAGS="-std=c++98 -O2 -DNDEBUG -D_LARGEFILE64_SOURCE -fpermissive -w"
export CFLAGS="-O2 -DNDEBUG -D_LARGEFILE64_SOURCE -w"
export INC="-I$TREE -I$TREE/src"

cat > "$WORK/compile_cxx.sh" <<'EOS'
#!/usr/bin/env bash
exec "$CXX" $CXXFLAGS $INC -c "$1" -o "$OBJ/$(basename "$1").o"
EOS
cat > "$WORK/compile_c.sh" <<'EOS'
#!/usr/bin/env bash
exec "$CC" $CFLAGS $INC -c "$1" -o "$OBJ/$(basename "$1").o"
EOS
chmod +x "$WORK/compile_cxx.sh" "$WORK/compile_c.sh"

xargs -0 -P "$JOBS" -n1 "$WORK/compile_cxx.sh" < "$WORK/cxx.lst"
xargs -0 -P "$JOBS" -n1 "$WORK/compile_c.sh"    < "$WORK/c.lst"

# ------------------------------------------------------------- link --------
echo "==> linking fluid ..."
# Link with the C++ driver so libstdc++ is pulled in for the mixed objects.
# shellcheck disable=SC2086  # CXXFLAGS is an intentional word list
"$CXX" $CXXFLAGS -o "$WORK/fluid-1.1.10" "$OBJ"/*.o -lX11 -lXext -lm -lpthread -ldl

# --------------------------------------------------------- install ---------
mkdir -p "$(dirname "$OUT")"
cp "$WORK/fluid-1.1.10" "$OUT"
chmod +x "$OUT"
echo "==> installed: $OUT"

# --------------------------------------------------------- verify ----------
# Without a display fluid must complain about it — that proves the binary
# runs and X11 linking is intact.  (Capture first: fluid exits non-zero here,
# which would poison a piped grep under pipefail.)
verify_out="$(env -u DISPLAY "$OUT" 2>&1 || true)"
case "$verify_out" in
    *"Can't open display"*)
        echo "==> OK — fluid runs (headless check passed; it needs a display to open windows)." ;;
    *)
        echo "note: could not auto-verify; try running it: $OUT" ;;
esac

echo
if [ -f "$REPO/sentinelxp.fl" ]; then
    echo "Edit the SentinelXP GUI layout with:"
    echo "    $OUT $REPO/sentinelxp.fl"
else
    echo "Open a .fl design with:  $OUT <file.fl>"
fi