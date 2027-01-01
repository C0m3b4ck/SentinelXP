#!/usr/bin/env python3
"""
fluid_gen.py - generate SentinelXP's GUI code from the user's sentinelxp.fl.

sentinelxp.fl is the single source of truth for how the GUI looks.  This tool
NEVER modifies it: it copies the design into a build directory, runs the
pinned FLUID 1.1.x code generator there, and post-processes the output so the
widget tree can be constructed by src/gui/main.cpp instead of running a
standalone main():

    int main(int argc, char **argv) {        ->  Fl_Double_Window* sentinelxp_ui_build() {
    w->show(argc, argv);  return Fl::run();  ->  return w;

The generated files are named sentinelxp_gen.{cxx,h} so they never collide with
the user's committed sentinelxp.{cxx,h} at the repository root.

Usage:  fluid_gen.py [--fluid PATH] INPUT.fl OUTDIR
"""

import argparse
import os
import shutil
import subprocess
import sys

# Pinned to FLUID 1.1.x so the generated code matches the bundled FLTK 1.1.10.
# FLUID 1.3.x emits code that does not compile against FLTK 1.1 - never use it.
DEFAULT_FLUID = os.path.expanduser("~/.local/bin/fluid-1.1.10")


def resolve_fluid(explicit):
    if explicit:
        if not os.path.exists(explicit):
            sys.stderr.write("fluid_gen: --fluid path not found: %s\n" % explicit)
            sys.exit(1)
        return explicit
    if os.path.exists(DEFAULT_FLUID):
        return DEFAULT_FLUID
    found = shutil.which("fluid")
    if found:
        sys.stderr.write(
            "fluid_gen: WARNING - using 'fluid' from PATH (%s).  If it is not "
            "1.1.x the generated code may not compile against FLTK 1.1.10.\n" % found)
        return found
    sys.stderr.write(
        "fluid_gen: no FLUID found.  Expected %s (or 'fluid' on PATH).\n"
        % DEFAULT_FLUID)
    sys.exit(1)


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    ap.add_argument("--fluid", default=None, help="path to FLUID 1.1.x binary")
    ap.add_argument("input", help="sentinelxp.fl (the design; never modified)")
    ap.add_argument("outdir", help="directory for the generated files")
    args = ap.parse_args()

    fluid = resolve_fluid(args.fluid)
    if not os.path.exists(args.input):
        sys.stderr.write("fluid_gen: design file not found: %s\n" % args.input)
        sys.exit(1)

    os.makedirs(args.outdir, exist_ok=True)

    # fluid -c writes <base>.cxx/.h beside the input, named after it.  Work on a
    # copy inside outdir so the user's design file is never touched or renamed.
    work_fl = os.path.join(args.outdir, "sentinelxp.fl")
    shutil.copyfile(args.input, work_fl)

    env = dict(os.environ)
    env.pop("DISPLAY", None)  # headless codegen; no X connection required
    proc = subprocess.run([fluid, "-c", "sentinelxp.fl"], cwd=args.outdir,
                          env=env, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT)
    if proc.returncode != 0:
        sys.stderr.write("fluid_gen: fluid exited %d:\n%s" % (
            proc.returncode, proc.stdout.decode("utf-8", "replace")))
        sys.exit(1)

    src = os.path.join(args.outdir, "sentinelxp.cxx")
    hdr = os.path.join(args.outdir, "sentinelxp.h")
    if not os.path.exists(src):
        sys.stderr.write("fluid_gen: fluid produced no %s\n" % src)
        sys.exit(1)

    with open(src, "r") as f:
        code = f.read()

    # --- post-process: standalone main() -> a builder the GUI main() calls ---
    if "int main(int argc, char **argv) {" not in code:
        sys.stderr.write(
            "fluid_gen: generated code changed shape - main() signature not "
            "found.  Refusing to guess; check the FLUID version.\n")
        sys.exit(1)
    code = code.replace("int main(int argc, char **argv) {",
                        "Fl_Double_Window* sentinelxp_ui_build() {")
    code = code.replace('w->show(argc, argv);', "")
    if "return Fl::run();" not in code:
        sys.stderr.write(
            "fluid_gen: generated code changed shape - Fl::run() not found.\n")
        sys.exit(1)
    code = code.replace("return Fl::run();", "return w;")
    code = code.replace('#include "sentinelxp.h"',
                        '#include "sentinelxp_gen.h"')

    out_cxx = os.path.join(args.outdir, "sentinelxp_gen.cxx")
    with open(out_cxx, "w") as f:
        f.write(code)

    # Header: copy with a distinct include guard so it can never be confused
    # with (or shadow) the repo-root sentinelxp.h.
    with open(hdr, "r") as f:
        header = f.read()
    header = header.replace("sentinelxp_h", "sentinelxp_gen_h")
    out_h = os.path.join(args.outdir, "sentinelxp_gen.h")
    with open(out_h, "w") as f:
        f.write(header)

    # Remove the intermediate fluid output; keep only sentinelxp_gen.*.
    for tmp in (src, hdr, work_fl):
        try:
            os.remove(tmp)
        except OSError:
            pass

    sys.stderr.write("fluid_gen: wrote %s and %s (from %s)\n"
                     % (out_cxx, out_h, args.input))


if __name__ == "__main__":
    main()