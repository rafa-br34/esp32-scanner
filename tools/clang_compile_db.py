#!/usr/bin/env python3
"""Generate a clang-friendly compile_commands.json for this PlatformIO project.

PlatformIO's `compiledb` target records the *GCC* command lines, which clang
tooling (clang-tidy, clangd) cannot consume as-is:

  * ESP-IDF passes GCC-only options (-fno-shrink-wrap, -fstrict-volatile-bitfields,
    -fno-tree-switch-conversion) that clang rejects with "unknown argument".
  * The cross toolchain's C library headers (newlib) and its freestanding headers
    (stddef.h, stdarg.h, ...) live outside the include paths recorded in the
    database, so even <stdio.h> fails to resolve via #include_next.
  * There is no --target, so clang treats -march=rv32imac_zicsr_zifencei as an
    x86 CPU name.

Usage:
    python tools/clang_compile_db.py                 # regen via pio, then patch
    python tools/clang_compile_db.py --no-build      # patch the existing db only
    python tools/clang_compile_db.py -e esp32dev

Then:
    clang-tidy -p . src/main.c
    # clangd picks up ./compile_commands.json automatically
"""

from __future__ import annotations

import argparse
import functools
import glob
import json
import os
import shutil
import subprocess
import sys

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB_PATH = os.path.join(REPO_ROOT, "compile_commands.json")
PACKAGES_DIR = os.path.join(os.path.expanduser("~"), ".platformio", "packages")

# Options clang does not know, or options whose meaning would change the parse.
# Link-only flags are dropped too: with -fsyntax-only they are reported as unused.
GCC_ONLY = {
    "-fno-shrink-wrap",
    "-fno-tree-switch-conversion",
    "-fstrict-volatile-bitfields",
    "-fno-tree-dominator-opts",
    "-fno-tree-scev-cprop",
    "-mlongcalls",
    "-mtext-section-literals",
    "-mno-target-align",
    "-nostartfiles",
    "-nostdlib",
}

# Warning flags that would turn analysis noise into hard errors.
DROP_PREFIXES = ("-Werror",)

# The compiler decides which toolchain layout to expect.
TARGETS = {
    "riscv32-esp-elf": "--target=riscv32-esp-elf",
    # LLVM has no Xtensa backend, so the classic ESP32 gets no --target; clang
    # then parses the headers as host code, which is enough for linting but
    # means __XTENSA__ is not defined.
    "xtensa-esp-elf": None,
}


def run_compiledb(env: str) -> None:
    pio = shutil.which("pio") or shutil.which("platformio")
    cmd = [pio or sys.executable, "run", "-e", env, "-t", "compiledb"]
    if pio is None:
        cmd = [sys.executable, "-m", "platformio", "run", "-e", env, "-t", "compiledb"]
    print("+", " ".join(cmd))
    subprocess.run(cmd, cwd=REPO_ROOT, check=True)


def split_command(entry: dict) -> list[str]:
    if "arguments" in entry:
        return list(entry["arguments"])
    # PlatformIO stores a single shell-ish string; -DIDF_VER=\"5.5.0\" keeps its
    # backslashes when naively split, which clang then reads as a bad pp-token.
    return [token.replace('\\"', '"') for token in entry["command"].split()]


@functools.lru_cache(maxsize=None)
def resolve_compiler(compiler: str) -> str:
    """PlatformIO records a bare compiler name because it puts the toolchain on PATH."""
    if os.sep in compiler or "/" in compiler:
        return compiler
    found = shutil.which(compiler)
    if found:
        return found
    for candidate in sorted(
        glob.glob(os.path.join(PACKAGES_DIR, "toolchain-*", "bin", compiler + "*"))
    ):
        return candidate
    return compiler


@functools.lru_cache(maxsize=None)
def toolchain_includes(compiler: str) -> tuple[str, list[str]]:
    """Return (gcc triple, extra -isystem dirs) for the compiler in a command."""
    compiler = resolve_compiler(compiler).replace("\\", "/")
    marker = "/packages/"
    if marker not in compiler:
        return "", []
    pkg_dir = compiler.split(marker, 1)[1].split("/", 1)[0]
    pkg_root = os.path.join(PACKAGES_DIR, pkg_dir)

    triple = next(
        (t for t in TARGETS if os.path.basename(compiler).startswith(t)), ""
    )
    if not triple:
        return "", []

    extra = []
    # Freestanding headers shipped with GCC (stddef.h, stdarg.h, stdbool.h, ...).
    for gcc_inc in sorted(
        glob.glob(os.path.join(pkg_root, "lib", "gcc", triple, "*", "include"))
    ):
        extra.append(gcc_inc)
    # newlib: <stdio.h>, <string.h>, <sys/*>, reached via #include_next.
    newlib_inc = os.path.join(pkg_root, triple, "include")
    if os.path.isdir(newlib_inc):
        extra.append(newlib_inc)
    return triple, extra


def sanitize(entry: dict) -> dict:
    args = split_command(entry)
    compiler, rest = args[0], args[1:]

    triple, extra_includes = toolchain_includes(compiler)

    # The source file is re-appended last so that -isystem entries end up before
    # it. Comparing normalised paths keeps this idempotent on an already-patched db.
    source = entry["file"]
    source_norm = os.path.normcase(os.path.normpath(source))

    cleaned: list[str] = []
    i = 0
    while i < len(rest):
        arg = rest[i]
        nxt = rest[i + 1] if i + 1 < len(rest) else None
        i += 1

        if arg in ("-o", "-MF", "-MT", "-MQ"):
            i += 1  # drop the value too
            continue
        if arg in ("-c", "-MD", "-MMD", "-fsyntax-only") or arg.startswith("--target="):
            continue
        if arg in GCC_ONLY or arg.startswith(DROP_PREFIXES):
            continue
        # Our own include entries are re-added at the end, so skip them here;
        # this is what makes the script safe to run repeatedly.
        if arg == "-isystem" and nxt in extra_includes:
            i += 1
            continue
        if arg.startswith("-isystem") and arg[len("-isystem"):] in extra_includes:
            continue
        if os.path.normcase(os.path.normpath(arg)) == source_norm:
            continue
        cleaned.append(arg)

    target = TARGETS.get(triple)

    argv = [compiler, "-fsyntax-only"]
    if target:
        argv.append(target)
    argv.extend(cleaned)
    for inc in extra_includes:
        argv.extend(["-isystem", inc])
    argv.append(source)

    return {
        "directory": entry["directory"],
        "file": source,
        "arguments": argv,
        "output": entry.get("output", ""),
    }


def patch_file(path: str = DB_PATH) -> int:
    """Rewrite a PlatformIO compilation database in place; return the entry count."""
    with open(path, encoding="utf-8") as fh:
        db = json.load(fh)

    patched = [sanitize(entry) for entry in db]

    with open(path, "w", encoding="utf-8") as fh:
        json.dump(patched, fh, indent=2)
        fh.write("\n")

    triples = sorted({toolchain_includes(split_command(e)[0])[0] for e in db} - {""})
    print(
        f"clang: patched {len(patched)} compile commands"
        f" ({', '.join(triples) or 'unknown toolchain'})"
    )
    return len(patched)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("-e", "--environment", default="esp32-c6-devkitc-1")
    parser.add_argument(
        "--no-build",
        action="store_true",
        help="patch the existing compile_commands.json without re-running pio",
    )
    parser.add_argument("--db", default=DB_PATH, help="database to patch in place")
    args = parser.parse_args()

    if not args.no_build:
        run_compiledb(args.environment)

    if not os.path.isfile(args.db):
        print(f"error: {args.db} not found; run without --no-build first", file=sys.stderr)
        return 1

    patch_file(args.db)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
