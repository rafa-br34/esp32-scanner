"""Make `pio run -t compiledb` emit a database that clang tooling can consume.

PlatformIO writes compile_commands.json with GCC command lines, which clang
rejects (unknown options, no target, no C library include paths). This hook
rewrites the file once, after SCons has finished writing it.

Enable once in platformio.ini:

    extra_scripts = post:tools/pio_clangdb.py

Then `pio run -t compiledb` is the only command needed: `clang-tidy -p . <file>`
works, and clangd picks up ./compile_commands.json on its own.

The rewrite is done in an atexit hook rather than a post action on the database
node: with the ESP-IDF framework the file can be written again after that node
is built (CMake also exports one), which silently undoes an earlier patch.

See tools/clang_compile_db.py for exactly what gets rewritten and why.
"""

import atexit
import os
import sys

Import("env")  # noqa: F821 - provided by SCons when this extra script is executed

# SConscript does not define __file__, so locate the helper through the project.
sys.path.insert(0, os.path.join(env.subst("$PROJECT_DIR"), "tools"))  # noqa: F821

import clang_compile_db  # noqa: E402

if "compiledb" in COMMAND_LINE_TARGETS:  # noqa: F821
    _db_path = env.subst("$COMPILATIONDB_PATH")  # noqa: F821

    def _patch_compile_db() -> None:
        if _db_path and os.path.isfile(_db_path):
            clang_compile_db.patch_file(_db_path)

    atexit.register(_patch_compile_db)
