"""Native-test compiler setup that PlatformIO's GCC builder cannot express.

The firmware C sources must stay C11 while GoogleTest needs C++17.  Keep the
language-standard flag off the C compiler and make sure the coverage runtime is
also linked into the test executable.
"""

import sys

Import("env")  # noqa: F821 - provided by SCons when this extra script runs

env.Append(CXXFLAGS=["-std=gnu++17"])  # noqa: F821
env.Append(LINKFLAGS=["--coverage"])  # noqa: F821
if sys.platform == "win32":
	# Winsock supplies htons()/ntohs() on the native Windows build.
	env.Append(LIBS=["ws2_32"])  # noqa: F821
