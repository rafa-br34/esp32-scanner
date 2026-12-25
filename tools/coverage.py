"""Run the native GoogleTest suite and write the coverage report.

Usage:
    python tools/coverage.py

The native build is cleaned first so the report cannot contain counters left
over from a previous run.  GCC's gcov output is converted by gcovr into an HTML
report plus Cobertura, LCOV, JSON and plain-text summaries under coverage/.
"""

from __future__ import annotations

import importlib.util
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BUILD_DIR = ROOT / ".pio" / "build" / "native"
REPORT_DIR = ROOT / "coverage"


def add_compiler_to_path() -> None:
	"""Make the host compiler and gcov visible to PlatformIO and gcovr."""
	current = [part for part in os.environ.get("PATH", "").split(os.pathsep) if part]

	if sys.platform == "win32":
		# Windows shells can lag behind a fresh WinGet install.
		candidates: list[Path] = []

		try:
			import winreg

			with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment") as key:
				user_path, _ = winreg.QueryValueEx(key, "Path")
			candidates.extend(Path(part) for part in user_path.split(";") if part)
		except OSError:
			pass

		packages = Path(os.environ.get("LOCALAPPDATA", "")) / "Microsoft" / "WinGet" / "Packages"
		candidates.extend(packages.glob("BrechtSanders.WinLibs*/mingw64/bin"))

		additions = [str(path) for path in candidates if (path / "gcc.exe").exists()]
		for path in reversed(additions):
			if path not in current:
				current.insert(0, path)
	elif sys.platform.startswith("linux"):
		# A minimal PATH (an IDE, a fresh WSL shell or a service) can omit the
		# standard Linux toolchain directories.
		for path in ("/usr/local/bin", "/usr/bin", "/bin"):
			if os.path.isdir(path) and path not in current:
				current.append(path)

	os.environ["PATH"] = os.pathsep.join(current)


def find_pio() -> str:
	pio = shutil.which("pio") or shutil.which("platformio")
	if pio:
		return pio

	home = Path.home()
	candidates = [
		home / ".platformio" / "penv" / "Scripts" / "pio.exe",
		home / ".platformio" / "penv" / "bin" / "pio",
		home / ".local" / "bin" / "pio",
	]
	for candidate in candidates:
		if candidate.exists():
			return str(candidate)
	raise SystemExit(
		"PlatformIO was not found. Install it and retry: https://docs.platformio.org/en/latest/core/installation/"
	)


def missing_toolchain_help(missing: list[str]) -> str:
	if sys.platform.startswith("linux"):
		return (
			f"Missing native coverage tools: {', '.join(missing)}. "
			"On Debian/Ubuntu install them with: sudo apt-get install build-essential"
		)
	if sys.platform == "win32":
		return (
			f"Missing native coverage tools: {', '.join(missing)}. "
			"Install WinLibs MinGW-w64 (gcc, g++, gcov) and put its bin directory on PATH."
		)
	return f"Missing native coverage tools: {', '.join(missing)}. Install a GCC toolchain with gcov and retry."


def make_lcov_paths_relative(lcov_path: Path) -> None:
	"""Make gcovr's SF entries repository-relative for Codecov.

	gcovr writes absolute source paths to LCOV files on both Linux and Windows,
	even when --root is relative. Codecov matches uploads against repository
	paths, so strip the checkout root and use forward slashes.
	"""
	root_prefix = ROOT.as_posix().rstrip("/") + "/"
	lines: list[str] = []

	for line in lcov_path.read_text(encoding="utf-8").splitlines():
		if line.startswith("SF:"):
			source_path = line[3:].replace("\\", "/")
			if source_path.lower().startswith(root_prefix.lower()):
				source_path = source_path[len(root_prefix) :]
			line = "SF:" + source_path
		lines.append(line)

	lcov_path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")


def main() -> int:
	add_compiler_to_path()

	toolchain = ["gcc", "g++", "gcov"]
	missing = [tool for tool in toolchain if shutil.which(tool) is None]
	if missing:
		raise SystemExit(missing_toolchain_help(missing))
	gcov = shutil.which("gcov")
	assert gcov is not None
	# gcovr parses --gcov-executable with shlex, which would eat Windows
	# backslashes in an explicit path. Forward slashes work on both platforms.
	gcov_command = gcov.replace("\\", "/")
	if any(character.isspace() for character in gcov_command):
		gcov_command = f'"{gcov_command}"'
	if importlib.util.find_spec("gcovr") is None:
		raise SystemExit("gcovr is not installed. Run: python -m pip install -r tools/requirements-coverage.txt")

	# A clean native build keeps gcov notes/counters in sync with the current
	# build_src_filter, and stops stale counters leaking into the report.
	if BUILD_DIR.exists():
		shutil.rmtree(BUILD_DIR)

	pio = find_pio()
	print("== Running GoogleTest suite: pio test -e native ==")
	test_result = subprocess.run([pio, "test", "-e", "native"], cwd = ROOT, check = False)
	if test_result.returncode != 0:
		print("Tests failed; coverage report was not generated.", file = sys.stderr)
		return test_result.returncode or 1

	REPORT_DIR.mkdir(exist_ok = True)
	html_dir = REPORT_DIR / "html"
	if html_dir.exists():
		shutil.rmtree(html_dir)
	html_dir.mkdir(parents = True)

	command = [
		sys.executable,
		"-m",
		"gcovr",
		"--root",
		".",
		"--object-directory",
		".pio/build/native",
		"--gcov-executable",
		gcov_command,
		"--filter",
		r"^src/",
		"--html-details",
		str(html_dir / "index.html"),
		"--html-title",
		"ESP32 Scanner - native unit-test coverage",
		"--cobertura",
		str(REPORT_DIR / "coverage.xml"),
		"--cobertura-pretty",
		"--lcov",
		str(REPORT_DIR / "coverage.lcov"),
		"--json-summary",
		str(REPORT_DIR / "summary.json"),
		"--json-summary-pretty",
		"--txt",
		str(REPORT_DIR / "summary.txt"),
		"--txt-metric",
		"line",
		"--txt-metric",
		"branch",
		"--print-summary",
	]
	print("== Collecting coverage with gcovr ==")
	result = subprocess.run(command, cwd = ROOT, check = False)
	if result.returncode != 0:
		raise SystemExit(result.returncode)

	make_lcov_paths_relative(REPORT_DIR / "coverage.lcov")

	print()
	print(f"HTML report:     {(html_dir / 'index.html').relative_to(ROOT)}")
	print(f"Text summary:    {(REPORT_DIR / 'summary.txt').relative_to(ROOT)}")
	print(f"Cobertura XML:   {(REPORT_DIR / 'coverage.xml').relative_to(ROOT)}")
	print(f"LCOV tracefile:  {(REPORT_DIR / 'coverage.lcov').relative_to(ROOT)}")
	return 0


if __name__ == "__main__":
	raise SystemExit(main())
