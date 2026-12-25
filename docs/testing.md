# Testing

Host tests use GoogleTest and GoogleMock in PlatformIO's `native` environment. They do not need an ESP32 attached. The suites live in `test/test_native/`; `[env:native]` in `platformio.ini` selects the firmware units compiled on the host.

## Table of contents

- [Testing](#testing)
  - [Table of contents](#table-of-contents)
  - [Running tests](#running-tests)
  - [Coverage](#coverage)
  - [Test layout](#test-layout)
  - [Scope](#scope)
  - [Mocks](#mocks)
  - [CI and Codecov](#ci-and-codecov)
  - [Adding tests](#adding-tests)

## Running tests

| Requirement     | Setup                                                            |
|-----------------|------------------------------------------------------------------|
| PlatformIO Core | `pio platform install native`                                    |
| Host toolchain  | `gcc`, `g++` and `gcov` in `PATH` (WinLibs MinGW-w64 on Windows) |
| Coverage tools  | `python -m pip install -r tools/requirements-coverage.txt`       |

PlatformIO installs `google/googletest@^1.17.0` from the registry for `test_framework = googletest`.

```sh
pio test -e native
pio test -e native --program-arg "--gtest_filter=PortRangeTest.*"
```

The suite has 129 cases. A 64-bit host reports 128 passed and 1 skipped: the skipped case covers 32-bit `size_t` cycle-counter wrap.

## Coverage

`python tools/coverage.py` cleans `.pio/build/native`, runs the suite with GCC coverage instrumentation and generates the reports with gcovr. It works on Windows and Linux, uses the selected toolchain's gcov and writes repository-relative LCOV paths for Codecov.

| Output | Content |
| --- | --- |
| `coverage/html/index.html` | per-file HTML with line and branch annotations |
| `coverage/summary.txt` | plain-text per-file table |
| `coverage/summary.json` | totals as JSON |
| `coverage/coverage.xml` | Cobertura XML |
| `coverage/coverage.lcov` | LCOV (uploaded to Codecov) |

`coverage/` is gitignored. Latest local run: **97.6% lines (1722/1764), 100% functions (123/123), 86.3% branches (890/1031)**.

## Test layout

| Area | Files |
| --- | --- |
| Crypto and RNG | `test_crypto_blackrock.cpp`, `test_crypto_hashes.cpp`, `test_crypto_xchacha.cpp`, `test_crypto_xorshift.cpp` |
| Port and address ranges | `test_ctrl_portrange.cpp`, `test_ctrl_ipv4range.cpp`, `test_ctrl_ipv6range.cpp` |
| Control state and config | `test_ctrl_config.cpp`, `test_ctrl_status.cpp`, `test_ctrl_throttler.cpp` |
| Framing and protocol | `test_comms_encapsulation.cpp`, `test_comms_protocol.cpp` |

## Scope

Covered: `crypto-*.c`, `crypto-common.h`, `ctrl-*.c`, `comms-encapsulation.c` and `comms-protocol.c` (15 units).

Not covered, and not in the denominator: `main.c`, `main-control-loop.c`, `main-scan.c`, `comms-channel.c`, `comms-ip-tcp.c`, `dev-led.c`, `dev-nvs.c`, `dev-uart.c`, `dev-wifi.c`. These need socket, lwIP/Wi-Fi, RMT/UART or NVS-flash integration coverage.

## Mocks

The native build compiles the real C files against the headers in `test/test_native/mocks/esp_idf/` and GoogleMock doubles in `test/test_native/mocks/`.

| Double | Replaces or checks |
| --- | --- |
| `esp_idf_mock.*` | `esp_fill_random`, CPU-cycle clock, ROM delay, ESP timer |
| `nvs_mock.*` | NVS API; in-memory store and failure injection for config and legacy-key migration |
| `leds_mock.*` | LED color and brightness for each status transition |
| `freertos_fake.cpp` | static mutex semaphore |

No firmware source has test-only `#ifdef`s. Protocol tests use the real nanopb codec and generated files from the pinned nanopb dependency.

## CI and Codecov

| Item | Value |
| --- | --- |
| Workflow | `.github/workflows/ci.yml`: push to `master`, pull requests, `workflow_dispatch` |
| Run | Ubuntu, Python 3.13, PlatformIO 6.2.0; runs `python tools/coverage.py` |
| Upload | `coverage/coverage.lcov`, flag `native`, `codecov/codecov-action@v7` |
| Targets | project 97% (1% threshold), patch 80% (5% threshold) in `codecov.yml` |
| Secret | `CODECOV_TOKEN` from [Codecov](https://codecov.io/gh/rafa-br34/esp32-scanner) in GitHub repository secrets |

The upload step has `fail_ci_if_error: false`; a Codecov failure does not fail the tests. PR comments and check annotations require the Codecov GitHub app.

## Adding tests

1. Add the source to `[env:native]` `build_src_filter` in `platformio.ini`.
2. Add `test/test_native/test_<area>.cpp`.
3. Add an ESP-IDF shim or GoogleMock double under `test/test_native/mocks/` if needed.
4. Run `python tools/coverage.py`.
