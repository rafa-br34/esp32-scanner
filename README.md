# ESP32 Scanner

[![CI](https://github.com/rafa-br34/esp32-scanner/actions/workflows/ci.yml/badge.svg?branch=master)](https://github.com/rafa-br34/esp32-scanner/actions/workflows/ci.yml)
[![codecov](https://codecov.io/gh/rafa-br34/esp32-scanner/branch/master/graph/badge.svg)](https://codecov.io/gh/rafa-br34/esp32-scanner)

## Overview

This project utilizes the ESP32 MCU to perform internet wide SYN scans. Being able to achieve ~3700 packets per second on the ESP32C6 without touching SoC MMIO registers or utilizing an external Ethernet board.

## Table of contents

- [ESP32 Scanner](#esp32-scanner)
  - [Overview](#overview)
  - [Table of contents](#table-of-contents)
  - [Motivation](#motivation)
  - [Usage](#usage)
    - [Configuration](#configuration)
    - [Status LED](#status-led)
    - [Addressable LEDs](#addressable-leds)
    - [Static LEDs](#static-leds)
  - [Scanner design](#scanner-design)
    - [TX/RX Flow chart (integrated Wi-Fi)](#txrx-flow-chart-integrated-wi-fi)
  - [Communication protocol](#communication-protocol)
    - [Header format](#header-format)
    - [Mitigating initial nonce reuse](#mitigating-initial-nonce-reuse)
    - [XChaCha20-Poly1305 Key derivation](#xchacha20-poly1305-key-derivation)
    - [XChaCha20-Poly1305 Nonce](#xchacha20-poly1305-nonce)
    - [XChaCha20-Poly1305 AAD](#xchacha20-poly1305-aad)
    - [Protobuf definitions](#protobuf-definitions)
      - [Envelope](#envelope)
      - [ScanRequest](#scanrequest)
      - [ScanResponse](#scanresponse)
      - [ScanCancel](#scancancel)
      - [ConfigRequest](#configrequest)
      - [ConfigResponse](#configresponse)
  - [Testing](#testing)
  - [Moving forward](#moving-forward)
  - [References](#references)

## Motivation

Internet-wide scanning is quite costly, as it usually needs something superior to a ~10 USD SoC.
At a minimum, you would want an SBC that can run Linux, which currently costs ~45 USD; this becomes really inefficient when you consider that the first install involves installing Linux and compiling/setting up something like Masscan.  
This project aims to challenge the capabilities of the ESP32 series of SoC for low-power internet wide scanning. While also exploring its real limits for high-throughput traffic.
For that we implement a pruned-down version of Masscan.  
Many features similar to Masscan got carried over but, of course, some compromises were needed to be made, namely:

- Seeded XXHash32 for SYN seqnum generation.
- Pruned version of BlackRock (Feistel network based shuffling algorithm).
- XorShift based PRNGs (XorShift32 and XorWow) seeded from hardware RNGs.
- Currently only supports IPv4 SYN scans (both SYN-ACKs and RSTs).
- Protobuf control protocol over encrypted TCP (XChaCha20-Poly1305).

Now many of these features being downgraded are not exactly a big deal.  
For instance while XXHash32 is not in any way cryptographically secure it doesn't really matter since TCP connections usually do not last more than 6 packets (3 handshake, 2 data). Empirical tests also have shown can perform 2-3x better than SipHash24 in RISC-V.  
For time critical RNG needs, XorShift32 is used, but for more security critical needs, XorWow is used.  
Since XorWow is non-linear we seed once and use that as the ground truth for our other PRNGs (except CSPRNGs).  
Once again XorWow isn't in any way secure, but it's a compromise we can make here.  
In the case of BlackRock, for IPv4 two BlackRock structs are iterated (for the address and the port), the seed is then regenerated using XorWow every full rotation.  
It's also worth noting that the RX path won't track retransmits.  

## Usage

TODO

### Configuration

Configurations are prompted for over the serial console when they are missing.
All configs live in the `espscan` NVS namespace.

| Key                                  | Meaning                                       |
|--------------------------------------|-----------------------------------------------|
| `host_wifi_ssid`, `host_wifi_pass`   | Wi-Fi STA credentials                         |
| `comms_host_addr`, `comms_host_port` | Control host address and TCP port             |
| `comms_host_key`                     | 64 hex characters, the 32 byte pre-shared key |

Whenever any of the NVS options are edited with a `ConfigRequest` message the old values are saved in `espscan-bak`.

### Status LED

If your board has a built-in LED it can be configured ([src/dev-led.h](src/dev-led.h)) to display the current system status.  
It is of course, also possible to add an external LED if desired.

### Addressable LEDs

| Behavior    | Meaning                          |
|-------------|----------------------------------|
| Yellow      | Initializing / waiting for Wi-Fi |
| Orange      | Reconfiguring settings over UART |
| Dim green   | Operational, idle                |
| Bright red  | Failed to connect                |
| Bright cyan | Scan ongoing                     |
| Amber flash | Scan response received           |

### Static LEDs

The single static LED uses brightness levels for the same states: 32 (init),
48 (reconfigure), 16 (idle), 100 (scan ongoing), 250 (scan RX flash), and
200 (failed to connect).

## Scanner design

### TX/RX Flow chart (integrated Wi-Fi)

![The esp32-scanner stack](docs/esp32-scan-integrated-sta.drawio.png)

## Communication protocol

All communication to the SoC excluding initial setup is done via Protobuf over a symmetrically encrypted TCP channel.

### Header format

Every TCP message has the following pattern:

`<u16 msg_size><u32 msg_index><u8[10] msg_reserved><u8[16] msg_tag><u8[] msg_data>`

Where:

- `msg_size`: The total message size in network-order, including this entire header. ($32\le\verb|msg_size|\le4096$)
- `msg_index`: The message index in network-order.
- `msg_reserved`: Reserved, it's recommended to set it to all zeros.
- `msg_tag`: The XChaCha20-Poly1305 tag.
- `msg_data`: The XChaCha20-Poly1305 encrypted protobuf message.

### Mitigating initial nonce reuse

Since the SoC will most likely initialize the connection using the same key it is critical to ensure that the nonce is never repeated.
The way this is done is by making each peer exchange a 16-byte nonce.
When the TCP handshake finishes the SoC will send it's nonce (`S_I`) and then the server (`S_R`).  
This nonce must be sampled from a CSPRNG as the uniqueness of `S_I || S_R` is critical.  
Since XChaCha20-Poly1305 keys are 32 bytes we can utilize BLAKE2s alongside the preshared key (`PSK`, `comms_host_key` in the NVS) as a KDF to create the session nonce:  
`session_nonce = BLAKE2s(key = PSK, size = 16, data = "esp32-scanner[session-nonce]" || S_I || S_R)`

This ensures that the nonce is bound by both peers so even in the case of a replay attack a `session_nonce` can't be repeated.  
It is still worth mentioning that a replayed/forged salt can break the session.  
As soon as this initial 32-byte exchange complete both peers must automatically switch to the encrypted format.  

### XChaCha20-Poly1305 Key derivation

Using the initial nonces we then derive the XChaCha20-Poly1305 symmetric key:  
`session_key = BLAKE2s(key = PSK, size = 32, data = "esp32-scanner[session-key]" || S_I || S_R)`

### XChaCha20-Poly1305 Nonce

The XChaCha20-Poly1305 nonce is built as follows:  
`<u8[16] session_salt><u32 msg_index><u8 msg_dir><u8[3] zero>`

Where:

- `session_nonce`: The 16-byte nonce previously derived.
- `msg_index`: The message index, network-order, starting at 0 on every connection and incrementing per message sent in that direction.
- `msg_dir`: The message direction 1 for SoC to host, 2 for host to SoC.
- `zero`: Reserved, all zeros.

Each peer should also only accept the `msg_index` value, which is the replay defense.  
A frame above 4096 bytes, or one which has failed halfway, drops the connection instead of resynchronizing.
This is done because frames above 4kb are practically impossible to happen, and since TCP operates in a stream-like fashion, it ends up being easier to just rebuild the session.  
In the very unlikely case that `msg_index` is about to overflow the connection also gets dropped.  

### XChaCha20-Poly1305 AAD

The XChaCha20-Poly1305 AAD is simply the first 16 bytes of the header, so:
`<u16 msg_size><u32 msg_index><u8[10] msg_reserved>`

### Protobuf definitions

The protobuf schema can be found in [docs/protocol/esp32_scanner.proto](docs/protocol/esp32_scanner.proto), the bounds that keep it statically allocated in [docs/protocol/esp32_scanner.options](docs/protocol/esp32_scanner.options).

#### Envelope

Every message is contained within an `Envelope`, the `Envelope` is mostly just to track request IDs and the object version.  
It's very important to set both the `protocol_version` correctly, otherwise the SoC will ditch envelopes with incorrect versions.

#### ScanRequest

Request a scan to be started.

#### ScanResponse

Status update about a ongoing scan.

#### ScanCancel

Cancel a ongoing scan.

#### ConfigRequest

Change NVS configs. Use very carefully as to not lock yourself out or expose the pre-shared key.

#### ConfigResponse

Reports the result of a ConfigRequest.

## Testing

This project uses GoogleTest in PlatformIO's `native` environment. Which means it does not need an ESP32 attached.  

To run the tests the following can be used:

```sh
pio test -e native
python tools/coverage.py
```

The coverage script cleans the native test build, runs the suite and writes a
local report to `coverage/html/index.html` (plus text, Cobertura and LCOV summaries).
See [docs/testing.md](docs/testing.md) for the test layout, mock adapters, CI setup and coverage scope.
The report covers the 15 firmware units compiled into the native test binary.
Hardware-bound ESP-IDF modules are out of scope.

## Moving forward

While this works, it leaves a lot to be desired, namely:

- Would be wiser to use Noise_IK/Noise_IKpsk2 or even WireGuard for the control channel.
- UDP based control protocol instead of TCP.
- W5500 wired ethernet ASIC support.
- Currently the stack is half in-house and half lwIP.
- UART control channel next to the encrypted TCP one.
- IPv6 and other protocols.
- BlackRock16 for even faster and smaller port shuffling.
- Further pruning for the ESP8266. (This will be challenging so don't get your hopes up).
- Heuristic based scanning.
- Possibly 802.11 stack optimizations depending on how far this goes.

## References

The following references were used while building this project:

- [Masscan](https://github.com/robertdavidgraham/masscan) (Much of this implementation was based on it, including BlackRock, cookie encoding, and many more)
- [ESP-IDF Programming Guide](https://docs.espressif.com/projects/esp-idf/en/latest/esp32/api-reference/index.html) (ESP32 docs)
- [ProtoBuf guides](https://protobuf.dev/programming-guides/proto3) (Schema based language for protocol definition)
- [RFC 8439](https://www.rfc-editor.org/rfc/rfc8439), [XChaCha20-Poly1305 draft](https://datatracker.ietf.org/doc/draft-irtf-cfrg-xchacha/) (The AEAD cipher behind the control channel)
- [RFC 7693](https://www.rfc-editor.org/info/rfc7693) (BLAKE2 hashing function)
- [py-wg](https://github.com/rafa-br34/py-wg) (Quick recap on a few packet types)
- My older network related projects (Some of the C structs were taken from them)
