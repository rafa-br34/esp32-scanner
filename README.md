# ESP32 Scanner

## Table of contents

- [ESP32 Scanner](#esp32-scanner)
  - [Table of contents](#table-of-contents)
  - [Overview](#overview)
  - [Motivation](#motivation)
  - [Usage](#usage)
    - [Configuration](#configuration)
    - [Status LED](#status-led)
    - [Addressable LEDs](#addressable-leds)
    - [Static LEDs](#static-leds)
  - [Communication protocol](#communication-protocol)
    - [Header format](#header-format)
    - [Mitigating initial nonce reuse](#mitigating-initial-nonce-reuse)
    - [XChaCha20-Poly1305 Nonce](#xchacha20-poly1305-nonce)
    - [XChaCha20-Poly1305 AAD](#xchacha20-poly1305-aad)
    - [Protobuf definitions](#protobuf-definitions)
  - [Moving forward](#moving-forward)
  - [References](#references)

## Overview

This project utilizes the ESP32 MCU to perform internet wide SYN scans. Being able to achieve <PLACEHOLDER> packets per second on the ESP32C6 without directly touching SoC MMIO registers or an external Ethernet board.

## Motivation

Internet-wide scanning is quite costly, as it usually needs something superior to a ~10 USD SoC.
At a minimum, you would want an SBC that can run Linux, which currently costs ~45 USD; this becomes really inefficient when you consider that the first install involves installing Linux and compiling/setting up something like Masscan.  
This project aims to challenge the capabilities of the ESP32 series of SoC for low-power internet wide scanning. While also exploring its real limits for high-throughput traffic.
For that we implement a pruned-down version of Masscan.  
Many features similar to Masscan got carried over but, of course, some compromises were needed to be made, namely:

- Seeded XXHash32 over salted SipHash24 for SYN seqnum generation.
- Pruned version of BlackRock (Feistel network based shuffling algorithm).
- XorShift based PRNGs (XorShift32 and XorWow) seeded from hardware RNGs.
- Currently only supports IPv4 SYN scans (both SYN-ACKs and RSTs).
- Protobuf control protocol over encrypted TCP (XChaCha20-Poly1305).

Now many of these features being downgraded are not exactly a big deal.  
For instance while XXHash32 is not in any way cryptographically secure it doesn't really matter since TCP connections usually do not last more than 6 packets (3 handshake, 2 data). Empirical tests also have shown can perform 2-3x better than SipHash24 in RISC-V.  
For time critical RNG needs, XorShift32 is used, but for more security critical needs, XorWow is used.  
Since XorWow is non-linear we seed once and use that as the ground truth for our other PRNGs.  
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

The following list defines the meaning for LED behavior:

| Behavior                          |        Meaning                           |
|-----------------------------------|------------------------------------------|
| Constant red                      | Config/network failure, needs re-config. |
| Constant green                    | Operational, waiting tasks.              |
| Blue, evolving brightness         | Operational, scan ongoing.               |

### Static LEDs

The following list defines the meaning for LED behavior:

| Behavior                          |        Meaning                           |
|-----------------------------------|------------------------------------------|
| Off w/10ms pulses every second    | Config/network failure, needs re-config. |
| 1 blinks/sec, 50% brightness      | Operational, waiting tasks.              |
| 4 blinks/sec, evolving brightness | Operational, scan ongoing.               |

## Communication protocol

All communication to the SoC excluding initial setup is done via ProtoBuf over a symmetrically encrypted TCP channel.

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

Since the SoC will most likely initialize the connection using the same key at least a few times we have to ensure that the nonce is never repeated.  


### XChaCha20-Poly1305 Nonce

The XChaCha20-Poly1305 nonce is 24 bytes as follows:  
`<u8[16] session_salt><u32 msg_index><u8 direction><u8[3] zero>`

Where:

- `session_salt`: The peer's 16-byte random nonce.
- `msg_index`: The message index, network-order, starting at 0 on every connection and incrementing per message sent in that direction.
- `direction`: 1 for device to host, 2 for host to device.
- `zero`: Reserved, currently all zeros.

At the start of the connection the peers exchange a randomly generated `session_salt`, with the initiator (ESP32) sending its 16-byte nonce first, and then the responder.

As soon as that initial 32-byte exchange complete both peers must automatically switch to the encrypted format.  
This is done to ensure that nonces are not repeated at the start of the connection.  
It is worth mentioning that a replayed salt can break the session, however this is much safer (but not necessarily easier) to recover from than a repeated nonce.  
The receiver also only accepts the next value, which is what we got for the replay defense.  
A frame above 4096 bytes, or one which has failed halfway, drops the connection instead of resynchronising. This is done because frames above 4kb are practically impossible to happen, and since TCP operates in a stream-like fashion, it ends up being easier to just rebuild the sessions.  

### XChaCha20-Poly1305 AAD

The XChaCha20-Poly1305 AAD is simply the first 16 bytes of the header, so:
`<u16 msg_size><u32 msg_index><u8[10] msg_reserved>`

### Protobuf definitions

The protobuf schema can be found in [docs/protocol/esp32_scanner.proto](docs/protocol/esp32_scanner.proto), the bounds that keep it statically allocated in [docs/protocol/esp32_scanner.options](docs/protocol/esp32_scanner.options), and the design notes in [docs/comms-audit.md](docs/comms-audit.md).

## Moving forward

While this works, it leaves a lot to be desired, namely:

- Would be wiser to use Noise_IK/Noise_IKpsk2 or even WireGuard for the control channel.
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
- [RFC 7693](https://www.rfc-editor.org/info/rfc7693) (BLAKE2 hashing algorithms)
- [RFC 5869](https://www.rfc-editor.org/info/rfc5869) (HKDF)
- [py-wg](https://github.com/rafa-br34/py-wg) (Quick recap on a few packet types)
- My older network related projects (Some of the C structs were taken from them)
