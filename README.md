# ESP32 Scanner

## Table of contents

- [ESP32 Scanner](#esp32-scanner)
  - [Table of contents](#table-of-contents)
  - [Overview](#overview)
  - [Motivation](#motivation)
  - [Usage](#usage)
    - [CBOR Schema](#cbor-schema)
    - [Status LED](#status-led)
    - [Addressable LEDs](#addressable-leds)
    - [Static LEDs](#static-leds)
  - [Moving forward](#moving-forward)
  - [References](#references)

## Overview

This project utilizes the ESP32 MCU to perform internet wide SYN scans. Being able to achieve <PLACEHOLDER> packets per second on the ESP32C6 without directly touching SoC MMIO registers or an external Ethernet board.

## Motivation

Internet-wide scanning is quite costly, as it usually needs something superior to a ~10 USD SoC.
At a minimum, you would want an SBC that can run Linux, which currently costs ~45 USD; this becomes really inefficient when you consider that the first install involves installing Linux and compiling/setting up something like Masscan.  
This project aims to lower the minimum bar for small, low-power internet scanning by implementing a pruned-down version of Masscan for the ESP32 series of SoCs; it also aims to explore its limits for high-throughput traffic.  
It reimplements many features similar to Masscan, of course, some compromises needed to be made, namely:

- Seeded XXHash32 over salted SipHash24 for SYN cookie (seqnum) generation.
- Toned down version of BlackRock (Feistel network based shuffling algorithm) operating at 32-bits to shuffle address.
- XorShift based PRNGs (XorShift32 and XorWow) seeded from ESP32 hardware based RNGs.
- Currently only supports IPv4 SYN scans (both SYN-ACKs and RSTs).
- CBOR based control protocol over serial or encrypted TCP (ChaCha20-Poly1305).

Now many of these features being downgraded are not exactly a big deal.  
For instance while XXHash32 is not in any way cryptographically secure it doesn't really matter since TCP connections usually do not last more than 6 packets (3 handshake, 2 data). Empirical tests also have shown can perform 2-3x better than SipHash24 in RISC-V.  
For time critical RNG needs, XorShift32 is used, but for more security critical needs, XorWow is used.  
Since XorWow is non-linear we seed once and use that as the ground truth for our other PRNGs.  
Once again XorWow isn't in any way secure, but it's a compromise we can make here.  
In the case of BlackRock, for IPv4 two BlackRock structs are iterated (for the address and the port), the seed is then regenerated using XorWow every full rotation.  
It's also worth noting that the RX path won't track retransmits.  

## Usage

### CBOR Schema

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

All communication to the SoC except initial setup is done via CBOR

## Moving forward

While this works, it leaves a lot to be desired, namely:

- Currently the stack is half in-house and half lwIP.
- W5500 wired ethernet IC support.
- IPv6 and other protocols.
- BlackRock16 for even faster and smaller port shuffling.
- Further pruning for the ESP8266. (This will be challenging so don't get your hopes up).
- Heuristic based scanning.
- Possibly 802.11 stack optimizations depending on how far this goes.

## References

The following references were used while building this project:

- [Masscan](https://github.com/robertdavidgraham/masscan) (Much of this implementation was based on it, including BlackRock, cookie encoding, and many more)
- [ESP-IDF Programming Guide](https://docs.espressif.com/projects/esp-idf/en/latest/esp32/api-reference/index.html) (ESP32 docs)
- My older network related projects (Some of the C structs were taken from them)
- [RFC 9741](https://www.rfc-editor.org/info/rfc9741/), [IANA CDDL assignments](https://www.iana.org/assignments/cddl) (CDDL references)
- [py-wg](https://github.com/rafa-br34/py-wg) (Quick recap on a few packet types)
