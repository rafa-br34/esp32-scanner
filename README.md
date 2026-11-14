# ESP32 Scanner

## Table of contents

- [ESP32 Scanner](#esp32-scanner)
  - [Table of contents](#table-of-contents)
  - [Overview](#overview)
  - [Motivation](#motivation)
  - [Moving forward](#moving-forward)
  - [References](#references)

## Overview

This project utilizes the ESP32 MCU to perform internet wide SYN scans. Being able to achieve <PLACEHOLDER> packets per second on the ESP32C6 without any custom 802.11 stack optimizations.

## Motivation

Internet-wide scanning is quite costly, as it usually needs something superior to a ~10 USD SoC.
At a minimum, you would want an SBC that can run Linux, which currently costs ~45 USD; this becomes really inefficient when you consider that the first install involves installing Linux and compiling/setting up something like Masscan.  
This project aims to lower the minimum bar for small, low-power internet scanning by implementing a pruned-down version of Masscan for the ESP32 series of SoCs; it also aims to explore its limits for high-throughput traffic.  
It reimplements many features similar to Masscan, of course, some compromises needed to be made, namely:

- Seeded XXHash32 over salted SipHash24 for SYN cookie (seqnum) generation.
- Toned down version of BlackRock (Feistel network based shuffling algorithm) operating at 32-bits to shuffle address.
- XorShift based PRNGs (XorShift32 and XorWow) seeded from ESP32 hardware based RNGs.
- Currently only supports IPv4 SYN scans (both SYN-ACKs and RSTs).
- CBOR based control protocol over TCP or serial.

Now many of these features being downgraded are not exactly a big deal.  
For instance while XXHash32 is not in any way cryptographically secure it doesn't really matter since TCP connections usually do not last more than 6 packets (3 handshake, 2 data). Empirical tests also have shown can perform 2-3x better than SipHash24 in RISC-V.

## Moving forward

While this works, it leaves a lot to be desired, namely:

- IPv6 and other protocols.
- Heuristic based scanning.
- 802.11 stack optimizations.
- W5500 wired ethernet IC support.

## References

The following references were used while building this project:

- [ESP-IDF Programming Guide](https://docs.espressif.com/projects/esp-idf/en/latest/esp32/api-reference/index.html)
- [IEEE Std 802.11™‐2020](https://ieeexplore.ieee.org/document/9999411) [PDF](https://ieeexplore.ieee.org/stamp/stamp.jsp?tp=&arnumber=9363693)
