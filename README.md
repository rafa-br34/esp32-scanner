# ESP32 Beacon Flood

## Table of contents

- [ESP32 Beacon Flood](#esp32-beacon-flood)
  - [Table of contents](#table-of-contents)
  - [Overview](#overview)
  - [But why?](#but-why)
  - [Moving forward](#moving-forward)
  - [References](#references)

## Overview

This project utilizes the ESP32 MCU to build and transmit customized IEEE 802.11 beacon frames, in order to manipulate other Wi-Fi devices into showing fake access points in the network list. This is also known as a "beacon flood" attack and thus the name of the repository.

## But why?

Primarily to learn about the inner workings of the IEEE 802.11 standard and Wi-Fi networking. Additionally, to test and demonstrate the capabilities of the ESP32 when dealing with wireless communications and packet injection.

## Moving forward

While this project will likely not see any further development in terms of features or functionality, it demonstrates how useful the ESP32 can be for wireless networking tasks beyond simple connectivity. Many other tools and applications can be built upon this demonstration such as automated traffic analysis, packet sniffing, and more.

## References

The following references were used while building this project:

- [ESP-IDF Programming Guide](https://docs.espressif.com/projects/esp-idf/en/latest/esp32/api-reference/index.html)
- [IEEE Std 802.11™‐2020](https://ieeexplore.ieee.org/document/9999411) [PDF](https://ieeexplore.ieee.org/stamp/stamp.jsp?tp=&arnumber=9363693)
