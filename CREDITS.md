# Credits

What the code in this repository knows about the hardware comes from the sources below and from measurements on a Raspberry Pi 5.

## Sources with a notice of their own

### Linux's brcmfmac

[drivers/net/wireless/broadcom/brcm80211](https://github.com/torvalds/linux/tree/master/drivers/net/wireless/broadcom/brcm80211/brcmfmac), ISC licence. Register numbers, formats and orders of steps. Files here that follow it: `Backplane.cpp`, `CoreTable.cpp`, `CoreReset.cpp`, `FirmwareStart.cpp`, `FirmwareReport.cpp`, `Settings.cpp`, `Sdpcm.cpp`, `Commands.cpp`, `Supplicant.cpp` and `ChipModel.cpp`, with their headers. The names and numbers of the chip's counters and channel flags, and the form of its list of countries, are from `wlioctl.h` of its first version (`drivers/staging/brcm80211`).

```
Copyright (c) 2010-2014, 2022 Broadcom Corporation

Permission to use, copy, modify, and/or distribute this software for any purpose with or without fee is hereby granted, provided
that the above copyright notice and this permission notice appear in all copies.

THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY SPECIAL, DIRECT, INDIRECT, OR
CONSEQUENTIAL DAMAGES OR ANY DAMAGES WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN ACTION OF CONTRACT,
NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
```

### OpenBSD's SD/MMC drivers

[sys/dev/sdmmc](https://github.com/openbsd/src/tree/master/sys/dev/sdmmc), ISC licence. `SDIOCard.cpp` follows the order of steps by which an SDIO card is found and selected (`sdmmc_io.c`); `SDBus.cpp` and `SDIOCard.cpp` have numbers of registers from there, and `SDBus.cpp` the orders of steps in which these drivers agree with those of FreeBSD and EDK2.

```
Copyright (c) 2006 Uwe Stuehler <uwe@openbsd.org>

Permission to use, copy, modify, and distribute this software for any purpose with or without fee is hereby granted, provided that the
above copyright notice and this permission notice appear in all copies.

THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY SPECIAL, DIRECT, INDIRECT, OR
CONSEQUENTIAL DAMAGES OR ANY DAMAGES WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN ACTION OF CONTRACT,
NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
```

### hostap

[hostap](https://w1.fi), BSD licence. The numbers of the test for WPA3's password exchange in `Tests/SAE.cpp`, which are also those of IEEE 802.11-2020, Annex J.10, were taken from its `src/common/common_module_tests.c`.

```
Copyright (c) 2014-2019, Jouni Malinen <j@w1.fi>

Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following disclaimer in the
   documentation and/or other materials provided with the distribution.

3. Neither the name(s) of the above-listed copyright holder(s) nor the names of its contributors may be used to endorse or promote products
   derived from this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR
CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

## Other sources of facts

| Source | Licence | For |
|---|---|---|
| OpenBSD: [`bwfm.c`, `bwfmreg.h`](https://github.com/openbsd/src/tree/master/sys/dev/ic) and `if_bwfm_sdio.c` | ISC | The numbers of the chip's cores and of the registers in a core's wrapper; the same as brcmfmac, to compare |
| FreeBSD: `sys/dev/sdhci`, `sys/dev/mmc`, `sys/dev/sdio/sdiob.c`, `sys/cam/mmc/mmc_xpt.c` | BSD-2-Clause | The SD host's and the SDIO card's registers, and the orders of steps for the host that they have in common with OpenBSD's |
| EDK2: `MdeModulePkg/Bus/Pci/SdMmcPciHcDxe` | BSD-2-Clause-Patent | The same |
| EDK2 for the Raspberry Pi 5: [`BrcmStbSdhciDxe.h`](https://github.com/worproject/edk2-platforms/blob/8e1779b538bcc1e6dc68d7df625394f933651d7a/Silicon/Broadcom/Drivers/BrcmStbSdhciDxe/BrcmStbSdhciDxe.h) | BSD-2-Clause-Patent | The two settings in Broadcom's own block of the SD host |
| Broadcom: `brcm_patchram_plus.c` | Apache-2.0 | The order of the commands that start the chip's Bluetooth half |
| Infineon: application note AN215184 | document | The same |
| Infineon: btstack-integration | its own | One waiting time |
| Zephyr and mbed-os, their Bluetooth drivers | Apache-2.0 | Waiting times |
| Raspberry Pi: [pi-bluetooth](https://github.com/RPi-Distro/pi-bluetooth) | BSD-3-Clause | The setting for voice |
| IEEE 802.11, the Bluetooth Core Specification, the names in the SD Host Controller and SDIO Simplified Specifications | documents | |

The names of the settings that the Wi-Fi driver only asks for stand as text in the chip's firmware file.

## macOS

Apple publishes no headers in the SDK for some classes that these drivers build on. These files declare them:

| File | Classes | From |
|---|---|---|
| `InfineonCYW43455/AppleBCMWLANBusInterface.hpp` | AppleBCMWLANCore's bus | the binaries of Apple's Kernel Debug Kit for macOS 26.5 |
| `InfineonCYW43455/AppleBCMWLANSkywalk.hpp` | the packet queues of AppleBCMWLANCore and IO80211Family | the same, by `Tools/apple-header.py` |
| `InfineonCYW43455/IOImageLoaderDatastore.hpp` | IOImageLoader | the same |

Two headers of Apple's are here as they are, in [Apple/IOSerialFamily](Apple/IOSerialFamily), under the Apple Public Source License 1.1: `IOSerialDriverSync.h` and `IOSerialStreamSync.h` from [IOSerialFamily](https://github.com/apple-oss-distributions/IOSerialFamily) 93.200.2. The Bluetooth driver is built with them. `Bluetooth/AppleSerial.hpp` has our own names for the numbers of the events and state bits.

The chip's firmware files and Apple's binaries never belong in this repository.

## Trademarks

Raspberry Pi is a trademark of Raspberry Pi Ltd. macOS and Mac are trademarks of Apple Inc. This project is not affiliated with or endorsed by either, nor by Infineon or Broadcom.
