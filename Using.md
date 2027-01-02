# Using InfineonCYW43455

## What works

| | State |
|---|---|
| Open, WPA2 and WPA3 Personal networks on 2.4 and 5 GHz, hidden ones too | Works |
| Wi-Fi off and on, back on a known network by itself | Works |
| Speed on a 5 GHz channel 80 MHz wide | About 140 to 200 Mbit/s down and 160 to 170 up |
| Bluetooth keyboards, Low Energy and Classic | Work |
| Sound over Bluetooth headphones | Works with AirPods, see [below](#known-limits). Others may not work yet |
| Bluetooth mice and files | May not work yet |
| The microphone of a Bluetooth headset | May not work yet |
| Networks with a user name (WPA Enterprise) | May not work yet |
| Sleep and wake, with a kernel that can sleep | Works. Wi-Fi goes off in sleep and joins its network again by itself |
| Waking the Pi with a Bluetooth keyboard or mouse | May not work yet, see [below](#known-limits) |

## Known limits

- **5 GHz can be slow after a stay on 2.4 GHz** while Bluetooth is on: downloads about 40 instead of 150 Mbit/s, uploads about 60 instead of 160. This is a fault of the chip's firmware and happens under Linux too. Restarting the chip cures it. The driver can do that by itself; see [Slow 5 GHz after 2.4 GHz](#slow-5-ghz-after-24-ghz).
- **The first half minute on 5 GHz is slower.** Some 20 seconds after joining, macOS looks for a better access point, and transfers slow down for some seconds.
- **No AirDrop.** The chip's firmware lacks the protocol (AWDL) that it needs. Sidecar, Continuity Camera and unlocking with an Apple Watch need it too.
- **No Internet Sharing over Wi-Fi, and no monitor mode.** The driver has one network interface, and sharing over Wi-Fi needs a second one. The switch in System Settings may show On all the same; no network appears then. The address server and the router announcements that macOS starts for it do not reach the Wi-Fi network you have joined: the driver drops them.
- **Channels 12 and 13 may be missing.** The chip goes by the rules that its files name. The driver takes the country that macOS finds out from the networks around; until then, or if that is wrong, name yours with `cywcountry`.
- **2.4 GHz is slower while Bluetooth is on.** The chip then takes only 2 frames at a time from the access point instead of 32. Downloads get about a quarter slower, and more with some access points. The chip's firmware does this under Linux too, and lifts it at times for some ten minutes.
- **2.4 GHz can be disturbed by the board's other connections.** An NVMe drive at PCIe generation 2 or 3 can stop the chip from sending on 2.4 GHz, and generation 3 on 5 GHz as well. If Wi-Fi does not work beside such a drive, use generation 1. An HDMI signal of 3840x2160 at 60 Hz can disturb 2.4 GHz too.
- **AirPods can stay silent after they connect**, although macOS shows them as connected and as the output. macOS sometimes loses the change to the headphones when they connect for the first time after a start. Disconnect them in the Bluetooth menu and connect them again.
- **Waking with a Bluetooth keyboard or mouse** needs BroadcomBCM2712UART 1.0.0d5 or newer and a kernel that asks the drivers in sleep (`bcm2712-wake-check`). Without them Bluetooth is off in sleep, and its devices connect again after the wake. The key that wakes the Pi is not typed, nor is what follows within the first moment.
- **System Information names another Bluetooth chip.** `bluetoothd` does not know this one, so the driver gives it the number of a similar chip.
- **A few kinds of network may not work yet:** WPA2 networks that require protected management frames, or that offer only the newer method with SHA-256; and changing between two access points of one network by their signal.
- **Made for macOS 26.5 (25F71), 26.7.5 (25G450) and 27.3.1 (26C91).** One build serves all three. On 27.3.1 Wi-Fi works; Bluetooth devices and sound, and changing between two access points of one network, may not work yet there. The drivers use the inner layout of Apple's classes, which another version may change.

## The chip's files

They have their own licence and are not included. Raspberry Pi offers them, and Raspberry Pi OS has them in `/lib/firmware/brcm`:

| File | For |
|---|---|
| `brcmfmac43455-sdio.bin` | Wi-Fi: firmware, version 7.45.265 |
| `brcmfmac43455-sdio.clm_blob` | Wi-Fi: radio rules |
| `brcmfmac43455-sdio.txt` | Wi-Fi: board settings |
| `BCM4345C0.hcd` | Bluetooth: the patch file |

On a Mac, these lines in Terminal fetch Raspberry Pi's two packages and take the four files out of them, into the folder that you are in:

```sh
pool=https://archive.raspberrypi.com/debian/pool/main
curl -fO $pool/f/firmware-nonfree/firmware-brcm80211_20260519-1~bpo13+1+rpt4_all.deb
curl -fO $pool/b/bluez-firmware/bluez-firmware_1.2-13+rpt3_all.deb

tar -xf firmware-brcm80211_*.deb data.tar.xz
tar -xOf data.tar.xz ./usr/lib/firmware/cypress/cyfmac43455-sdio-standard.bin > brcmfmac43455-sdio.bin
tar -xOf data.tar.xz ./usr/lib/firmware/cypress/cyfmac43455-sdio.clm_blob > brcmfmac43455-sdio.clm_blob
tar -xOf data.tar.xz ./usr/lib/firmware/brcm/brcmfmac43455-sdio.txt > brcmfmac43455-sdio.txt

tar -xf bluez-firmware_*.deb data.tar.gz
tar -xOf data.tar.gz ./usr/lib/firmware/brcm/BCM4345C0.hcd > BCM4345C0.hcd
```

On a Raspberry Pi with Raspberry Pi OS, copy them with `cp -L`, as some are links there.

With [planckBoot](https://github.com/pitayaOS/planckBoot) the four files go into the root folder of the partition `FIRMWARE`. Without the three for Wi-Fi macOS starts without Wi-Fi, without the patch file it starts without Bluetooth.

## Device tree

`Tools/cyw43455.dtsi` and `Tools/bluetooth.dtsi` are the two nodes; both go under `arm-io`. They need the nodes of `BroadcomBCM2712GPIO.kext` and, for Bluetooth, `BroadcomBCM2712UART.kext`: `gpio.dtsi` and `uarta.dtsi` in the folder `DeviceTree` of [BroadcomBCM2712](https://github.com/pitayaOS/BroadcomBCM2712). Both are in the trees of [DeviceTrees](https://github.com/pitayaOS/DeviceTrees), and planckBoot fills in these values. Another loader has to do so before the kernel starts:

| Node | Property | |
|---|---|---|
| `cyw43455` | `firmware` | Address and size, 8 bytes each, of the three Wi-Fi files in memory, in the order of the table under [The chip's files](#the-chips-files) |
| `cyw43455` | `local-mac-address` | The board's Wi-Fi address, 6 bytes |
| `bluetooth` | `firmware` | Address and size of the patch file |
| `bluetooth` | `local-bd-address` | The board's Bluetooth address, 6 bytes, the lowest first |

The files may lie anywhere in memory that the kernel does not use. The Raspberry Pi's firmware has both addresses in its own device tree, in the same order of bytes: `local-mac-address` in the node of the alias `wifi0`, `local-bd-address` in that of the alias `bluetooth`. Without its node a driver is not started.

Leave out `chip-model` on a real board: with it a simulated chip answers.

## Boot arguments

None is needed.

| Argument | |
|---|---|
| `cywcountry=US` | The country whose radio rules apply, as two letters, in place of the one that macOS finds out |
| `cywpmf=1` | Experimental. Protects a WPA2 Personal network's management frames (802.11w) also where the access point only offers it. Without this they are protected where the access point requires it, where it offers it and has only the newer method (SHA-256), and with WPA3 |
| `cywddr=0` | Data on one edge of the SDIO clock only, at 3.3 V: about 130 Mbit/s each way. Usually it goes on both edges at 1.8 V, and if that fails, the driver goes back by itself |
| `cywdma=0` | Large transfers by hand instead of by DMA |
| `cywways=N` | How frames cross the bus, a sum: 1 by DMA, 2 the processor sleeps while a bundle moves, 4 several frames in one bundle, 8 it sleeps for single frames too. Usual: 15, which costs much less processor time than 1. `sudo sysctl debug.cyw43455_ways=N` changes it at once. The log says which way is taken, and when a value is refused |
| `cywwmm=1` | Experimental. Voice, video and background traffic go out in Wi-Fi's own classes. Usually all packets are in the same one. Voice beside an upload typically comes 3 ms sooner. `sudo sysctl debug.cyw43455_wmm=1` or `=0` changes it at once |
| `cywbt=0` | Bluetooth stays off: neither driver gives the chip's Bluetooth half power, and macOS has no Bluetooth |
| `cywbtid=102` | Experimental. Tells macOS another Bluetooth chip id, with which it uses wide-band voice (mSBC, 16 kHz) in calls. macOS then leaves the coding to the chip, and this one may not be able to. If voice is silent or only noise, leave it out |
| `cywbtwake=0` | Bluetooth keyboards and mice do not wake the Pi from sleep; the Bluetooth half is switched off for it |
| `cywbtfast=0` | Bluetooth's patch file goes to the chip at 115,200 instead of 3,000,000 baud, as it does after any failure |
| `cywtest=nosae` | WPA3 is not offered |
| `cywlog=sets`, `cywlog=all` | More log lines: the settings only, or everything. `all` makes Wi-Fi very slow |

The others are for tests; they are explained where the sources read them.

## Slow 5 GHz after 2.4 GHz

The service `AppleBCMWLANBusInterfaceSDIO` in the I/O Registry has these properties. Root and the user at the screen may set the first two. `Tools/WiFiSwitch/wifiswitch.c` is an example.

| Property | |
|---|---|
| `RestartAfter2GHz` | Set to true: the driver restarts the chip by itself after a change from 2.4 to 5 GHz that may be slow. Off after each start of macOS |
| `RestartNow` | Set to true: restarts the chip once |
| `MayBeSlowAfter2GHz` | True if the connection may be slow for this reason |
| `RestartsAfter2GHz`, `RestartsNotBack` | How many restarts there were, and after how many macOS was not on the same network within a minute |
| `Band` | 0 (no network), 2 or 5 |

A restart takes Wi-Fi away for about 10 seconds. macOS then joins again by itself, now and then another network that it knows.

## Building

The kernel collection needs `BroadcomBCM2712GPIO.kext`, which switches the chip's power and its lines, and for Bluetooth `BroadcomBCM2712UART.kext`; [BroadcomBCM2712](https://github.com/pitayaOS/BroadcomBCM2712) builds both. Of Apple's it needs `com.apple.driver.AppleBCMWLANCore` and `com.apple.iokit.IO80211Family`.

`PI_LOG_MAX=1` among the preprocessor definitions leaves out the log lines for developers.

`Tools/kc.sh`, `Tools/check-classes.py`, `Tools/apple-header.py` and the last step of each build use helpers from a folder `Shared` beside this one, which is not part of this repository. Without it the drivers and the unit tests build all the same, with a warning in place of that step. It refuses instructions that the Pi's Cortex-A76 does not have.

The Bluetooth driver is built with Apple's two headers in `Apple/IOSerialFamily`. Whoever passes on that kext has to say so, and that [their source](https://github.com/apple-oss-distributions/IOSerialFamily) is available under the Apple Public Source License 1.1. Its `Info.plist` does.

## Tests

```sh
xcodebuild -scheme Tests -derivedDataPath build/xcode build && build/xcode/Build/Products/Debug/Tests
```

The tests run on any Mac with Apple silicon and macOS 26 or later, without a Pi: the drivers' sources against a strict model of the board and the chip.

## Layout

| Folder | |
|---|---|
| `InfineonCYW43455/` | The Wi-Fi driver |
| `Bluetooth/` | The Bluetooth driver |
| `Apple/IOSerialFamily/` | Two headers of Apple's for the Bluetooth driver |
| `Tests/` | The unit tests and the model of the board |
| `Tools/` | Device tree nodes, and scripts for building and checking |
| [`Documents/Design.md`](Documents/Design.md) | How it works, for those who want to change it |
