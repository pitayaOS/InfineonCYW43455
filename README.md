# InfineonCYW43455

Wi-Fi and Bluetooth for macOS 26.5 on the Raspberry Pi 5, with the board's own radio chip, the CYW43455 (also sold as BCM43455). Two kernel extensions in C++, built with Xcode.

macOS does the work it does on any Mac: the Wi-Fi menu, the settings, the password dialog, the keychain and the Bluetooth menu are Apple's. The extensions only connect Apple's unchanged software to this chip:

- **InfineonCYW43455.kext** is the SDIO bus that Apple's Wi-Fi driver, AppleBCMWLANCore, looks for.
- **InfineonCYW43455Bluetooth.kext** is the serial port through which macOS's `bluetoothd` talks to the chip's Bluetooth half.

They are not for ordinary Macs. They need an XNU kernel that runs on the Raspberry Pi 5, and they are loaded as part of its kernel collection.

## What works

Large parts of the way to the chip are new in this version: its start, the loading of the firmware, and the frames. It was tried on one Pi 5, in one start with `cywddr=1` and one without, on a 5 GHz channel 80 MHz wide. It joined by itself, was with `cywddr=1` at least as fast as the version before it on the same night, all of 320 uploads and downloads in a row carried data, and Wi-Fi came back each of the five times that it was switched off and on. 2.4 GHz and Bluetooth devices were not tried again with it: what the table and the limits below say of them, and the 3 hours, are from the version before.

| | State |
|---|---|
| Open, WPA2 and WPA3 Personal networks on 2.4 and 5 GHz | Works on a Pi 5 |
| Hidden networks | Work on both bands |
| Wi-Fi off and on, back on a known network by itself | Works on a Pi 5 |
| Speed on a 5 GHz channel 80 MHz wide | About 130 Mbit/s each way; with `cywddr=1` 150 to 200 down and 160 to 170 up, by day and place |
| Holding a connection on 5 GHz | 3 hours of uploads and downloads in turns on one Pi 5 with `cywddr=1`: 962 runs of 5 seconds, none without data. A trial over days is still to come |
| Bluetooth keyboards, Low Energy and Classic | Work on a Pi 5, with a test keyboard |
| Bluetooth mice, headphones and files | Work in QEMU with simulated devices; not yet tried with real ones. A headset's microphone has not been shown to work, not in QEMU either |
| Sleep and wake | The drivers' part works in QEMU; the Pi's kernel cannot sleep yet |

Networks with a user name (WPA Enterprise): the drivers' part is written and passes the unit tests with a simulated login. It has not been tried with a real network.

## Known limits

- **2.4 GHz fails for a part of the time, mostly while Bluetooth is on.** The chip then hears nothing from the access point, and nothing that it sends arrives, for 10 to 95 seconds. Afterwards it goes on by itself, or macOS restarts it. On one Pi 5 close to the access point this happened 11 and 12 times in two runs of 35 minutes, 14 and 21 % of the time. In one run without Bluetooth it happened twice. An earlier build had it too. The cause is not known yet. **Use 5 GHz where you can**: there it was not seen.
- **5 GHz can be slow after a stay on 2.4 GHz** while Bluetooth is on: downloads about 40 instead of 150 Mbit/s, uploads about 60 instead of 160. This is a fault of the chip's firmware and happens under Linux too. Restarting the chip cures it. The driver can do that by itself; see "Workaround for slow 5 GHz" below.
- **The first half minute on 5 GHz is slower.** Some 20 seconds after joining, macOS looks for a better access point, and transfers slow down for some seconds.
- **No AirDrop.** The chip's firmware lacks the protocol (AWDL) that it needs. Sidecar, Continuity Camera and unlocking with an Apple Watch need it too.
- **No Internet Sharing over Wi-Fi, and no monitor mode.** The driver has one network interface, and sharing needs a second one. It refuses both.
- **Channels 12 and 13 may be missing.** The chip goes by the rules that its files name. Outside North America, set your country with `cywcountry`.
- **2.4 GHz is slower while Bluetooth is on.** The chip then takes only 2 frames at a time from the access point instead of 32. Downloads fell from about 45 to 18 Mbit/s. Under Linux the same firmware did the same: from about 43 to 18 Mbit/s as soon as Bluetooth searched.
- **2.4 GHz can be disturbed by the board's other connections.** On one of two boards an NVMe drive at PCIe generation 2 or 3 stopped sending on 2.4 GHz, and generation 3 also on 5 GHz; at generation 1 both bands worked. An HDMI signal of 3840x2160 at 60 Hz did the same to 2.4 GHz under Linux.
- **System Information names another Bluetooth chip.** `bluetoothd` does not know this one, so the driver gives it the number of a similar chip.
- **Made for macOS 26.5 (25F71).** The drivers use the inner layout of Apple's classes, which another version may change.

## Not yet tried on a Pi

These parts are new or rarely needed. They pass the unit tests or work in QEMU with a simulated chip, no more:

- WPA2 networks that require protected management frames, or that have only the newer method with SHA-256
- Asking the chip again after an answer was lost on the wire
- `cywcountry=macos`, `cywpmf=1`, `cywbtfast=1` and `cywbtid=102`
- WPA Enterprise, and changing between two access points of one network by their signal

## What you need

- A Raspberry Pi 5 with [an XNU kernel for it](https://github.com/pitayaOS/xnu), a loader that passes a device tree and files to the kernel, and [that device tree](https://github.com/pitayaOS/DeviceTrees). The two nodes of these drivers are in it, and in `Tools` with notes. The loader is not public yet, and without it only the unit tests can be run.
- `BroadcomBCM2712GPIO.kext`, which switches the chip's power and its lines, and for Bluetooth `BroadcomBCM2712UART.kext`. Both are in [BroadcomBCM2712](https://github.com/pitayaOS/BroadcomBCM2712).
- Xcode and Apple's Kernel Debug Kit for macOS 26.5. The project was made and built with Xcode 27.3; whether an older one opens it has not been tried.
- **The chip's own files. They are not included:** they have their own licence. Raspberry Pi OS has them:

| File | For |
|---|---|
| `brcmfmac43455-sdio.bin`, `.clm_blob`, `.txt` in `/lib/firmware/brcm` | Wi-Fi: firmware (tested: version 7.45.265), radio rules, board settings |
| `BCM4345C0.hcd` in the same folder | Bluetooth: the patch file |

## Build

In Xcode, build the schemes `InfineonCYW43455`, `InfineonCYW43455Bluetooth` and, for the unit tests, `Tests`.

**Not public yet:** the repository `Shared`, which belongs beside this one. `Tools/kc.sh`, `Tools/check-classes.py` and `Tools/apple-header.py` need it, and so does the last step of each build. Without it the drivers and the unit tests build all the same, with a warning in place of that step, which refuses instructions that the Pi's Cortex-A76 does not have.

With `Shared`, this makes a kernel collection that has the drivers:

```sh
apple="com.apple.driver.AppleBCMWLANCore com.apple.iokit.IO80211Family"
bash -c "Tools/kc.sh wifi $apple"
RELEASE=1 BLUETOOTH=1 bash -c "Tools/kc.sh both $apple"
```

The first makes `build/kc/wifi.development` with the Wi-Fi driver; the second one adds Bluetooth and leaves out the log lines for developers. The loader starts that file in place of the kernel's own collection.

The scripts ask for the paths they need. Set them in the environment, or once in a file `local.env` beside this one, in lines like `GPIO=~/kexts`:

| Variable | |
|---|---|
| `GPIO`, `UART` | The folders with `BroadcomBCM2712GPIO.kext` and `BroadcomBCM2712UART.kext`. [BroadcomBCM2712](https://github.com/pitayaOS/BroadcomBCM2712) builds both into its `build/xcode/Build/Products/Release` |

## Device tree

`Tools/cyw43455.dtsi` and `Tools/bluetooth.dtsi` are the two nodes; both go under `arm-io`. They need the nodes of `BroadcomBCM2712GPIO.kext` and, for Bluetooth, `BroadcomBCM2712UART.kext`: `gpio.dtsi` and `uarta.dtsi` in the folder `DeviceTree` of [BroadcomBCM2712](https://github.com/pitayaOS/BroadcomBCM2712). The loader adds:

| Node | Property | |
|---|---|---|
| `cyw43455` | `firmware` | Address and size, 8 bytes each, of the three Wi-Fi files in memory, in the order of the table above |
| `cyw43455` | `local-mac-address` | The board's Wi-Fi address, 6 bytes |
| `bluetooth` | `firmware` | Address and size of the patch file |
| `bluetooth` | `local-bd-address` | The board's Bluetooth address, 6 bytes, the lowest first |

Leave out `chip-model` on a real board: with it a simulated chip answers.

## Boot arguments

None is needed.

| Argument | |
|---|---|
| `cywcountry=US` | The country whose radio rules apply, as two letters. Set yours: otherwise the chip uses its own default. `cywcountry=macos`: the country that macOS finds out by itself; experimental, not yet tried on a Pi |
| `cywpmf=1` | Experimental. Protects a WPA2 Personal network's management frames (802.11w) also where the access point only offers it. Without this they are protected where the access point requires it, where it offers it and has only the newer method (SHA-256), and with WPA3 |
| `cywddr=1` | Data on both edges of the SDIO clock, at 1.8 V, as Linux does it. Faster. If it fails, the driver goes back by itself |
| `cywdma=0` | Large transfers by hand instead of by DMA |
| `cywways=N` | How frames cross the bus, a sum: 1 by DMA, 2 the processor sleeps while a bundle moves, 4 several frames in one bundle, 8 it sleeps for single frames too. Usual: 1. The others are experimental: 7 and 9 cost much less processor time, but with 15 a connection once stopped receiving until Wi-Fi was switched off and on. `sudo sysctl debug.cyw43455_ways=N` changes it at once. The log says which way is taken, and when a value is refused |
| `cywwmm=1` | Experimental. Voice, video and background traffic go out in Wi-Fi's own classes. Usually all packets are in the same one. On one Pi, voice beside an upload typically came 3 ms sooner, and no sooner in the worst cases. `sudo sysctl debug.cyw43455_wmm=1` or `=0` changes it at once |
| `cywbt=0` | Bluetooth stays off: neither driver gives the chip's Bluetooth half power, and macOS has no Bluetooth |
| `cywbtid=102` | Experimental. Tells macOS another Bluetooth chip id, with which it uses wide-band voice (mSBC, 16 kHz) in calls. macOS then leaves the coding to the chip, and whether this one can do it is not known. If voice is silent or only noise, leave it out |
| `cywbtfast=1` | Experimental. Bluetooth's patch file goes to the chip at 3,000,000 instead of 115,200 baud. After any failure the slow way is taken until the next start |
| `cywtest=nosae` | WPA3 is not offered |
| `cywlog=sets`, `cywlog=all` | More log lines: the settings only, or everything. `all` makes Wi-Fi very slow |

The others are for tests; they are explained where the sources read them.

## Workaround for slow 5 GHz

The service `AppleBCMWLANBusInterfaceSDIO` in the I/O Registry has these properties. Root and the user at the screen may set the first two. `Tools/WiFiSwitch/wifiswitch.c` is an example.

| Property | |
|---|---|
| `RestartAfter2GHz` | Set to true: the driver restarts the chip by itself after a change from 2.4 to 5 GHz that may be slow. Off after each start of macOS |
| `RestartNow` | Set to true: restarts the chip once |
| `MayBeSlowAfter2GHz` | True if the connection may be slow for this reason |
| `RestartsAfter2GHz`, `RestartsNotBack` | How many restarts there were, and after how many macOS was not on the same network within a minute |
| `Band` | 0 (no network), 2 or 5 |

A restart takes Wi-Fi away for about 10 seconds. macOS then joins again by itself, now and then another network that it knows.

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
| `Documents/Design.md` | How it works, for those who want to change it |

## Licence

Apache License 2.0, see `LICENSE`. The folder `Apple/IOSerialFamily` is Apple's, under the Apple Public Source License 1.1. The Bluetooth driver is built with the two headers in it; whoever passes on that kext has to say so, and that [their source](https://github.com/apple-oss-distributions/IOSerialFamily) is available under that licence. Its `Info.plist` does. `CREDITS.md` names the sources that the drivers follow, with their notices. The chip's firmware files and Apple's binaries never belong in this repository.
