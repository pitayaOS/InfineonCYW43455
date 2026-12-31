# InfineonCYW43455

Wi-Fi and Bluetooth for macOS on the Raspberry Pi 5, with the board's own radio chip, the CYW43455 (also sold as BCM43455). Two kernel extensions in C++, built with Xcode.

macOS does the work it does on any Mac: the Wi-Fi menu, the settings, the password dialog, the keychain and the Bluetooth menu are Apple's. The extensions connect Apple's unchanged software to this chip:

- **InfineonCYW43455.kext** is the SDIO bus that Apple's Wi-Fi driver, AppleBCMWLANCore, looks for.
- **InfineonCYW43455Bluetooth.kext** is the serial port through which macOS's `bluetoothd` talks to the chip's Bluetooth half.

They are not for ordinary Macs. They are loaded as part of the kernel collection of an XNU kernel that runs on the Raspberry Pi 5.

## What you need

- a Raspberry Pi 5 with macOS 26.5, 26.7.5 or 27.3.1 and [XNU for the Raspberry Pi 5](https://github.com/pitayaOS/xnu)
- [planckBoot](https://github.com/pitayaOS/planckBoot), which starts it and hands the chip's files to the drivers
- the drivers for the chip's power and its serial line, from [BroadcomBCM2712](https://github.com/pitayaOS/BroadcomBCM2712)
- the chip's firmware files, which Raspberry Pi OS has; see [Using.md](Using.md#the-chips-files)
- a Mac with Xcode 27.3 or newer and Apple's Kernel Debug Kit for macOS 26.5; one build serves all three versions

Neither the chip's firmware nor Apple's binaries are in this repository.

## Building

Build the schemes `InfineonCYW43455` and `InfineonCYW43455Bluetooth`. These lines put both kexts into `build/xcode/Build/Products/Release`:

```sh
xcodebuild -scheme InfineonCYW43455 -configuration Release -derivedDataPath build/xcode build
xcodebuild -scheme InfineonCYW43455Bluetooth -configuration Release -derivedDataPath build/xcode build
```

[Using.md](Using.md) has what works and the known limits, the firmware files, the device tree and the boot arguments. [Documents/Design.md](Documents/Design.md) explains how it works inside.

## Licence

Apache-2.0, see [LICENSE](LICENSE), [NOTICE](NOTICE) and [CREDITS.md](CREDITS.md). The two headers in `Apple/IOSerialFamily` are Apple's, under the Apple Public Source License 1.1. This project is not affiliated with or endorsed by Apple Inc., Raspberry Pi Ltd., Infineon or Broadcom.
