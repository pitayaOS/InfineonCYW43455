# How the drivers work

For those who want to change them. The numbers and the behaviour of Apple's software are those of macOS 26.5 (25F71), read from the Kernel Debug Kit's binaries. The classes that the drivers build on have the same methods and sizes in macOS 26.7.5 (25G450) and 27.3.1 (26C91).

## Wi-Fi: the parts

Apple's AppleBCMWLANCore still has a personality for an SDIO bus, but macOS no longer has that bus. `AppleBCMWLANBusInterfaceSDIO` is a class of that name, and the unchanged core attaches to it.

| Part | Work |
|---|---|
| `AppleBCMWLANBusInterfaceSDIO` | The kernel's side: the core's queues, buffers, work loop, timer, properties, power |
| `Skywalk` | The packet queues between macOS and the bus |
| `FirmwareStore` | Gives the core the firmware files |
| `Exchange` | Everything between the core's queues and the chip: order of commands, answers and events |
| `Commands` | Changes commands and answers between the core's form and this firmware's |
| `Supplicant`, `Handshake`, `SAE`, `Curve`, `Crypto` | The WPA2 handshake, also after a login of macOS's (WPA Enterprise), and WPA3's password exchange |
| `SDIOPort`, `WiFiChip`, `Sdpcm`, `FirmwareStart`, `FirmwareReport`, `Settings`, `ChipStart`, `Backplane`, `CoreReset`, `CoreTable`, `SDIOCard`, `SDHost`, `SDBus`, `Pins` | The real chip, from frames down to registers and power |
| `ModelPort`, `ChipModel`, `ModelNetwork`, `ModelAuthenticator` | A simulated chip with networks, for tests and QEMU |

All but the first three are plain C++ without IOKit, so the tests run them on any Mac.

## Rules that must hold

- **Only the work queue's thread calls the core.** Interrupts and timers signal, no more. On another thread the core sends its commands synchronously and then sleeps, waiting for an answer that only the sleeping thread could bring.
- **Nothing on that thread waits for a packet or a buffer.** Sending and receiving share one pool, and only this thread gives sent packets back to it. A frame that finds none is lost, as in the air, and counted.
- **A command is in one queue only.** The core links commands by a field of their own. Commits are reported before completions, and `halt()` drops everything the bus holds.
- **One command at a time.** After each completed one the bus must ask the core for the next.
- **A frame to the chip has at most 1518 bytes of a command.** The chip answers up to 1556 and never answered 1880. The header still names the whole length, so long answers are possible.
- **WL_ON goes low before the SDIO host is reset**, at every start. DDR50 changes the lines' voltage, and the driver goes back to 3.3 V only with the chip off.

## The command path

Commands come as `AppleBCMWLANTxBuffer` objects in BCDC framing. The core puts them into the base class's queues and calls `requestIOTx`; the bus takes them with `dequeueTxIOs`, reports them with `reportCommittedTxCommands` and `reportCompletedTxIOs`, and gives answers and events back with `enqueueRxIOs`.

The core gives two lengths, room for the answer and its own data; this firmware reads one. `commands::fromApple` makes the larger, `commands::toApple` cuts the answer again.

If a command has no answer for 1.1 s, the core asks the bus whether it is still working on it (`workPendingForEpoch`). Without a yes it starts the chip anew. The bus says yes for 4.4 s at most.

## Errors on the wire

A frame that the wire has spoilt is dropped, and what is behind it is read. Up to 7 such errors in a row are lived with; the 8th gives the chip up. The chip gives each answer once, so a question whose answer may have been in the lost frame is asked again after 0.3 s, with the same number. An order of the core's is not, since it may have been followed: if its answer is lost, the chip is given up after 5 s and started anew.

## Commands that this firmware refuses

"Unsupported" (-23) never makes the core restart the chip, but some callers end their work at it. Almost every other error does restart it. So `commands::statusForApple` turns nearly all refusals into -23, and these are treated separately:

| Command | If refused, the core | The bus |
|---|---|---|
| `mpc`, `autocountry_default`, `country`, `scan_force_active`, 38 (radio), 47 (regulatory) | ends its start | reports success |
| `passive_on_restricted`, unless `cywcountry` is set | does not name macOS's country | reports success |
| `scan_unassoc_time`, 45 with an empty key | gives up the join | reports success |
| `txcapload`, `txcapload_status`, `txcapver`, `ccode_pr_2g` | ends its start | answers itself: there is no such table for this chip, whose limits are in its CLM file |
| `sup_wpa` and its settings | cannot join WPA2 | answers itself: the bus does the handshake |
| `wsec_info` of type 263 | does not join once WPA3 is offered | reports success |
| 20, 22, 26, 134, 165, `wpaie` | gives up the join | passes the refusal on: without them the join would be another one than asked for |

Three commands are refused by the bus itself. `interface_create`, and at a firmware of an older interface version like this one `bsscfg:ssid`, make a second interface (Internet Sharing), which the bus cannot carry. The core does not ask for it unless the device tree's node has `wlan.tethering.enabled`; leave that out. macOS then puts the one interface into the bridge of Internet Sharing, with an address server and router announcements behind it. So the bus drops every frame whose source address is not the chip's (`frames out under another address`); IP and ARP frames of a bridge that translates addresses for this interface (`MACNAT` among the member's flags in `ifconfig`) have the chip's address already. Command 108 switches monitor mode on, and the bus would give raw frames of the air to macOS as Ethernet.

The core also wants beacon counters in a form that only newer firmware has (`ecounters`). The bus reads the chip's `counters` every 2 s and gives them to the core as such records. Without them the core restarts the chip after a minute.

`sta_info` without an address must be answered with zeros and success, or macOS shows a transmit rate of 0.

## How the firmware reaches the core

The loader puts the files into memory and their places into the node's property `firmware`. `FirmwareStore` offers them as an `IOImageLoaderDatastore` and an `IOImageLoaderHashstore`, both with the `consumer-id` of the core. `getFilesDB` names them. Then the kext does what Apple's loader does in user space: `prepareImageLoad`, copy the files into the buffers, `completeImageLoad`. The core calls the bus's `loadChipImage`, which sends the firmware over SDIO.

In a datastore, an index has the type `'data'`, in a hash store `'hash'`. Images are found by the SHA-256 of their name and stored compressed.

## A join

1. The core sends its join as command 26 with a list of access points. This firmware does not read that list, so `Supplicant` picks one, and after a failed join the next.
2. The events must reach macOS in this order: SET_SSID, the link, then "connect complete". The core sends the last one only when SET_SSID has set the join's status, and macOS's join logic takes it only once it has the link. `commands::EventOrder` holds a link back until SET_SSID. Events never come in the same pass as the join command's answer.
3. For WPA2 the bus takes the key that the core gives the chip, does the 4-way handshake, gives the chip the keys and reports `WLC_E_PSK_SUP`, as a firmware with its own supplicant would. Message 2 must carry the security element that the chip really sent, so the bus asks for `assoc_req_ies` first: access points end the link if the two differ.
4. WL_PRIMARY_KEY belongs on the group key, not on the pairwise one. A pairwise key is never given twice.

**WPA2 and protected management frames.** `Supplicant` reads the access point's security element. If it requires the protection, or offers it and has only the method with SHA-256 (6), our element says so (26 bytes, capabilities 0xc0), and the chip is told `mfp` 2. For method 6 it is told `wpa_auth` 0x8000 in any case. If the protection is only offered, the join is a plain one, 22 bytes and no `mfp`, unless `cywpmf=1` is set: then with capabilities 0x80 and `mfp` 1. macOS sends `mfp` before every join and the bus makes it 0, so ours follows each time.

**The key for all** goes to the chip once, with the number of the last frame sent with it. With a wrong number the chip takes all broadcasts for old ones. A login that is renewed in the same link brings the same key again; the chip does not get it a second time.

## The country

The core gives the chip its own country back at its first start (`autocountry_default`, which becomes `country`), and after each later start the bus sets it again before "up". The country that macOS finds out reaches the bus only if `cap` has the word `cdef`, which the bus adds unless `cywcountry` names two letters or `chip`. The core then sends `passive_on_restricted`, `country_default`, which the bus answers, and command 84 with the letters, which becomes `country`. While a network is joined the letters wait until it is left, and go out before the next search or join, or at the chip's next start.

## WPA3

The firmware protects management frames itself, but leaves the password exchange (SAE) to the host: it says `sae_ext`. The core offers WPA3 only if the chip says `sae`, so the bus adds that word to `cap`.

- Event 187 asks for the exchange. Its flags are 0 on the real chip, not 1. Whatever stands behind the network's name is old memory and must not be used.
- Before a new exchange `auth` must be 3.
- Frames go out with the iovar `mgmt_frame` and come in as event 188; 189 says whether one was acknowledged. The result goes to the chip with `auth_status`, flags 4 or 3, with a PMKID that is filled in.
- Only group 19 is offered. Hash-to-element is used where the network takes nothing else.
- Events above 127 need `event_msgs_ext`, always written as a whole mask.

The curve's arithmetic does not branch on the password. AES uses tables, so its timing may depend on the handshake's keys. All of it relies on the kernel's `read_random`.

## Searches

- The core allows its searches on prohibited channels (flag 4) and stays only 20 ms on a channel. The bus takes the flag out. While no network is joined it makes the stay 110 ms if a 5 GHz channel is among them, as a beacon comes only every 102 ms.
- Channel numbers become chanspecs.
- An access point with a MediaTek mt76 card may never pass on questions for a hidden name to hostapd.

## Speed

Frames of 512 bytes or more go by DMA unless `cywdma=0` is set, everything else word by word. DMA is not coherent on this board, so the buffers are flushed by hand. The interrupt is a level; a timer looks every 100 ms as a net, and if interrupts do not come, the driver goes back to asking.

While a program beside it copies memory, an upload by DMA reaches about 160 instead of 90 Mbit/s. Otherwise DMA saves little time: the thread waits for the transfer's end, some 36 us for a full frame at that double rate, and that is some 70 % of the processor time that a download costs.

Two ways spare that wait, and both are used as delivered (`cywways`). The chip can send several frames as one bundle, up to 15: first a frame that says how long each one is, then all of them in one transfer. `Sdpcm` takes them apart. And the thread can sleep during a transfer until the host's interrupt tells of its end. On 5 GHz, 80 MHz wide, and with the processor time of the whole kernel:

| `cywways` | Download, Mbit/s | Kernel | Upload, Mbit/s | Kernel |
|---|---|---|---|---|
| 1, by DMA alone | 197 | 71 % | 171 | 79 % |
| 5, bundles | 192 | 60 % | 170 | 70 % |
| 7, bundles, asleep meanwhile | 193 | 12 % | 169 | 70 % |
| 9, asleep for each transfer | 200 | 32 % | 169 | 35 % |

The first download after a join is slower. Speeds differ by a fifth from place to place and hour to hour: compare the ways in turns.

The usual way is 15, which is 7 and 9 together. If ordinary traffic from the access point stops while other classes and commands go on, look at the access point first: when a block-ack session is renewed it has to say with which number its frames go on. Some client cards that serve as access points say a wrong one, and the chip then takes everything for old until the next join.

`ioreg -rlw0 -c AppleBCMWLANBusInterfaceSDIO | grep Counters` shows what the bus did. Never measure with `cywlog=all`: it writes a line for each packet.

## The slow 5 GHz and the restart

After a stay on 2.4 GHz with Bluetooth on, the chip grants access points a receive window of 2 frames in place of 32, also on the next network on 5 GHz. The same happens under Linux and with the newer firmware 7.45.317. A new join does not clear it, nor does loading the firmware again. Only taking the chip's power away does.

`FreshStart` decides when the workaround acts: macOS ordered a join on 5 GHz, the chip had been on 2.4 GHz for 5 s or more since its start, and Bluetooth had been on. It restarts the chip 3 s after the link, not before: macOS does not repeat a join that a restart has interrupted. It waits while sound plays over Bluetooth or much data flows, and switches itself off after two restarts in a row that did not lead back to the same network.

## Bluetooth

`InfineonCYW43455Bluetooth` publishes `/dev/cu.BLTH`, which `bluetoothd` opens at 3,000,000 baud. It never sees the chip before it is ready.

**The node must have `transport-encoding` 3.** With 1, macOS's `BlueTool` looks the board up in a list, does not find it, and `bluetoothd` tries again without end. The node's name must be `bluetooth`.

**The start** (`BluetoothStart`): the patch file is checked first and may only write to RAM. BT_ON low, 300 ms; BT_ON high with RTS held off, 500 ms; Reset at 115200 baud; the patches; Reset; 3,000,000 baud (0xFC18); the address (0xFC01); no sleep of its own (0xFC27), as the Pi has no wake lines; voice over this line (0xFC1C); Reset, then everything is read back.

**The gate** (`BluetoothGate`) stands between the chip and `bluetoothd`, which ends itself at anything unexpected:

- Only whole packets pass. Noise and Broadcom's diagnostic packets are dropped.
- Every fault of the chip or the line becomes one Hardware Error. `bluetoothd` then closes the port, the chip is started anew, and whoever opens the port waits for it.
- The chip id in the answer to 0xFC79 becomes 63, or 102 with `cywbtid=102`. With 102 macOS chooses wide-band voice, orders it with 0xFC7E, and then sends plain samples of 16 kHz: the coding (mSBC) is left to the chip. The real one, 107, is not known to `bluetoothd`.
- `bluetoothd` wants these bits in the list of supported commands (octet.bit): 5.6, 5.7, 10.5, 10.6, 14.3 to 14.7, 17.6, 18.3, 22.2, 24.6, 25.0 to 25.2, 26.6, 28.3. This chip lacks 14.4, and the gate adds it.
- 0xFC37, 0xFC39 and 0xFC3B are refused here. They are for adapters that play a USB keyboard before macOS runs.
- Lost bytes (an overrun of the UART) are looked for each time bytes are fetched, before the gate gets them. Framing errors and breaks are only counted: a new start of the chip would disconnect every device for the sake of one byte.
- A flush by macOS leaves a Hardware Error that it has not read, as that comes only once.
- Bytes that can never leave do not count as waiting (`BluetoothSending`), or macOS would wait for ever when it closes the port of a dead chip.

**No wait for ever.** The UART gives no event while the chip holds back the last bytes in its FIFO, so the driver's thread tells macOS that nothing waits before it sleeps; otherwise a close of the port could hang. Apple's receiving thread waits for one state bit when its queue is full, and that bit can get lost: `watchState` returns after 100 ms in this case, and the thread looks again.

**BT_ON has one owner.** If the device tree has the Bluetooth node, the Wi-Fi driver leaves that line alone.

## Sleep

The Wi-Fi half loses its power, and with it firmware, connection and settings. On the way down the driver switches it off; on the way up it starts it from nothing, as after any other loss.

**The Bluetooth half stays on and wakes the computer** (`BluetoothWake`). Before a sleep `bluetoothd` sends each keyboard and mouse HID's "suspend", keeps their links, narrows the chip's event masks and then says nothing more. The driver has the UART stop its interrupts (`bcm2712-uart-quiet`) and hooks into the kernel's `bcm2712-wake-check`, which is called every 30 ms while everything else stands still. Each time it fetches what has come (`bcm2712-uart-look`), at most 64 bytes. A full FIFO holds the chip off by RTS, so nothing is lost. All of it is kept, up to 32 KB, and goes to `bluetoothd` after the wake, in its order. `bluetoothd` opens its keyboards anew after a wake and drops what was typed until then: so the key that wakes the computer does nothing else.

| What comes | The kernel is told |
|---|---|
| A report of a keyboard or mouse, unless it is all zeros (a key let go) or one byte of Low Energy's (a battery) | 1, a person |
| A classic keyboard or mouse asks to connect; a known one of Low Energy is connected again | 1. But 2 for a classic one whose link was lost in the air within the last minute: it comes back with nobody at it |
| A keyboard's Low Energy link ends; an unknown Low Energy device that macOS wanted is connected; the chip has crashed, or bytes were lost; the store is full | 2: macOS has to see to it, with the screen dark |
| Anything else, such as a headset or a phone that comes or goes | 0 |
| Advertising | 0, and it is thrown away |

A link counts as a keyboard's or mouse's if HID's channels were opened on it, if HID's service was read from it, if the device named that class when it connected, if it was one before, or if macOS sent it "suspend" or "exit suspend". A movement of the mouse wakes as a click does: the reports cannot be told apart without the device's own description of them.

If the kernel has no wake check, the UART's kext lacks the two calls, Bluetooth is off, the line does not come to rest within 200 ms, or `cywbtwake=0` is set, this half is switched off as well. The same start from nothing follows a hibernation (`IOHibernateState` is 2).

The order matters: Apple's core first, then the bus, then the drivers of the UART and the pins. IOKit does not keep it by itself, since `joinPMtree()` hangs all drivers side by side below the power root. So the bus overrides `joinPMtree()` and adds the core as its power child. The core asks `isSystemHibernating()`; the answer is always yes for a sleep, so that it does not leave the chip on guard.

## Tests

- The model of the board and of the chip's registers (`Tests/Board`, `Tests/Chip`) shares no constant with the drivers. Keep it so, or it repeats their mistakes. `ChipModel`, the simulated firmware, uses the drivers' command numbers and ciphers; the tests check those against recorded bytes, the standards' examples and CommonCrypto.
- The board's own files are loaded only if `CYW43455_FILES` names their folder. Otherwise that test says "skipped" and does not count as passed.
- The model refuses what the real firmware refuses. `cywrefuse=-` makes it refuse every setting, to find those that the core cannot do without.
- `cywtest=searches` makes a search for a network called `cywtest-<letter>` switch something in the running driver. `commands::radioTest` in Commands.hpp says where each letter is handled.
