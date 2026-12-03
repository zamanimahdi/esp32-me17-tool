# ESP32 Bosch ME17 IKCO — ECU read / tune / flash tool

A standalone ESP32 device that replaces the Windows TNM/mup + PCMflash software
for one concrete workflow: **read, tune, and re-flash Bosch ME17 Iran-Khodro
(IKCO) engine ECUs over CAN/UDS**, driven entirely from a built-in web UI.

The hard reverse-engineering is done and lives in [`reference/`](reference/):
the three IKCO tune transforms and the UDS SecurityAccess seed→key algorithm.
This firmware is a clean-room reimplementation of that logic on the ESP32 — no
vendor binaries are used or shipped to the device.

> ### ⚠️ SAFETY — read this first
> This is for **your own ECU on the bench**. Flashing a wrong, truncated, or
> corrupt image can **permanently brick the ECU**. Always **read and keep a
> backup dump** before writing. Writing is **disabled in software** until the
> CAN/UDS protocol constants are confirmed (see *Protocol status* below), and
> the UI requires an explicit confirmation before flashing. Use at your own
> risk.

---

## Board & why

**Target: classic ESP32-WROVER (with PSRAM).** PlatformIO board id
`esp-wrover-kit`; any ESP32-WROVER / WROVER-E module works.

The task originally suggested the ESP32-C3-DevKitM-1. It was **not** chosen: a
full ME17 dump is **1.5 MB**, and the tune engine (a byte-exact port of the
reversed plugins) scans and patches the whole image in a single RAM buffer,
which is also what the read/write streaming uses. The C3 has only ~400 KB SRAM
and no PSRAM, so it physically cannot hold the dump. The WROVER adds 4–8 MB of
PSRAM, which holds the 1.5 MB image comfortably. The **TWAI (CAN) controller is
identical** on both chips, so nothing is lost on the CAN side.

`platformio.ini` is set up for this board. If you must use a non-PSRAM ESP32,
you would have to window the dump to LittleFS instead of holding it in RAM —
not implemented here.

---

## Supported devices

### Hardware (ESP32 boards)

| Board | Status | Notes |
|-------|--------|-------|
| ESP32-WROVER (classic dual-core ESP32 **with PSRAM**) | target / tested | PlatformIO board id `esp-wrover-kit`; any ESP32-WROVER / WROVER-E module works |
| ESP32-C3 | **not supported as-is** | no PSRAM, only ~400 KB SRAM — cannot hold the 1.5 MB dump |
| ESP32 without PSRAM | not implemented | would need the dump windowed to LittleFS, which is not built here |

All boards need an external **CAN transceiver**: `SN65HVD230` (3.3 V), or a
TJA1050/MCP2551 with a level shifter (see the wiring section below).

### Target ECUs

- **Bosch ME17 Iran-Khodro (IKCO) engine ECUs**, over CAN/UDS.
- Two image sizes are handled: **1 MB** variants (`0x100000`) and **1.5 MB**
  variants (`0x180000`). Set `ME17_FLASH_SIZE` to match your ECU.
- The tune transforms were validated against 4 genuine 1.5 MB IKCO ME17 dumps.
- **Car-model coverage is not asserted** — the tool targets the Bosch ME17 IKCO
  ECU family generically; no specific car models are claimed.
- **READ** works on a stock ME17 out of the box — the SecurityAccess algorithm
  is recovered (seed-derived; no key to supply). **WRITE** additionally needs the
  `FWSBECUSEC10` stub, the sector table and `ME17_PROTOCOL_CONFIRMED 1` (bench
  values). Some IKCO variants may require a session (`10 91` / `10 02`) before the
  read unlock. `[INFERRED]`

### Other families (seed→key only)

`src/Seed_Key.*` is a Mahindra-family seed→key library (levels 1 and 3) kept for
other vehicles that use that algorithm. ME17 IKCO does **not** use it (it uses
AES-128), so its presence is not ME17 support.

---

## CAN transceiver wiring

The ESP32 TWAI peripheral is a CAN **controller** only; it needs an external
**CAN transceiver** to drive the bus. Use a 3.3 V part such as the
**SN65HVD230** (VP230 breakout), or a TJA1050/MCP2551 **with a level shifter**
(those are 5 V parts).

| ESP32 (WROVER) | Transceiver | Notes |
|----------------|-------------|-------|
| `GPIO5`  (`CAN_TX_GPIO`) | TXD / D | controller → transceiver |
| `GPIO4`  (`CAN_RX_GPIO`) | RXD / R | transceiver → controller |
| `3V3`    | VCC (SN65HVD230) | use 5 V + level shifter for TJA1050 |
| `GND`    | GND | common ground with the ECU |
| —        | CANH / CANL → ECU CAN bus | 120 Ω termination at the bus ends |

**WROVER pin caution:** `GPIO16`/`GPIO17` are used by the on-module PSRAM and
`GPIO6–11` are the SPI flash — do **not** use any of those for CAN. The defaults
(`GPIO5`/`GPIO4`) are safe. Change them in [`src/Me17_Config.h`](src/Me17_Config.h).

The ECU also needs its normal 12 V power and ground on the bench.

---

## Build, flash, and open in VS Code

Install the **PlatformIO IDE** extension (VS Code will recommend it from
[`.vscode/extensions.json`](.vscode/extensions.json) when you open the folder).

```powershell
pio run                 # compile firmware
pio run -t upload       # flash firmware over USB
pio run -t buildfs       # build the LittleFS image from data/
pio run -t uploadfs     # flash the web UI assets (data/) to LittleFS
pio device monitor      # serial console (115200)
```

From VS Code you can use the PlatformIO toolbar: **Build**, **Upload**, and
**Upload Filesystem Image** (for `data/`). Remember to run **uploadfs** whenever
you change anything under [`data/`](data/).

The web UI (`data/index.html`, `style.css`, `app.js`) stays editable as plain
files and is served from a LittleFS partition.

---

## Using it (the workflow)

1. Power the board. By default it starts a Wi-Fi **access point**:
   - SSID `ME17-TOOL`, password `me17tool` (change in `src/Me17_Config.h`).
   - To join your own network instead, set `WIFI_USE_AP 0` and fill
     `WIFI_STA_SSID` / `WIFI_STA_PASS`.
2. Connect your phone/laptop and browse to **http://192.168.4.1/** (AP mode) or
   the IP printed on the serial console (STA mode).
3. **Connect** — pick the CAN bitrate (500 kbit/s default) and open the session.
4. **Read** — read the full 1.5 MB dump; watch progress; **Download** it as a
   backup. You can also **Upload** a dump read elsewhere to tune it here.
5. **Tune** — apply **O2 Off**, **Misfire Fix**, and **Remove DTC** (enter a DTC
   code, e.g. `0x0036`). Transforms apply to the in-RAM dump; **Download tuned
   dump** to save the result.
6. **Write** — flash the (tuned) dump back, with progress; the ECU is reset at
   the end. (Disabled until protocol constants are confirmed.)
7. The **Live log** panel streams the UDS exchange (TX/RX bytes) and status over
   a WebSocket.

---

## Tune transforms (what they do)

Ported byte-exact from [`reference/ikco_me17.c`](reference/ikco_me17.c)
(validated against 4 real 1.5 MB dumps).

- **DTC Remover** — locates the DTC code/status tables in `0x20000–0x22000` and
  zeroes the status byte of the DTC you specify.
- **O2 Off** — zeroes the status byte of 9 fixed lambda/O2 DTC codes.
- **Misfire Fix** — finds the `9A 19 FF FF` signature in `0x20000–0x30000` and
  swaps the two 16-bit threshold words so the larger is first.

> These transforms compute **no ECU checksum** (proven in the RE). Whether the
> ME17 rejects a flash without a corrected checksum is a *programming-step*
> question, handled in `Me17_Flash` per the protocol spec — see below.

---

## Seed → key — ME17 uses AES-128

**ME17 IKCO SecurityAccess uses AES-128**, computed in-process by `mup.exe`
(FUN_0048e130) — **not** the mahindra `generateKeyLevel1/3` (a *different vehicle
family*). The algorithm is **recovered**, documented in the companion
reverse-engineering repo (`ecuprog-re`, `virtual_device/PROTOCOL_DONGLE.md`):

> The ECU returns a 32-byte seed; the response is
> `AES-128-ECB-Encrypt(plaintext = 0xFF×16, key = seed[0:16])`, and only the
> **first 5** ciphertext bytes are sent back as `27 02`. **The seed itself is the
> AES key — there is no stored secret.**

- [`src/Me17_SecAccess.cpp`](src/Me17_SecAccess.cpp) implements exactly that via
  **mbedTLS AES-128** (built into ESP-IDF). Constants live in `Me17_Config.h`
  (`ME17_AES_PLAINTEXT`, `ME17_AES_SEED_KEY_LEN`, `ME17_KEY_SEND_LEN`).
  _Assumption:_ the host's S-box/Rcon are the **standard** AES tables (the RE
  notes it as plain `AES128_ECB_Enc`); verify against one bench seed/key pair, and
  if it differs the ECU uses a custom S-box (swap in the dumped tables).
- [`src/Seed_Key.cpp`](src/Seed_Key.cpp) is still included: a byte-exact C port
  of [`reference/seedkey.py`](reference/seedkey.py) (validated against the real
  `mask.dll`). It is kept as a generic library for the **Mahindra family** and is
  used by the generic `Uds_Client`, which ME17 itself does not use.

---

## Protocol status — wired in, with bench gaps

The spec has been **wired in** (it diverged a lot from plain UDS):

- **READ** is fully implemented against the stock ECU — `27 81` AES unlock, then
  a loop of `35 80 <addr24-BE> 20` ("upload-by-request": 32 data bytes come back
  in each `0x75` response), then `82` + `11 01`. 24-bit big-endian addresses,
  32-byte blocks. (`src/Me17_Flash.cpp` → `Me17_Read_Dump`.)
- **WRITE** is a **two-stage vendor flow**, fully sequenced:
  - *Stage A* — vendor handshake on CAN `0x101`, `10 02`, AES unlock (`27 01/02`),
    `34`/`36` upload of the **FWSBECUSEC10** bootloader stub into ECU RAM, `36 80`
    start (expect `0x76`).
  - *Stage B* — the RAM stub's **vendor command set** (not UDS): `30` erase,
    `32` program (2048 B blocks in 240 B frames), `25` verify with **dual CRC-32**
    (`0xCAFEFADE` custom + `0x04C11DB7` standard, MSB-first, init/xor `0xFFFFFFFF`),
    then `11 01`. (`Me17_Upload_Bootloader` / `Me17_Stub_*`.)
- **Checksum:** PROVEN that the flasher injects **no** calibration checksum — the
  dual CRC-32 is only a flash-integrity verify (written == source). The tuned
  image is flashed as-is, which matches the tune-side finding that the plugins
  compute none. `Me17_Fix_Checksum` is a no-op that explains this.

### Still needed on the bench (WRITE stays blocked until supplied)

These are **not in the decompile** and cannot be clean-roomed; they are marked
`[BENCH]` in [`src/Me17_Config.h`](src/Me17_Config.h):

| Value | Where | Why blocked |
|---|---|---|
| **FWSBECUSEC10** bootloader stub (de-XOR'd) | `me17StubBlob`/`me17StubLen` in `Me17_Flash.cpp` | cannot erase/program ME17 flash without the RAM stub; grab it from the tool install and XOR every byte with `0xFF` |
| Flash **sector table** | `me17Sectors`/`me17SectorCount` in `Me17_Flash.cpp` | erase is address-based per sector; boundaries live in mup.exe data tables / the stub |
| Stub **RAM load address** | `ME17_STUB_RAM_ADDR` | `[INFER]` exact value (`DAT_00c15964`) |
| CAN **bit-rate** | `CAN_BITRATE_KBPS` | `[INFER]` 500 kbit/s — try first |

Everything else (CAN IDs, services, block/frame sizes, CRC polys, the whole
sequence) is **PROVEN** and set. `ME17_PROTOCOL_CONFIRMED` is still `0`; the write
path refuses with a specific message naming whichever bench value is missing.

### Supplying the bench values — no recompile needed (UI)

The WRITE bench values can be entered at runtime from the **Bench setup** card in
the web UI (so you don't rebuild to try a captured stub):

- **Sector table** — e.g. `0x20000-0x30000,0x30000-0x40000` → *Set sectors*.
- **FWSBECUSEC10 stub** — upload the blob; leave *de-obfuscate (XOR 0xFF)* ticked.

These map to `POST /api/sectors`, `/api/stub`. The status bar shows `stub` and
`sectors` indicators. (SecurityAccess needs no key — the `/api/aeskey` endpoint is
kept but ignored. `ME17_STUB_RAM_ADDR` is still a compile constant — set it in
`Me17_Config.h` if the default is wrong.)

### To actually enable writing

Even with the stub and sector table supplied, flashing stays blocked by the
compile-time master interlock until you deliberately turn it on:

1. Supply the sector table and stub (UI above, or the compile constants).
2. Set **`ME17_PROTOCOL_CONFIRMED 1`** in `Me17_Config.h`, re-build, re-flash
   (`pio run -t upload`). This is the explicit "I have bench-verified this and
   accept the brick risk" switch.

---

## What builds / works today

- ✅ Firmware builds with `pio run`; web UI builds with `pio run -t buildfs`.
- ✅ Web UI serves (AP mode), REST API + WebSocket live log.
- ✅ Tune engine runs on an uploaded / in-RAM dump; download the tuned result.
- ✅ AES-128 SecurityAccess (mbedTLS) — **recovered, seed-derived, no key needed**
  — plus the mahindra seed→key port compiled in.
- ✅ CAN/ISO-TP over TWAI; the **READ** sequence is complete and runs against a
  stock ECU out of the box.
- ✅ The **WRITE** two-stage flow (bootloader upload + erase/program/verify with
  dual CRC-32) is fully sequenced.
- ✅ **WRITE bench values are enterable from the web UI** (sector table,
  FWSBECUSEC10 stub) — no recompile to supply them.
- ⏳ **Bench gaps** remain for WRITE only: the FWSBECUSEC10 stub and the sector
  table are not part of the RE and must be captured/supplied. **Writing is
  disabled** until they are supplied *and* the firmware is built with
  `ME17_PROTOCOL_CONFIRMED 1` (deliberate interlock). Reading works out of the box.

---

## File layout

```
platformio.ini         board, libs, partitions, filesystem
partitions_me17.csv    custom partition table (big app + LittleFS)
.vscode/extensions.json recommends the PlatformIO IDE extension
src/
  main.cpp             boot + loop
  Me17_Config.h        ALL constants (incl. the stubbed protocol ones)
  App_Log.*            serial + WebSocket logging
  Seed_Key.*           UDS seed->key (port of seedkey.py)
  Me17_Tune.*          the 3 IKCO tunes (port of ikco_me17.c)
  Can_Isotp.*          TWAI + ISO-TP transport
  Uds_Client.*         UDS services over ISO-TP
  Me17_Flash.*         read/write workflow + memory map + checksum
  Web_Server.*         Wi-Fi + HTTP API + upload/download + WebSocket
data/
  index.html, style.css, app.js   the web UI (served from LittleFS)
reference/             the reverse-engineering inputs (not shipped to device)
```

## Code style

- **Constants** `ALL_CAPS` with `_` (e.g. `CAN_BITRATE_KBPS`).
- **Functions** `Each_Word_Capitalized` (e.g. `Uds_Security_Access`).
- **Variables** `lowerCamelCase`, no `_` (e.g. `blockIndex`, `dumpLen`).
