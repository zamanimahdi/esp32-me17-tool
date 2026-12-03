/* ============================================================================
 * Me17_Config.h -- central configuration + all tunable constants.
 *
 * Every value the firmware might need to tweak lives here as an ALL_CAPS
 * constant. The CAN/UDS protocol constants are now wired in from the recovered
 * spec (reference/FINDINGS_me17_protocol.md + me17_protocol.c/.py). Each still
 * carries its confidence tag:
 *     [PROVEN]  read directly from the mup.exe decompile / real dumps
 *     [INFER]   strongly implied; confirm on the bench
 *     [BENCH]   NOT in the decompile -- must be captured/supplied on the bench
 *
 * Naming conventions:
 *   - Constants : ALL_CAPS with '_'          e.g. CAN_BITRATE_KBPS
 *   - Functions : Each_Word_Capitalized      e.g. Uds_Security_Access
 *   - Variables : lowerCamelCase, no '_'      e.g. blockIndex, dumpLen
 * ==========================================================================*/

#ifndef ME17_CONFIG_H
#define ME17_CONFIG_H

#include <stdint.h>

/* ------------------------------------------------------------------------
 * Wi-Fi -- Access Point mode by default.
 * Connect to the AP and browse to http://192.168.4.1/ . To JOIN an existing
 * network instead, set WIFI_USE_AP to 0 and fill WIFI_STA_SSID / WIFI_STA_PASS.
 * ---------------------------------------------------------------------- */
#define WIFI_USE_AP         1                  /* 1 = AP mode, 0 = STA mode   */
#define WIFI_AP_SSID        "ME17-TOOL"        /* AP network name             */
#define WIFI_AP_PASS        "me17tool"         /* AP password (>= 8 chars) -- DEFAULT, change it before real use */
#define WIFI_AP_CHANNEL     6                  /* AP radio channel            */
#define WIFI_STA_SSID       "your-ssid"
#define WIFI_STA_PASS       "your-pass"
#define WEB_SERVER_PORT     80                 /* HTTP + WebSocket port       */

/* ------------------------------------------------------------------------
 * Web UI access control. Optional HTTP Basic Auth over all REST + static
 * routes (NOT the read-only /ws live-log stream). Disabled by default so the
 * tool works out of the box on an isolated bench network; set WEB_AUTH_ENABLE
 * to 1 and change the credentials before using it on any shared network.
 * The AES key still travels in clear over plain HTTP -- use only on a
 * trusted link. ---------------------------------------------------------- */
#define WEB_AUTH_ENABLE 0                  /* 1 = require HTTP Basic Auth on the API */
#define WEB_AUTH_USER   "me17"             /* Basic-Auth username */
#define WEB_AUTH_PASS   "change-me"        /* Basic-Auth password (change it!) */

/* ------------------------------------------------------------------------
 * CAN / TWAI wiring.
 * The ESP32 TWAI controller needs an EXTERNAL CAN transceiver (SN65HVD230
 * 3.3 V, or TJA1050 with a level shifter). These GPIOs go to the transceiver.
 * WROVER caution: GPIO16/17 are PSRAM, GPIO6-11 are flash -- do not use them.
 * ---------------------------------------------------------------------- */
#define CAN_TX_GPIO         5                  /* ESP32 -> transceiver TXD    */
#define CAN_RX_GPIO         4                  /* ESP32 <- transceiver RXD    */

/* [INFER] ME17 IKCO diagnostics default is 500 kbit/s; try it first. */
#define CAN_BITRATE_KBPS    500
#define CAN_BITRATE_CHOICES { 125, 250, 500, 1000 }

/* ------------------------------------------------------------------------
 * Dump geometry. [PROVEN] 1.5 MB IKCO image; flash address == dump offset.
 * (1 MB variants exist too -- set ME17_FLASH_SIZE to 0x100000 for those.)
 * ---------------------------------------------------------------------- */
#define ME17_FLASH_SIZE      0x180000u         /* 1.5 MB full dump (0x100000 for 1 MB parts) */
#define ME17_FLASH_BASE_ADDR 0x000000u         /* [PROVEN] base address of dump byte 0 */

/* [PROVEN] Calibration region -- where the IKCO tune patches land, and the
 * default (cal-only) program region for a safe reflash. */
#define ME17_CAL_START       0x020000u
#define ME17_CAL_END         0x030000u

/* ------------------------------------------------------------------------
 * Tune-engine scan windows ([PROVEN], fixed properties of the image layout).
 * ---------------------------------------------------------------------- */
#define IKCO_SCAN_START     0x20000u
#define IKCO_DTC_SCAN_END   0x22000u
#define IKCO_MF_SCAN_END    0x30000u

/* ========================================================================
 *  CAN/UDS protocol constants -- wired in from the spec.
 * ====================================================================== */

/* -- CAN identifiers [PROVEN] -------------------------------------------- */
#define CAN_ID_REQUEST      0x7E0u             /* [PROVEN] tester -> ECU (UDS phase) */
#define CAN_ID_RESPONSE     0x7E8u             /* [PROVEN] ECU -> tester             */
#define CAN_ID_VENDOR       0x101u             /* [PROVEN] early vendor handshake (write Stage A) */
#define CAN_ID_EXTENDED     0                  /* [PROVEN] 11-bit standard IDs       */

/* -- SecurityAccess levels [PROVEN] -------------------------------------- */
#define SEC_LEVEL_READ      0x81               /* [PROVEN] 27 81 request seed for READ */
#define SEC_LEVEL_FLASH     0x01               /* [PROVEN] 27 01 request seed for WRITE (stock ECU) */
/* Send-key subfunction is request-seed + 1 (27 82 / 27 02). */

/* -- READ sequence [PROVEN] ---------------------------------------------- */
#define READ_SERVICE        0x35               /* RequestUpload                    */
#define READ_SUBMODE        0x80               /* addressAndLengthFormat / sub-mode */
#define READ_POS_RESP       0x75               /* positive response SID            */
#define READ_BLOCK_BYTES    0x20               /* [PROVEN] 32 bytes per 0x75 response */
#define READ_ADDR_BYTES     3                  /* [PROVEN] 24-bit big-endian address */
#define READ_TESTER_PRESENT_EVERY 0x4000       /* send 3E 00 roughly every 16 KB   */

/* -- WRITE Stage A: upload bootloader stub to RAM [PROVEN shape] ---------- */
#define WRITE_PROG_SESSION  0x02               /* 10 02 StartDiagnosticSession     */
#define STUB_FRAME_BYTES    0x80               /* [PROVEN] 128 data bytes per 0x36 frame */
#define STUB_START_POS_RESP 0x76               /* [PROVEN] expect 0x76 after 36 80 start */

/* -- WRITE Stage B: bootloader vendor command set [PROVEN] --------------- */
#define BL_ERASE            0x30               /* -> 0x70                          */
#define BL_PROGRAM          0x32               /* -> 0x72                          */
#define BL_VERIFY           0x25               /* -> 0x65 (returns two CRC-32s)    */
#define BL_READ             0x52               /* -> 0x92                          */
#define BL_POS(cmd)         ((cmd) + 0x40)     /* positive resp rule (0x52 excepted) */
#define PROG_BLOCK_BYTES    0x800              /* [PROVEN] 2048 bytes per erase/program/verify step */
#define PROG_FRAME_BYTES    0xF0               /* [PROVEN] 240 data bytes per 0x32 data frame */

/* -- Dual CRC-32 (flash-integrity verify) [PROVEN] ----------------------- *
 * Non-reflected (MSB-first), init 0xFFFFFFFF, final XOR 0xFFFFFFFF. */
#define CRC_POLY_STD        0x04C11DB7u        /* standard CRC-32                  */
#define CRC_POLY_CUSTOM     0xCAFEFADEu        /* TNM custom poly                  */

/* -- Reset [PROVEN] ------------------------------------------------------ */
#define UDS_RESET_TYPE      0x01               /* 11 01 ECUReset (hardReset)       */

/* -- ISO-TP framing [PROVEN SF/FF/CF/FC; INFER padding] ------------------ */
#define ISOTP_PADDING_BYTE  0x00               /* [INFER] pad classic frames to 8 bytes */

/* ========================================================================
 *  BENCH-ONLY values -- NOT in the decompile. Writing stays blocked until
 *  these are supplied and verified. See README "Protocol status".
 * ====================================================================== */

/* ME17 IKCO SecurityAccess (0x27) key algorithm -- RECOVERED (no stored secret).
 *
 * Source: the Negar Khodro "ECU Prog" host (mup.exe), FUN_0048e130, documented
 * in the companion reverse-engineering repo (ecuprog-re, virtual_device/
 * PROTOCOL_DONGLE.md). The exchange is:
 *
 *     ECU -> seed   (32 bytes, via 27 01 / 27 81)
 *     key  = AES-128-ECB-Encrypt( plaintext = 0xFF x16,  aesKey = seed[0:16] )
 *     host -> 27 02 <key[0:5]>                 (only the first 5 bytes are sent)
 *
 * The 16 seed bytes ARE the AES key; the plaintext is a fixed 0xFF block. There
 * is therefore NO device-specific secret to store -- the algorithm is complete.
 *
 * ASSUMPTION: the S-box (VA 0x862000) and Rcon (VA 0x862200) referenced by the
 * host are the STANDARD AES-128 tables -- the RE notes record it as plain
 * "AES128_ECB_Enc". This is what mbedTLS implements. If a bench capture of one
 * real seed/key pair does NOT match, the ECU uses a custom S-box and the dumped
 * tables must replace mbedTLS with a table-driven AES. Verify before trusting. */
#define ME17_AES_KEY_SET        1              /* algorithm is known; no secret key required */
#define ME17_AES_SEED_KEY_LEN   16             /* seed bytes used AS the AES-128 key */
#define ME17_AES_PLAINTEXT      { 0xFF,0xFF,0xFF,0xFF, 0xFF,0xFF,0xFF,0xFF, \
                                  0xFF,0xFF,0xFF,0xFF, 0xFF,0xFF,0xFF,0xFF }  /* fixed PT */
#define ME17_KEY_SEND_LEN       5              /* 27 02 sends the first 5 ciphertext bytes */

/* [BENCH/INFER] bootloader stub load address in ECU RAM (DAT_00c15964). */
#define ME17_STUB_RAM_ADDR  0x00000000u        /* [BENCH] INFER exact value        */

/* Master safety gate. While 0, the firmware treats the write path as not yet
 * bench-verified and REFUSES to flash. Reading is always allowed to be
 * attempted (non-destructive); it will simply fail at unlock if the AES key is
 * not set. Flip to 1 only after the AES key, the FWSBECUSEC10 stub and the
 * sector table are supplied and verified on the bench. */
#define ME17_PROTOCOL_CONFIRMED 0              /* [BENCH] 1 to enable writing      */

/* ========================================================================
 *  Generic UDS library defaults (used by src/Uds_Client.* ONLY).
 *  ME17 IKCO does NOT use these -- it uses the AES + vendor path above.
 *  They are kept so the generic UDS client (useful for other families, e.g.
 *  the Mahindra seed->key in Seed_Key.*) stays complete and compiles.
 * ====================================================================== */
#define UDS_SESSION_FOR_FLASH   0x02
#define SEC_ACCESS_REQUEST_SEED 0x01
#define SEEDKEY_LEVEL           1              /* generic: Seed_Key_Level1/3 (Mahindra family) */
#define SEEDKEY_WIRE_BIG_ENDIAN 1
#define MEM_ADDRESS_BYTES       4
#define MEM_LENGTH_BYTES        4
#define ME17_WRITE_DATA_FORMAT  0x00

/* ------------------------------------------------------------------------
 * UDS / ISO-TP timing ([INFER] from Sleep()/timeout args in the decompile).
 * ---------------------------------------------------------------------- */
#define UDS_P2_TIMEOUT_MS        1000          /* normal response wait             */
#define UDS_P2_STAR_TIMEOUT_MS   5000          /* wait after 0x78 (pending)        */
#define UDS_SEC_TIMEOUT_MS       1200          /* [PROVEN] SecurityAccess           */
#define UDS_DOWNLOAD_TIMEOUT_MS  3000          /* [PROVEN] RequestDownload of stub  */
#define UDS_STUB_START_TIMEOUT_MS 600          /* [PROVEN] bootloader start         */
#define UDS_ERASE_TIMEOUT_MS     8000          /* [PROVEN] erase pending poll       */
#define ISOTP_FC_TIMEOUT_MS      1000
#define ISOTP_CF_TIMEOUT_MS      1000
#define TESTER_PRESENT_PERIOD_MS 2000

#endif /* ME17_CONFIG_H */
