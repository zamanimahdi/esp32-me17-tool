/* ============================================================================
 * Me17_Flash.h -- the ME17 read / tune-target / write workflow.
 *
 * Owns the single 1.5 MB dump buffer (allocated in PSRAM) and orchestrates the
 * UDS sequences that read the ECU flash into it and write it back. The tune
 * transforms (Me17_Tune) operate on this same buffer, and the web server
 * streams it to/from the browser.
 *
 * The exact sequence parameters come from Me17_Config.h (taken from the
 * protocol spec; values tagged [BENCH] / [INFER] still need bench
 * confirmation). While ME17_PROTOCOL_CONFIRMED is 0, writing is refused
 * for safety; reading is still allowed.
 * ==========================================================================*/

#ifndef ME17_FLASH_H
#define ME17_FLASH_H

#include <stdint.h>
#include <stdbool.h>

/* Progress callback: `done`/`total` bytes (or blocks), and a short phase name
 * ("read", "erase", "write", "verify"). May be nullptr. */
typedef void (*Me17ProgressCb)(uint32_t done, uint32_t total, const char *phase);

/* Allocate the PSRAM dump buffer. Call once at startup. Returns false if PSRAM
 * is missing or too small. */
bool Me17_Flash_Begin(void);

/* Pointer to the in-RAM dump buffer (dump offset == flash address). nullptr
 * if Me17_Flash_Begin failed. */
uint8_t *Me17_Flash_Buffer(void);

/* Fixed capacity of the dump buffer in bytes (ME17_FLASH_SIZE). */
uint32_t Me17_Flash_Size(void);

/* Whether the buffer currently holds a valid dump (read from ECU or uploaded).
 * Set true by a successful read / upload; the tune engine needs it true. */
bool Me17_Flash_Has_Dump(void);

/* Set / clear the "valid dump" flag (used by the upload handler, which fills
 * the buffer directly). Also clears the placeholder-block counter of the last
 * ECU read, because the buffer content no longer comes from that read. */
void Me17_Flash_Set_Has_Dump(bool has);

/* Number of 32-byte blocks in the current dump that the ECU refused during the
 * read and that hold the AA BB placeholder instead of real data. 0 for a clean
 * read or an uploaded dump. While non-zero, Me17_Write_Dump refuses to run. */
uint32_t Me17_Read_Placeholder_Blocks(void);

/* Connect: start the CAN driver at `bitrateKbps` (125/250/500/1000) and send
 * one TesterPresent probe. Returns true when the CAN driver started. No
 * diagnostic session is opened and the ECU's reply is not checked, so true
 * does not prove an ECU is present. */
bool Me17_Connect(uint32_t bitrateKbps);

/* Stop the CAN driver. Nothing is sent to the ECU; the dump stays in RAM. */
void Me17_Disconnect(void);

/* True between a successful Me17_Connect and Me17_Disconnect. */
bool Me17_Is_Connected(void);

/* Read the full flash image from the ECU into the dump buffer: AES unlock
 * (27 81), then 32-byte blocks with 35 80, then stop + reset. Returns true on
 * success (and marks the dump valid). Blocking (minutes) -- call from a worker
 * task. The "valid dump" flag is cleared when the first block is about to
 * overwrite the buffer, so a read that fails midway leaves no valid dump.
 * Blocks the ECU refuses are filled with an AA BB placeholder pattern and
 * counted (Me17_Read_Placeholder_Blocks); the read then still returns true,
 * but the status text says "read complete with N unreadable blocks" and the
 * dump cannot be written back. */
bool Me17_Read_Dump(Me17ProgressCb progress);

/* Write the (possibly tuned) dump buffer back to the ECU. DESTRUCTIVE.
 *   Stage A: vendor handshake, AES unlock (27 01), upload + start of the
 *            FWSBECUSEC10 bootloader stub in ECU RAM.
 *   Stage B: per sector overlapping the calibration region: erase, program
 *            and dual-CRC-32 verify in 2048-byte blocks; then ECU reset.
 * Refuses to run while ME17_PROTOCOL_CONFIRMED is 0, or while the AES key,
 * the stub or the sector table is missing, or when the dump came from a read
 * with placeholder blocks. Returns true on success.
 * Blocking -- call from a worker task. */
bool Me17_Write_Dump(Me17ProgressCb progress);

/* Intentional no-op: ME17 flashing injects no calibration checksum (PROVEN),
 * so the dump is not modified. Logs the explanation and returns true. Kept so
 * the UI "Fix checksum" button has a truthful answer. */
bool Me17_Fix_Checksum(void);

/* -- Bench values supplied at runtime from the web UI (so the owner need not
 *    recompile). Writing stays gated until all are present and
 *    ME17_PROTOCOL_CONFIRMED is set. ------------------------------------- */

/* Load the FWSBECUSEC10 bootloader stub (kept in PSRAM). If deobfuscateXorFF is
 * true, every byte is XOR-ed with 0xFF first (the on-disk obfuscation). The
 * data is copied; the content is not validated. Returns false on empty input
 * or out of memory. */
bool Me17_Set_Stub(const uint8_t *data, uint32_t len, bool deobfuscateXorFF);

/* True when a non-empty stub is loaded. */
bool Me17_Stub_Loaded(void);

/* Size of the loaded stub in bytes (0 when none). */
uint32_t Me17_Stub_Len(void);

/* Replace the flash sector table (start,end pairs): clear it, then add the
 * sectors one by one. */

/* Empty the sector table. */
void Me17_Clear_Sectors(void);

/* Append one sector [start, end). Returns false (table unchanged) if the table
 * is full (64), end <= start, end > ME17_FLASH_SIZE, or the sector overlaps
 * one already in the table. Touching sectors are fine. */
bool Me17_Add_Sector(uint32_t start, uint32_t end);

/* Number of sectors currently in the table. */
int  Me17_Sector_Count(void);

/* Last status/error message, for the UI. The returned pointer stays valid;
 * its content changes as the workflow progresses. */
const char *Me17_Last_Status(void);

#endif /* ME17_FLASH_H */
