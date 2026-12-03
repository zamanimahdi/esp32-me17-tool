/* ============================================================================
 * Me17_Flash.cpp -- ME17 IKCO read / write orchestration.
 *
 * Faithful implementation of reference/me17_protocol.c (recovered from mup.exe).
 * ME17 is a vendor SUPERSET of UDS, so the sequences here are ME17-specific and
 * do NOT go through the generic Uds_Client:
 *
 *   READ  (stock ECU, PROVEN):
 *       27 81 -> AES key -> 27 82 ; loop  35 80 <addr24> 20 -> 0x75 + 32 bytes ;
 *       82 (stop) ; 11 01 (reset).
 *
 *   WRITE (PROVEN shape, needs bench values):
 *       Stage A: vendor handshake on 0x101, 10 02, AES unlock (27 01/02),
 *                34/36 upload of the FWSBECUSEC10 bootloader stub into RAM,
 *                36 80 start (expect 0x76).
 *       Stage B: per sector -> 30 erase (0x70), 32 program 2048 B in 240 B
 *                frames (0x72), 25 verify dual CRC-32 (0x65) ; then 11 01.
 *
 * Checksum: PROVEN that mup.exe injects NO calibration checksum; the dual
 * CRC-32 is only a flash-integrity verify done inside Stage B. So the tuned
 * image is flashed as-is (Me17_Fix_Checksum is a no-op explainer).
 *
 * Bench-only values keep WRITE blocked: the AES key (ME17_AES_KEY_SET), the
 * FWSBECUSEC10 stub (me17StubBlob), and the sector table (me17Sectors).
 * ==========================================================================*/

#include "Me17_Flash.h"
#include "Me17_SecAccess.h"
#include "Can_Isotp.h"
#include "Me17_Config.h"
#include "App_Log.h"
#include <Arduino.h>
#include <esp_heap_caps.h>
#include <string.h>

static uint8_t *dumpBuf = nullptr;          /* ME17_FLASH_SIZE bytes in PSRAM       */
static bool     hasDump = false;            /* dumpBuf holds a usable image         */
static bool     connected = false;          /* CAN driver started by Me17_Connect   */

/* Number of 32-byte blocks of the LAST ECU read that got a negative response
 * and were filled with the AA BB placeholder. Non-zero means the dump in the
 * buffer is incomplete: Me17_Write_Dump refuses to flash it. Cleared when a
 * read starts and when a dump is supplied through Me17_Flash_Set_Has_Dump. */
static uint32_t placeholderBlocks = 0;

/* How many placeholder-block addresses Me17_Read_Dump logs individually. */
#define READ_PLACEHOLDER_LOG_MAX 8
static char     statusMsg[128] = "idle";    /* last status text shown in the UI     */

/* When false, Me17_Txrx skips per-frame TX/RX hex logging. The bulk read loop
 * turns it off so the live log is not flooded with ~49 K 32-byte frames. */
static bool     logFrames = true;

/* -- BENCH values (not recoverable from the decompile) -------------------- */
/* [BENCH] FWSBECUSEC10 de-obfuscated bootloader stub, uploaded at runtime from
 * the web UI and kept in PSRAM. (Not part of the clean-room RE, so not shipped.) */
static uint8_t  *me17StubBlob = nullptr;
static uint32_t  me17StubLen  = 0;

/* [BENCH] Flash sector table (start,end) pairs, entered at runtime from the UI.
 * Empty until supplied on the bench. */
#define ME17_MAX_SECTORS 64
static uint32_t me17Sectors[ME17_MAX_SECTORS][2];
static int      me17SectorCount = 0;

/* --------------------------------------------------------------------------
 * Set_Status -- remember the latest status / error text for the UI.
 *
 * Params:
 *   msg : short text; truncated to 127 characters.
 *
 * Read back by Me17_Last_Status and sent to the browser inside the status
 * and "done" JSON events. The status JSON embeds it unescaped, so keep
 * these messages free of '"' and '\' characters.
 * ------------------------------------------------------------------------ */
static void Set_Status(const char *msg)
{
    strncpy(statusMsg, msg, sizeof(statusMsg) - 1);
    statusMsg[sizeof(statusMsg) - 1] = 0;
}

/* Put24 -- store the low 24 bits of `a` at p[0..2], big-endian (the address
 * format of the READ request). */
static inline void Put24(uint8_t *p, uint32_t a) { p[0] = a >> 16; p[1] = a >> 8; p[2] = a; }

/* Put32 -- store `a` at p[0..3], big-endian (addresses / lengths of the
 * bootloader stub commands). */
static inline void Put32(uint8_t *p, uint32_t a) { p[0] = a >> 24; p[1] = a >> 16; p[2] = a >> 8; p[3] = a; }

/* --------------------------------------------------------------------------
 * Crc32_Msb -- dual CRC-32 engine (non-reflected / MSB-first, init + final
 * XOR 0xFFFFFFFF).
 *
 * Params:
 *   d, n : data to checksum.
 *   poly : generator polynomial -- CRC_POLY_STD or CRC_POLY_CUSTOM.
 *
 * Returns the CRC. Bit-by-bit (no table): fine for the 2048-byte verify
 * blocks. NOTE: because it is not bit-reflected this is NOT the common
 * zlib / PNG CRC-32, even with the standard polynomial.
 * ------------------------------------------------------------------------ */
static uint32_t Crc32_Msb(const uint8_t *d, uint32_t n, uint32_t poly)
{
    uint32_t crc = 0xFFFFFFFFu;
    for (uint32_t i = 0; i < n; i++) {
        crc ^= (uint32_t)d[i] << 24;
        for (int b = 0; b < 8; b++)
            crc = (crc & 0x80000000u) ? ((crc << 1) ^ poly) : (crc << 1);
    }
    return ~crc;
}

/* --------------------------------------------------------------------------
 * Me17_Txrx -- send a request on reqId and receive one response, skipping
 * 0x7F..0x78 "pending" frames (polling with an extended timeout). Returns true
 * when a (non-pending) response is in resp, with its length in rl.
 *
 * Params:
 *   reqId       : CAN ID to transmit on.
 *   req, reqLen : request bytes. Pass nullptr / 0 to only wait for a reply.
 *   resp        : response buffer.
 *   respSize    : capacity of `resp`.
 *   rl          : receives the response length.
 *   timeout     : first wait in ms. After a pending frame the wait is raised
 *                 to at least UDS_P2_STAR_TIMEOUT_MS.
 *
 * Returns false on a transmit failure, a receive timeout, or after 90
 * pending frames. A NEGATIVE response (7F xx <nrc>) still returns true --
 * the caller must inspect resp[0] itself.
 * TX / RX hex logging is skipped while logFrames is false; pending frames
 * are never logged.
 * ------------------------------------------------------------------------ */
static bool Me17_Txrx(uint32_t reqId, const uint8_t *req, uint16_t reqLen,
                      uint8_t *resp, uint16_t respSize, uint16_t *rl, uint32_t timeout)
{
    if (req && reqLen) {
        if (logFrames) App_Log_Hex("TX", req, reqLen);
        if (!Can_Isotp_Send_On(reqId, req, reqLen)) return false;
    }
    uint32_t t = timeout;
    for (int i = 0; i < 90; i++) {
        if (!Can_Isotp_Receive(resp, respSize, rl, t)) return false;
        if (*rl >= 3 && resp[0] == 0x7F && resp[2] == 0x78) {   /* pending */
            if (t < UDS_P2_STAR_TIMEOUT_MS) t = UDS_P2_STAR_TIMEOUT_MS;
            continue;
        }
        if (logFrames) App_Log_Hex("RX", resp, *rl);
        return true;
    }
    return false;
}

/* --------------------------------------------------------------------------
 * Me17_Send_Drain -- fire-and-forget request: send, then read and discard
 * one response.
 *
 * Params:
 *   reqId       : CAN ID to transmit on (CAN_ID_VENDOR or CAN_ID_REQUEST).
 *   req, reqLen : request bytes (always hex-logged as "TX").
 *   timeout     : how long to wait for the response that is thrown away.
 *
 * Used for handshake / teardown steps whose reply does not matter. Nothing
 * is reported: a missing or negative reply is silently accepted. Draining
 * keeps a late reply from being mistaken for the answer to the next request.
 * ------------------------------------------------------------------------ */
static void Me17_Send_Drain(uint32_t reqId, const uint8_t *req, uint16_t reqLen, uint32_t timeout)
{
    uint8_t resp[64]; uint16_t rl = 0;
    App_Log_Hex("TX", req, reqLen);
    if (Can_Isotp_Send_On(reqId, req, reqLen))
        Can_Isotp_Receive(resp, sizeof(resp), &rl, timeout);   /* consume if any */
}

/* --------------------------------------------------------------------------
 * Me17_Tester_Present -- TesterPresent "3E 00" on CAN_ID_REQUEST.
 *
 * Keeps the ECU session alive during the long read loop and doubles as the
 * bus probe in Me17_Connect. The positive response (7E 00) is drained for up
 * to 200 ms and ignored, so this does not tell the caller whether an ECU
 * answered. (The idle keepalive in Web_Server_Loop uses the silent "3E 80"
 * form, Uds_Tester_Present.)
 * ------------------------------------------------------------------------ */
static void Me17_Tester_Present(void)
{
    uint8_t tp[2] = { 0x3E, 0x00 };
    Me17_Send_Drain(CAN_ID_REQUEST, tp, 2, 200);
}

/* ==========================================================================
 * Buffer management
 * ========================================================================*/

/* --------------------------------------------------------------------------
 * Me17_Flash_Begin -- allocate the dump buffer in PSRAM (call once at boot).
 *
 * Returns true when the ME17_FLASH_SIZE (1.5 MB) buffer exists; calling it
 * again is harmless. Returns false when PSRAM is missing or too small -- the
 * rest of the firmware keeps running, but read / upload / tune / write
 * cannot work without the buffer.
 *
 * The buffer is pre-filled with 0xFF (erased-flash value) and is never
 * freed. hasDump stays false until a read or an upload succeeds.
 * ------------------------------------------------------------------------ */
bool Me17_Flash_Begin(void)
{
    if (dumpBuf) return true;
    dumpBuf = (uint8_t *)heap_caps_malloc(ME17_FLASH_SIZE, MALLOC_CAP_SPIRAM);
    if (!dumpBuf) {
        App_Log("FATAL: could not allocate %u bytes of PSRAM for the dump buffer",
                (unsigned)ME17_FLASH_SIZE);
        Set_Status("PSRAM allocation failed -- is this a WROVER (PSRAM) module?");
        return false;
    }
    memset(dumpBuf, 0xFF, ME17_FLASH_SIZE);
    App_Log("Dump buffer: %u bytes allocated in PSRAM", (unsigned)ME17_FLASH_SIZE);
    return true;
}

/* Me17_Flash_Buffer -- pointer to the dump buffer (dump offset == flash
 * address). nullptr if Me17_Flash_Begin failed. The tune engine and the web
 * upload / download handlers read and write it directly. */
uint8_t *Me17_Flash_Buffer(void) { return dumpBuf; }

/* Me17_Flash_Size -- capacity of the dump buffer in bytes; always
 * ME17_FLASH_SIZE, even when an uploaded file was shorter. */
uint32_t Me17_Flash_Size(void)   { return ME17_FLASH_SIZE; }

/* -- Runtime bench values (from the web UI) ------------------------------ */

/* --------------------------------------------------------------------------
 * Me17_Set_Stub -- install the FWSBECUSEC10 bootloader stub for WRITE.
 *
 * Params:
 *   data, len        : stub bytes as uploaded. They are copied, so the
 *                      caller keeps ownership of `data`.
 *   deobfuscateXorFF : true  -> every byte is inverted (XOR 0xFF) while
 *                               copying, undoing the on-disk obfuscation;
 *                      false -> bytes are stored unchanged (already plain).
 *
 * Returns true when the stub is stored; false on empty input or when no
 * memory is available. PSRAM is tried first, then the internal heap. A
 * previously loaded stub is freed and replaced.
 *
 * The content is NOT validated in any way. Uploading the wrong file, or
 * choosing the wrong de-obfuscate setting, would send garbage code to the
 * ECU RAM during WRITE Stage A.
 * ------------------------------------------------------------------------ */
bool Me17_Set_Stub(const uint8_t *data, uint32_t len, bool deobfuscateXorFF)
{
    if (!data || len == 0) return false;
    uint8_t *buf = (uint8_t *)heap_caps_malloc(len, MALLOC_CAP_SPIRAM);
    if (!buf) buf = (uint8_t *)malloc(len);        /* fall back to internal RAM */
    if (!buf) { App_Log("Stub: allocation of %u bytes failed", (unsigned)len); return false; }
    for (uint32_t i = 0; i < len; i++) buf[i] = deobfuscateXorFF ? (uint8_t)(~data[i]) : data[i];
    if (me17StubBlob) free(me17StubBlob);
    me17StubBlob = buf;
    me17StubLen  = len;
    App_Log("Stub: loaded %u bytes%s", (unsigned)len, deobfuscateXorFF ? " (XOR 0xFF de-obfuscated)" : "");
    return true;
}
/* Me17_Stub_Loaded -- true when a non-empty stub is stored (one of the WRITE
 * interlocks; also drives the UI "stub" indicator). */
bool     Me17_Stub_Loaded(void) { return me17StubBlob != nullptr && me17StubLen > 0; }

/* Me17_Stub_Len -- size of the stored stub in bytes (0 when none). */
uint32_t Me17_Stub_Len(void)    { return me17StubLen; }

/* Me17_Clear_Sectors -- empty the flash sector table. WRITE is blocked again
 * until at least one sector is added. */
void Me17_Clear_Sectors(void) { me17SectorCount = 0; }

/* --------------------------------------------------------------------------
 * Me17_Add_Sector -- append one flash sector to the sector table.
 *
 * Params:
 *   start : first address of the sector (also the address sent to erase).
 *   end   : address just past the sector (exclusive).
 *
 * Returns false (table unchanged, reason logged) when:
 *   - the table is full (ME17_MAX_SECTORS = 64);
 *   - end <= start;
 *   - end > ME17_FLASH_SIZE -- Me17_Write_Dump indexes the dump buffer with
 *     these addresses, so every sector must lie inside [0, ME17_FLASH_SIZE);
 *   - the sector overlaps one that is already in the table. Sectors that
 *     merely touch (end of one == start of the next) are accepted.
 *
 * Sectors may be added in any order. Alignment is not checked.
 * ------------------------------------------------------------------------ */
bool Me17_Add_Sector(uint32_t start, uint32_t end)
{
    if (me17SectorCount >= ME17_MAX_SECTORS) {
        App_Log("Sector rejected: table full (%d)", ME17_MAX_SECTORS);
        return false;
    }
    if (end <= start) {
        App_Log("Sector rejected: end 0x%06X <= start 0x%06X", (unsigned)end, (unsigned)start);
        return false;
    }
    if (end > ME17_FLASH_SIZE) {
        App_Log("Sector rejected: end 0x%06X is past the flash size 0x%06X",
                (unsigned)end, (unsigned)ME17_FLASH_SIZE);
        return false;
    }
    for (int i = 0; i < me17SectorCount; i++) {
        if (start < me17Sectors[i][1] && me17Sectors[i][0] < end) {
            App_Log("Sector rejected: 0x%06X-0x%06X overlaps sector %d (0x%06X-0x%06X)",
                    (unsigned)start, (unsigned)end, i,
                    (unsigned)me17Sectors[i][0], (unsigned)me17Sectors[i][1]);
            return false;
        }
    }
    me17Sectors[me17SectorCount][0] = start;
    me17Sectors[me17SectorCount][1] = end;
    me17SectorCount++;
    return true;
}
/* Me17_Sector_Count -- number of sectors currently in the table. */
int Me17_Sector_Count(void) { return me17SectorCount; }

/* Me17_Flash_Has_Dump -- true when the buffer holds an image from a finished
 * ECU read or a large-enough upload. Gates tune, download and write. */
bool Me17_Flash_Has_Dump(void)   { return hasDump; }

/* Me17_Flash_Set_Has_Dump -- set / clear the "valid dump" flag. Used by the
 * upload handler, which fills the buffer itself. The buffer content no longer
 * comes from an ECU read, so the placeholder-block counter of the last read
 * is cleared as well. */
void Me17_Flash_Set_Has_Dump(bool has) { hasDump = has; placeholderBlocks = 0; }

/* Me17_Read_Placeholder_Blocks -- number of 32-byte blocks of the dump now in
 * the buffer that the ECU refused during the read and that hold the AA BB
 * placeholder instead of real data. 0 for a clean read or an uploaded dump.
 * While it is non-zero Me17_Write_Dump refuses to run. */
uint32_t Me17_Read_Placeholder_Blocks(void) { return placeholderBlocks; }

/* Me17_Last_Status -- latest text stored by Set_Status. The pointer stays
 * valid forever; the content changes as the workflow progresses. */
const char *Me17_Last_Status(void) { return statusMsg; }

/* ==========================================================================
 * Connect / disconnect
 * ========================================================================*/

/* --------------------------------------------------------------------------
 * Me17_Connect -- start the CAN driver and mark the tool as connected.
 *
 * Params:
 *   bitrateKbps : 125 / 250 / 500 / 1000 (see Can_Isotp_Begin).
 *
 * Returns true when the TWAI driver started.
 *
 * IMPORTANT: "connected" only means the CAN controller is running. One
 * TesterPresent (3E 00) is sent as a probe, but its reply is not checked, so
 * this returns true even with no ECU on the bus. No diagnostic session is
 * opened here: the ME17 read flow unlocks directly with 27 81. The first
 * real proof of communication is the seed reply in Me17_Read_Dump.
 * ------------------------------------------------------------------------ */
bool Me17_Connect(uint32_t bitrateKbps)
{
    App_Log("Connecting: CAN @ %u kbit/s", (unsigned)bitrateKbps);
    if (!Can_Isotp_Begin(bitrateKbps)) {
        Set_Status("CAN start failed");
        App_Log("ERROR: TWAI driver failed to start");
        return false;
    }
    /* ME17 READ unlocks directly with 27 81; no session is required first.
     * A TesterPresent probe just confirms the bus/transceiver is alive. */
    Me17_Tester_Present();
    connected = true;
    Set_Status("connected");
    App_Log("Connected (CAN up). Use Read to dump the ECU.");
    return true;
}

/* --------------------------------------------------------------------------
 * Me17_Disconnect -- stop the CAN driver and clear the connected flag.
 *
 * Does nothing when not connected. Nothing is sent to the ECU (no session
 * close, no reset). The dump buffer and its hasDump flag are kept.
 * ------------------------------------------------------------------------ */
void Me17_Disconnect(void)
{
    if (!connected) return;
    Can_Isotp_End();
    connected = false;
    Set_Status("disconnected");
    App_Log("Disconnected");
}

/* Me17_Is_Connected -- true between a successful Me17_Connect and
 * Me17_Disconnect (CAN driver running; see the note on Me17_Connect). */
bool Me17_Is_Connected(void) { return connected; }

/* ==========================================================================
 * READ -- 27 81 unlock, loop 35 80 <addr24> 20, 82, 11 01.
 * ========================================================================*/

/* --------------------------------------------------------------------------
 * Me17_Read_Dump -- read the whole ECU flash into the dump buffer.
 *
 * Params:
 *   progress : optional callback, called after every block with
 *              (bytesDone, bytesTotal, "read"). May be nullptr.
 *
 * Returns true when every block was answered (positively or negatively);
 * hasDump is then set. The status is "read complete" for a clean read, or
 * "read complete with N unreadable blocks -- dump incomplete" when N blocks
 * were refused (see Me17_Read_Placeholder_Blocks). Returns false (reason in
 * Me17_Last_Status) when not connected, no buffer, the AES unlock failed, a
 * block timed out, or an unexpected response arrived.
 *
 * Sequence:
 *   1. Me17_Security_Access(27 81 / 27 82).
 *   2. For each 32-byte block:
 *        TX 35 80 <addr 24-bit BE> <count>     RX 75 <count data bytes>
 *      49152 blocks for a 1.5 MB image. Per-frame hex logging is switched
 *      off for the loop. A TesterPresent goes out about every 16 KB.
 *   3. Teardown: 82 (stop), then 11 01 (ECU reset); replies are ignored.
 *
 * Caveats:
 *   - A NEGATIVE response to a block does not abort the read. The block is
 *     filled with the placeholder pattern AA BB AA BB ... (same behaviour as
 *     the original tool) so the file layout is preserved. Such blocks are
 *     counted; the count and the first READ_PLACEHOLDER_LOG_MAX addresses
 *     are logged. The dump is still marked valid (it can be downloaded and
 *     inspected) but Me17_Write_Dump refuses to flash it.
 *   - hasDump and the placeholder counter are cleared once the unlock has
 *     succeeded, just before the first block overwrites the buffer. A read
 *     that fails after that point leaves the buffer partly overwritten and
 *     marked NOT valid; the teardown (step 3) is skipped. A read that fails
 *     earlier (not connected, no buffer, unlock refused) has not touched the
 *     buffer, so a previously loaded dump stays valid.
 *   - Blocking: takes minutes. Runs in the worker task (Read_Task), never in
 *     the HTTP task.
 * ------------------------------------------------------------------------ */
bool Me17_Read_Dump(Me17ProgressCb progress)
{
    if (!connected) { Set_Status("not connected"); return false; }
    if (!dumpBuf)   { Set_Status("no buffer"); return false; }

    uint32_t total = ME17_FLASH_SIZE;
    uint32_t base  = ME17_FLASH_BASE_ADDR;
    Set_Status("security access (read)");
    App_Log("Read: unlocking (27 %02X) then %u bytes", SEC_LEVEL_READ, (unsigned)total);

    if (!Me17_Security_Access(CAN_ID_REQUEST, SEC_LEVEL_READ)) {
        Set_Status("security access failed (AES key set?)");
        return false;
    }

    /* From here on the buffer is overwritten: whatever it held is no longer a
     * valid dump until this read finishes. */
    hasDump = false;
    placeholderBlocks = 0;

    Set_Status("reading");
    uint8_t req[8], resp[64];
    uint16_t rl = 0;
    uint32_t addr = base, got = 0, sinceTp = 0;
    char msg[96];

    logFrames = false;                    /* quiet the per-frame hex log */
    while (got < total) {
        uint32_t nreq = (total - got < READ_BLOCK_BYTES) ? (total - got) : READ_BLOCK_BYTES;
        req[0] = READ_SERVICE; req[1] = READ_SUBMODE;
        Put24(&req[2], addr);                 /* 24-bit big-endian address */
        req[5] = (uint8_t)nreq;

        if (!Me17_Txrx(CAN_ID_REQUEST, req, 6, resp, sizeof(resp), &rl, UDS_P2_TIMEOUT_MS)) {
            logFrames = true;
            snprintf(msg, sizeof(msg), "read timeout at 0x%06X -- dump discarded", (unsigned)addr);
            Set_Status(msg);
            App_Log("Read FAILED: no response for block @0x%06X (%u of %u bytes done)",
                    (unsigned)addr, (unsigned)got, (unsigned)total);
            return false;
        }
        if (rl >= 1 && resp[0] == READ_POS_RESP && rl >= 1 + nreq) {
            memcpy(&dumpBuf[got], &resp[1], nreq);              /* data in the 0x75 response */
        } else if (rl >= 1 && resp[0] == 0x7F) {
            for (uint32_t i = 0; i < nreq; i++) dumpBuf[got + i] = (i & 1) ? 0xBB : 0xAA;  /* placeholder */
            if (placeholderBlocks < READ_PLACEHOLDER_LOG_MAX)
                App_Log("Read: block @0x%06X refused (NRC 0x%02X) -- filled with AA BB placeholder",
                        (unsigned)addr, (unsigned)(rl >= 3 ? resp[2] : 0));
            else if (placeholderBlocks == READ_PLACEHOLDER_LOG_MAX)
                App_Log("Read: more refused blocks follow (not listed individually)");
            placeholderBlocks++;
        } else {
            logFrames = true;
            snprintf(msg, sizeof(msg), "unexpected read response at 0x%06X -- dump discarded", (unsigned)addr);
            Set_Status(msg);
            App_Log("Read FAILED: unexpected response @0x%06X (len %u, first byte 0x%02X)",
                    (unsigned)addr, (unsigned)rl, (unsigned)(rl >= 1 ? resp[0] : 0));
            return false;
        }
        addr += nreq; got += nreq; sinceTp += nreq;
        if (sinceTp > READ_TESTER_PRESENT_EVERY) { Me17_Tester_Present(); sinceTp = 0; }
        if (progress) progress(got, total, "read");
    }

    logFrames = true;                     /* restore verbose logging */

    /* Teardown: 82 (stop), 11 01 (reset). */
    { uint8_t stop[1] = { 0x82 }; Me17_Send_Drain(CAN_ID_REQUEST, stop, 1, 200); }
    { uint8_t rst[2] = { 0x11, UDS_RESET_TYPE }; Me17_Send_Drain(CAN_ID_REQUEST, rst, 2, 200); }

    hasDump = true;
    if (placeholderBlocks) {
        snprintf(msg, sizeof(msg), "read complete with %u unreadable blocks -- dump incomplete",
                 (unsigned)placeholderBlocks);
        Set_Status(msg);
        App_Log("Read complete: %u bytes, but %u blocks (%u bytes) were refused by the ECU and hold",
                (unsigned)total, (unsigned)placeholderBlocks,
                (unsigned)(placeholderBlocks * READ_BLOCK_BYTES));
        App_Log("          the AA BB placeholder. This dump is INCOMPLETE and will not be flashed.");
    } else {
        Set_Status("read complete");
        App_Log("Read complete: %u bytes", (unsigned)total);
    }
    return true;
}

/* ==========================================================================
 * Checksum -- PROVEN that no calibration checksum is injected during flashing.
 * ========================================================================*/

/* --------------------------------------------------------------------------
 * Me17_Fix_Checksum -- intentional no-op behind the UI "Fix checksum" button.
 *
 * The dump buffer is NOT modified. The function only logs why: the original
 * flasher patches no calibration checksum into the image, and the dual
 * CRC-32 is merely a "written == source" check done per block during WRITE.
 *
 * Always returns true. It does not prove that the ECU itself accepts a
 * modified calibration at start-up; that has to be confirmed on the bench.
 * ------------------------------------------------------------------------ */
bool Me17_Fix_Checksum(void)
{
    App_Log("Checksum: ME17 flashing injects no calibration checksum (PROVEN).");
    App_Log("          The dual CRC-32 is a flash-integrity verify done during write.");
    return true;
}

/* ==========================================================================
 * WRITE Stage A -- vendor handshake + AES unlock + bootloader upload to RAM.
 * ========================================================================*/

/* --------------------------------------------------------------------------
 * Me17_Upload_Bootloader -- WRITE Stage A: put the stub into ECU RAM and
 * start it.
 *
 * Returns true when the ECU answers the start command with 0x76, i.e. the
 * bootloader stub is running and the Stage B commands are available. On
 * failure the reason is stored with Set_Status ("stage A: ...").
 *
 * Sequence:
 *   1. Vendor handshake on CAN_ID_VENDOR (0x101): 3E, 10 02, 28 AA.., 1A B0,
 *      A5 01, A5 03 -- then 1A B5 on CAN_ID_REQUEST. Replies are drained and
 *      NOT checked.
 *   2. Me17_Security_Access(27 01 / 27 02).
 *   3. 34 <ramAddr32> <stubLen32>         announce the download.
 *   4. 36 00 <ramAddr32 + offset> <data>  in STUB_FRAME_BYTES (128) chunks.
 *   5. 36 80 <ramAddr32>                  start; expect STUB_START_POS_RESP.
 *
 * Caveats:
 *   - Steps 3 and 4 only require that SOME response arrives; a negative
 *     response there is not detected until step 5 fails.
 *   - ME17_STUB_RAM_ADDR is a [BENCH] value (placeholder 0 by default).
 *   - Uses the module-level me17StubBlob / me17StubLen; the caller
 *     (Me17_Write_Dump) has already checked that a stub is loaded.
 * ------------------------------------------------------------------------ */
static bool Me17_Upload_Bootloader(void)
{
    uint8_t resp[64]; uint16_t rl = 0;

    /* Vendor handshake on CAN_ID_VENDOR (0x101). */
    { uint8_t r[1] = { 0x3E };                               Me17_Send_Drain(CAN_ID_VENDOR, r, 1, 200); }
    { uint8_t r[2] = { 0x10, WRITE_PROG_SESSION };           Me17_Send_Drain(CAN_ID_VENDOR, r, 2, 200); }
    { uint8_t r[6] = { 0x28,0xAA,0xAA,0xAA,0xAA,0xAA };      Me17_Send_Drain(CAN_ID_VENDOR, r, 6, 200); }
    { uint8_t r[2] = { 0x1A, 0xB0 };                         Me17_Send_Drain(CAN_ID_VENDOR, r, 2, 200); }
    { uint8_t r[2] = { 0xA5, 0x01 };                         Me17_Send_Drain(CAN_ID_VENDOR, r, 2, 200); }
    { uint8_t r[2] = { 0xA5, 0x03 };                         Me17_Send_Drain(CAN_ID_VENDOR, r, 2, 200); }
    /* Switch to CAN_ID_REQUEST (0x7E0) for identification + unlock. */
    { uint8_t r[2] = { 0x1A, 0xB5 };                         Me17_Send_Drain(CAN_ID_REQUEST, r, 2, 200); }

    if (!Me17_Security_Access(CAN_ID_REQUEST, SEC_LEVEL_FLASH)) {
        Set_Status("stage A: security access failed"); return false;
    }

    /* RequestDownload (0x34) of the stub into RAM (vendor 32-bit addr+len). */
    uint8_t req[8 + STUB_FRAME_BYTES];
    req[0] = 0x34; Put32(&req[1], ME17_STUB_RAM_ADDR); Put32(&req[5], me17StubLen);
    if (!Me17_Txrx(CAN_ID_REQUEST, req, 9, resp, sizeof(resp), &rl, UDS_DOWNLOAD_TIMEOUT_MS)) {
        Set_Status("stage A: RequestDownload failed"); return false;
    }

    /* TransferData (0x36 00) 128-byte frames. */
    for (uint32_t off = 0; off < me17StubLen; ) {
        uint32_t c = (me17StubLen - off < STUB_FRAME_BYTES) ? (me17StubLen - off) : STUB_FRAME_BYTES;
        req[0] = 0x36; req[1] = 0x00; Put32(&req[2], ME17_STUB_RAM_ADDR + off);
        memcpy(&req[6], &me17StubBlob[off], c);
        if (!Me17_Txrx(CAN_ID_REQUEST, req, (uint16_t)(6 + c), resp, sizeof(resp), &rl, UDS_P2_TIMEOUT_MS)) {
            Set_Status("stage A: TransferData failed"); return false;
        }
        off += c;
    }

    /* Start the stub (36 80) -- expect 0x76. */
    req[0] = 0x36; req[1] = 0x80; Put32(&req[2], ME17_STUB_RAM_ADDR);
    if (!Me17_Txrx(CAN_ID_REQUEST, req, 6, resp, sizeof(resp), &rl, UDS_STUB_START_TIMEOUT_MS)) {
        Set_Status("stage A: stub start timeout"); return false;
    }
    if (!(rl >= 1 && resp[0] == STUB_START_POS_RESP)) {
        Set_Status("stage A: stub did not start (no 0x76)"); return false;
    }
    App_Log("Stage A: bootloader stub running in RAM");
    return true;
}

/* ==========================================================================
 * WRITE Stage B -- erase / program / verify one 2048 B block region.
 * These talk to the RAM bootloader stub's VENDOR command set (not UDS).
 * Positive response = command + 0x40 (BL_POS).
 * ========================================================================*/

/* --------------------------------------------------------------------------
 * Me17_Stub_Erase -- erase one flash sector.
 *
 * Params:
 *   sectorAddr : start address of the sector (32-bit big-endian on the wire).
 *
 * TX 30 <addr32>    RX 70
 *
 * Returns true only on the positive response 0x70. Pending frames are
 * polled by Me17_Txrx, starting with UDS_ERASE_TIMEOUT_MS. DESTRUCTIVE: once
 * this succeeds the sector content is gone until it is programmed again.
 * ------------------------------------------------------------------------ */
static bool Me17_Stub_Erase(uint32_t sectorAddr)
{
    uint8_t req[5], resp[16]; uint16_t rl = 0;
    req[0] = BL_ERASE; Put32(&req[1], sectorAddr);
    App_Log("Erase sector @0x%06X", (unsigned)sectorAddr);
    if (!Me17_Txrx(CAN_ID_REQUEST, req, 5, resp, sizeof(resp), &rl, UDS_ERASE_TIMEOUT_MS)) return false;
    return (rl >= 1 && resp[0] == BL_POS(BL_ERASE));
}

/* --------------------------------------------------------------------------
 * Me17_Stub_Program -- program one block of flash through the stub.
 *
 * Params:
 *   addr : destination flash address.
 *   data : bytes to program.
 *   len  : block length, normally PROG_BLOCK_BYTES (2048); the last block of
 *          a sector may be shorter.
 *
 * Wire sequence (as recovered; all multi-byte values big-endian):
 *   1. TX 32 <addr32> <len b3> <len b2>      (7 bytes; reply drained,
 *                                             not checked)
 *   2. TX <len b1> <len b0> <chunk>          (3 bytes)      RX 72
 *        chunk = bytes per data frame = min(len, PROG_FRAME_BYTES).
 *   3. TX 32 <up to 240 data bytes>          RX 72     -- repeated until
 *      `len` bytes are sent.
 *
 * Returns true when the setup and every data frame were acknowledged with
 * 0x72. It does not prove the flash content; Me17_Stub_Verify does that.
 *
 * [BENCH] The setup is split across two messages exactly as in
 * reference/me17_protocol.c (which labels the first one "8 bytes" although 7
 * are sent). Confirm this framing on a real ECU before trusting it.
 * ------------------------------------------------------------------------ */
static bool Me17_Stub_Program(uint32_t addr, const uint8_t *data, uint32_t len)
{
    uint8_t req[2 + PROG_FRAME_BYTES], resp[16]; uint16_t rl = 0;
    uint32_t chunk = (len < PROG_FRAME_BYTES) ? len : PROG_FRAME_BYTES;

    /* First program-setup message. The reference (reference/me17_protocol.c)
     * calls this "8 bytes" but actually sends 7 (32 <addr32> Lh Lm); we send
     * the same 7. [BENCH] this framing is unconfirmed on a real ECU. */
    const uint32_t PROG_SETUP_BYTES = 7;
    req[0] = BL_PROGRAM; Put32(&req[1], addr); req[5] = (uint8_t)(len >> 24); req[6] = (uint8_t)(len >> 16);
    App_Log_Hex("TX", req, PROG_SETUP_BYTES);
    if (!Can_Isotp_Send_On(CAN_ID_REQUEST, req, PROG_SETUP_BYTES)) return false;
    Can_Isotp_Receive(resp, sizeof(resp), &rl, UDS_P2_TIMEOUT_MS);   /* interim ack (drained) */

    /* Setup2 (3 bytes): Ll chunk Ln -> expect 0x72 */
    req[0] = (uint8_t)((len >> 8) & 0xFF); req[1] = (uint8_t)(len & 0xFF); req[2] = (uint8_t)chunk;
    if (!Me17_Txrx(CAN_ID_REQUEST, req, 3, resp, sizeof(resp), &rl, UDS_P2_TIMEOUT_MS)) return false;
    if (!(rl >= 1 && resp[0] == BL_POS(BL_PROGRAM))) return false;

    /* Data frames: 32 <up to 240 bytes> -> expect 0x72 each */
    for (uint32_t off = 0; off < len; ) {
        uint32_t c = (len - off < PROG_FRAME_BYTES) ? (len - off) : PROG_FRAME_BYTES;
        req[0] = BL_PROGRAM; memcpy(&req[1], &data[off], c);
        if (!Me17_Txrx(CAN_ID_REQUEST, req, (uint16_t)(1 + c), resp, sizeof(resp), &rl, UDS_P2_TIMEOUT_MS)) return false;
        if (!(rl >= 1 && resp[0] == BL_POS(BL_PROGRAM))) return false;
        off += c;
    }
    return true;
}

/* --------------------------------------------------------------------------
 * Me17_Stub_Verify -- check one programmed block with the dual CRC-32.
 *
 * Params:
 *   addr : flash address of the block.
 *   data : the bytes that were just programmed (from the dump buffer).
 *   len  : block length.
 *
 * Wire sequence:
 *   1. TX 25 <addr32> <len b3> <len b2>   (reply drained, not checked)
 *   2. TX <len b1> <len b0>               RX 65 <crcCustom32> <crcStd32>
 *
 * The stub computes both CRCs over the flash content. The same two CRCs are
 * computed here over `data` (CRC_POLY_CUSTOM first, then CRC_POLY_STD).
 *
 * Returns true only when BOTH match. A mismatch is logged with all four
 * values. A short or non-0x65 response returns false without a log line.
 * ------------------------------------------------------------------------ */
static bool Me17_Stub_Verify(uint32_t addr, const uint8_t *data, uint32_t len)
{
    uint8_t req[7], resp[32]; uint16_t rl = 0;
    req[0] = BL_VERIFY; Put32(&req[1], addr); req[5] = (uint8_t)(len >> 24); req[6] = (uint8_t)(len >> 16);
    App_Log_Hex("TX", req, 7);
    if (!Can_Isotp_Send_On(CAN_ID_REQUEST, req, 7)) return false;
    Can_Isotp_Receive(resp, sizeof(resp), &rl, UDS_DOWNLOAD_TIMEOUT_MS);   /* interim (drained) */

    req[0] = (uint8_t)((len >> 8) & 0xFF); req[1] = (uint8_t)(len & 0xFF);
    if (!Me17_Txrx(CAN_ID_REQUEST, req, 2, resp, sizeof(resp), &rl, UDS_DOWNLOAD_TIMEOUT_MS)) return false;
    if (!(rl >= 9 && resp[0] == BL_POS(BL_VERIFY))) return false;

    uint32_t stubCrc1 = ((uint32_t)resp[1] << 24) | ((uint32_t)resp[2] << 16) | ((uint32_t)resp[3] << 8) | resp[4];
    uint32_t stubCrc2 = ((uint32_t)resp[5] << 24) | ((uint32_t)resp[6] << 16) | ((uint32_t)resp[7] << 8) | resp[8];
    uint32_t hostCrc1 = Crc32_Msb(data, len, CRC_POLY_CUSTOM);
    uint32_t hostCrc2 = Crc32_Msb(data, len, CRC_POLY_STD);
    bool ok = (hostCrc1 == stubCrc1 && hostCrc2 == stubCrc2);
    if (!ok) App_Log("Verify MISMATCH @0x%06X (custom %08X/%08X, std %08X/%08X)",
                     (unsigned)addr, (unsigned)hostCrc1, (unsigned)stubCrc1,
                     (unsigned)hostCrc2, (unsigned)stubCrc2);
    return ok;
}

/* ==========================================================================
 * WRITE -- full flash, gated by the bench values.
 * ========================================================================*/

/* --------------------------------------------------------------------------
 * Me17_Write_Dump -- flash the dump buffer back to the ECU. DESTRUCTIVE.
 *
 * Params:
 *   progress : optional callback (done, total, phase). Called once with
 *              phase "erase" before Stage A, then with "write" after every
 *              verified block. May be nullptr.
 *
 * Returns true after the final ECU reset was sent. On false the reason is
 * in Me17_Last_Status.
 *
 * Interlocks -- checked in this order, and NOTHING is sent to the ECU unless
 * all pass:
 *   1. ME17_PROTOCOL_CONFIRMED == 1 (compile-time master switch)
 *   2. an AES key is available
 *   3. the FWSBECUSEC10 stub is loaded
 *   4. the sector table is not empty
 *   5. connected, and a valid dump is in the buffer
 *   6. the dump has no placeholder blocks (Me17_Read_Placeholder_Blocks()
 *      == 0), i.e. it is not the result of a read the ECU partly refused
 *
 * Flow:
 *   Stage A : Me17_Upload_Bootloader().
 *   Stage B : for every sector that overlaps the program region
 *             [ME17_CAL_START, ME17_CAL_END):
 *               erase the sector, then program + verify it in
 *               PROG_BLOCK_BYTES (2048) steps straight from dumpBuf.
 *   Finally : 11 01 ECU reset (reply ignored).
 *
 * Caveats:
 *   - A sector is handled as a WHOLE. If it only partly overlaps the
 *     calibration region, the part outside the region is erased and
 *     reprogrammed too (with the bytes from the dump).
 *   - dumpBuf is indexed with the sector addresses; Me17_Add_Sector
 *     guarantees every sector lies inside ME17_FLASH_SIZE.
 *   - `total` for the progress callback is the size of the calibration
 *     region; `done` is clamped to it.
 *   - On ANY failure in Stage B the function returns immediately: the ECU
 *     is left erased / half programmed with the stub still running and no
 *     reset is sent. Recovery means repeating the write.
 *   - Blocking: runs in the worker task (Write_Task).
 * ------------------------------------------------------------------------ */
bool Me17_Write_Dump(Me17ProgressCb progress)
{
    /* Hard safety gate: refuse unless everything the write path needs exists. */
    if (!ME17_PROTOCOL_CONFIRMED) {
        Set_Status("WRITE BLOCKED: protocol not bench-confirmed");
        App_Log("WRITE REFUSED: ME17_PROTOCOL_CONFIRMED is 0 (see README).");
        return false;
    }
    if (!Me17_SecAccess_Key_Available()) {
        Set_Status("WRITE BLOCKED: AES key not set"); App_Log("WRITE REFUSED: AES key not set (enter it in the UI)."); return false;
    }
    if (!me17StubBlob || me17StubLen == 0) {
        Set_Status("WRITE BLOCKED: FWSBECUSEC10 stub not provided");
        App_Log("WRITE REFUSED: FWSBECUSEC10 bootloader stub not provided (upload it in the UI)."); return false;
    }
    if (me17SectorCount == 0) {
        Set_Status("WRITE BLOCKED: sector table not provided");
        App_Log("WRITE REFUSED: flash sector table not provided."); return false;
    }
    if (!connected) { Set_Status("not connected"); return false; }
    if (!dumpBuf || !hasDump) { Set_Status("no dump to write"); return false; }
    if (placeholderBlocks) {
        Set_Status("WRITE BLOCKED: dump has unreadable (placeholder) blocks");
        App_Log("WRITE REFUSED: the dump came from a read with %u refused blocks (AA BB placeholder).",
                (unsigned)placeholderBlocks);
        return false;
    }

    /* Stage A: upload + start the RAM bootloader. */
    Set_Status("stage A: uploading bootloader");
    if (progress) progress(0, ME17_FLASH_SIZE, "erase");
    if (!Me17_Upload_Bootloader()) return false;

    /* Stage B: per sector overlapping the program region (cal-only by default). */
    uint32_t regionLo = ME17_CAL_START, regionHi = ME17_CAL_END;
    uint32_t total = regionHi - regionLo, done = 0;

    for (int s = 0; s < me17SectorCount; s++) {
        uint32_t s0 = me17Sectors[s][0], s1 = me17Sectors[s][1];
        if (s1 <= regionLo || s0 >= regionHi) continue;     /* outside program region */

        Set_Status("erasing");
        if (!Me17_Stub_Erase(s0)) { Set_Status("erase failed"); return false; }

        for (uint32_t a = s0; a < s1; a += PROG_BLOCK_BYTES) {
            uint32_t len = (s1 - a < PROG_BLOCK_BYTES) ? (s1 - a) : PROG_BLOCK_BYTES;
            Set_Status("writing");
            if (!Me17_Stub_Program(a, &dumpBuf[a], len)) { Set_Status("program failed"); return false; }
            if (!Me17_Stub_Verify(a, &dumpBuf[a], len))   { Set_Status("verify (CRC) failed"); return false; }
            done += len;
            if (progress) progress(done > total ? total : done, total, "write");
        }
    }

    /* Reset the ECU to run the new image. */
    Set_Status("resetting ECU");
    { uint8_t rst[2] = { 0x11, UDS_RESET_TYPE }; Me17_Send_Drain(CAN_ID_REQUEST, rst, 2, 200); }

    Set_Status("write complete");
    App_Log("Write complete");
    return true;
}
