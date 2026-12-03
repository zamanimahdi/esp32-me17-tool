/* ============================================================================
 * Me17_Tune.cpp -- implementation of the three IKCO ME17 tune transforms.
 *
 * Ported verbatim (logic-for-logic) from reference/ikco_me17.c. See that file
 * and reference/FINDINGS_ikco_me17.md for the full reverse-engineering notes
 * and the [PROVEN] disassembly addresses. Confidence tags from the original
 * are preserved in the comments.
 * ==========================================================================*/

#include "Me17_Tune.h"
#include "Me17_Config.h"
#include <string.h>

/* --------------------------------------------------------------------------
 * Locate_Tables -- find the DTC code table and the parallel status table.
 * [PROVEN] 3-phase locate over [IKCO_SCAN_START, IKCO_DTC_SCAN_END):
 *   Phase 1a: first  41 06 06 06            -> codeStart
 *   Phase 1b: first  23 16 64 after that    -> codeEnd (idx + 1)
 *   Phase 2 : first  00 00 00 00 00 01 (00|01) -> statusTable = idx + 6
 * The code table holds 2-byte little-endian DTC entries from codeStart, in
 * lock-step with a 1-byte-per-entry status table from statusTable. Disabling a
 * DTC means writing 0 to its status byte. Returns 1 on success, 0 otherwise.
 *
 * Params:
 *   buf, len    : the dump (read-only here). Scanning stops at
 *                 min(len, IKCO_DTC_SCAN_END).
 *   codeStart   : out -- offset of the first DTC code entry.
 *   codeEnd     : out -- offset just past the code-table end marker.
 *   statusTable : out -- offset of the first status byte.
 *
 * All three signatures must be found; the out-params are only valid when 1
 * is returned. A dump shorter than IKCO_SCAN_START returns 0 immediately.
 * ------------------------------------------------------------------------ */
static int Locate_Tables(const uint8_t *buf, uint32_t len,
                         uint32_t *codeStart, uint32_t *codeEnd,
                         uint32_t *statusTable)
{
    uint32_t i;
    int foundSig1 = 0, foundEnd = 0, foundTab = 0;
    uint32_t end = (len < IKCO_DTC_SCAN_END) ? len : IKCO_DTC_SCAN_END;

    if (len <= IKCO_SCAN_START) return 0;

    /* Phase 1a: first 41 06 06 06  [PROVEN @0x10001928..] */
    for (i = IKCO_SCAN_START; i + 4 <= end; i++) {
        if (buf[i] == 0x41 && buf[i + 1] == 0x06 &&
            buf[i + 2] == 0x06 && buf[i + 3] == 0x06) {
            *codeStart = i;
            foundSig1 = 1;
            break;
        }
    }
    if (!foundSig1) return 0;

    /* Phase 1b: first 23 16 64 AFTER sig1 -> end marker [PROVEN @0x1000197c] */
    for (i = *codeStart; i + 3 <= end; i++) {
        if (buf[i] == 0x23 && buf[i + 1] == 0x16 && buf[i + 2] == 0x64) {
            *codeEnd = i + 1;            /* [PROVEN] stores idx + 1 */
            foundEnd = 1;
            break;
        }
    }
    if (!foundEnd) return 0;

    /* Phase 2: 00 00 00 00 00 01 (00|01) -> statusTable = idx + 6
     * [PROVEN @0x100019e7..0x10001a66] */
    for (i = IKCO_SCAN_START; i + 7 <= end; i++) {
        if (buf[i] == 0 && buf[i + 1] == 0 && buf[i + 2] == 0 &&
            buf[i + 3] == 0 && buf[i + 4] == 0 && buf[i + 5] == 1 &&
            (buf[i + 6] == 1 || buf[i + 6] == 0)) {
            *statusTable = i + 6;        /* [PROVEN] stores idx + 6 */
            foundTab = 1;
            break;
        }
    }
    if (!foundTab) return 0;

    return 1;
}

/* --------------------------------------------------------------------------
 * Disable_Dtc -- disable a single 16-bit DTC in an already-located table set.
 * [PROVEN] Walks code entries 2 bytes at a time from codeStart to codeEnd; the
 * status index advances +1 per entry. On the entry whose little-endian value
 * equals `code`: if its status byte is nonzero it is zeroed (disabled) and 1
 * is returned; if already zero, 2 (already removed). 0 = not present.
 * (func @0x10001a81..0x10001aff)
 *
 * Params:
 *   buf         : the dump; exactly one status byte may be modified.
 *   codeStart, codeEnd, statusTable : offsets from Locate_Tables.
 *   code        : 16-bit DTC value as stored in the table (e.g. 0x0420 for
 *                 P0420).
 *
 * Only the FIRST matching entry is handled. The status offset is not
 * range-checked against the buffer length; it relies on the table layout
 * found by Locate_Tables.
 * ------------------------------------------------------------------------ */
static int Disable_Dtc(uint8_t *buf, uint32_t codeStart, uint32_t codeEnd,
                       uint32_t statusTable, uint16_t code)
{
    uint8_t lo = (uint8_t)(code & 0xff);
    uint8_t hi = (uint8_t)((code >> 8) & 0xff);
    uint32_t j;
    uint32_t k = 0;                      /* status index offset, +1 per entry */

    for (j = codeStart; j + 1 < codeEnd; j += 2, k++) {
        if (buf[j] == lo && buf[j + 1] == hi) {
            uint32_t s = statusTable + k;
            if (buf[s] != 0) {
                buf[s] = 0;              /* [PROVEN] disable the DTC */
                return 1;                /* removed now */
            }
            return 2;                    /* already removed */
        }
    }
    return 0;                            /* code not found in this dump */
}

/* --------------------------------------------------------------------------
 * 032 - DTC Remover.  [PROVEN]
 * Removes ONE DTC per call; call repeatedly to clear a list of codes.
 *
 * Params:
 *   buf, len : the dump, patched in place (one byte at most).
 *   dtcCode  : 16-bit code to disable; 0 is rejected.
 *
 * Returns:
 *   TUNE_OK            status byte cleared now.
 *   TUNE_ALREADY_DONE  code found, status byte was already 0.
 *   TUNE_DTC_NOT_FOUND tables found, but this code is not in them.
 *   TUNE_NOT_IKCO_ME17 table signatures not found (wrong / damaged dump).
 *   TUNE_BAD_ARG       dtcCode == 0.
 * ------------------------------------------------------------------------ */
tuneResult_t Tune_Apply_Dtc_Remove(uint8_t *buf, uint32_t len, uint16_t dtcCode)
{
    uint32_t codeStart = 0, codeEnd = 0, statusTable = 0;
    int r;

    if (dtcCode == 0) return TUNE_BAD_ARG;              /* [PROVEN] zero guard */
    if (!Locate_Tables(buf, len, &codeStart, &codeEnd, &statusTable))
        return TUNE_NOT_IKCO_ME17;

    r = Disable_Dtc(buf, codeStart, codeEnd, statusTable, dtcCode);
    if (r == 1) return TUNE_OK;
    if (r == 2) return TUNE_ALREADY_DONE;
    return TUNE_DTC_NOT_FOUND;
}

/* --------------------------------------------------------------------------
 * 052 - O2 Off.  [PROVEN]
 * Same table-locate as DTCR, with a FIXED built-in list of 9 O2/lambda DTC
 * codes (no user parameter). Disables every one it finds still enabled.
 * [PROVEN] code list @0x100011be..0x100011fd, count = 9.
 *
 * Params:
 *   buf, len : the dump, patched in place (up to 9 status bytes).
 *
 * Returns:
 *   TUNE_OK            at least one of the 9 codes was disabled now.
 *   TUNE_ALREADY_DONE  nothing changed -- every code was already disabled OR
 *                      is absent from this dump (the two are not told apart).
 *   TUNE_NOT_IKCO_ME17 table signatures not found.
 * ------------------------------------------------------------------------ */
tuneResult_t Tune_Apply_O2_Off(uint8_t *buf, uint32_t len)
{
    static const uint16_t O2_CODES[9] = {
        0x0036, 0x0037, 0x0038, 0x0054,
        0x0136, 0x0137, 0x0138, 0x0139,
        0x0420
    };
    uint32_t codeStart = 0, codeEnd = 0, statusTable = 0;
    int any = 0, i;

    if (!Locate_Tables(buf, len, &codeStart, &codeEnd, &statusTable))
        return TUNE_NOT_IKCO_ME17;

    for (i = 0; i < 9; i++) {
        int r = Disable_Dtc(buf, codeStart, codeEnd, statusTable, O2_CODES[i]);
        if (r == 1) any = 1;             /* at least one newly disabled */
    }

    return any ? TUNE_OK : TUNE_ALREADY_DONE;
}

/* --------------------------------------------------------------------------
 * 078 - Misfire Fix.  [PROVEN]
 * Scans [IKCO_SCAN_START, IKCO_MF_SCAN_END) for signature 9A 19 FF FF. At the
 * match: v1 = LE word @+4, v2 = LE word @+6. If v1 < v2 swap the two words so
 * the larger is first (disables misfire detection); else already fixed.
 * [PROVEN] func @0x1000124e..0x100012e6.
 *
 * Params:
 *   buf, len : the dump, patched in place (4 bytes at most).
 *
 * Returns:
 *   TUNE_OK            the two words were swapped now.
 *   TUNE_ALREADY_DONE  first word is already >= second word.
 *   TUNE_NOT_IKCO_ME17 signature not found (or dump too short).
 *
 * Only the FIRST occurrence of the signature is examined.
 * ------------------------------------------------------------------------ */
tuneResult_t Tune_Apply_Misfire_Fix(uint8_t *buf, uint32_t len)
{
    uint32_t i;
    uint32_t end = (len < IKCO_MF_SCAN_END) ? len : IKCO_MF_SCAN_END;

    if (len <= IKCO_SCAN_START) return TUNE_NOT_IKCO_ME17;

    for (i = IKCO_SCAN_START; i + 8 <= end; i++) {
        if (buf[i] == 0x9a && buf[i + 1] == 0x19 &&
            buf[i + 2] == 0xff && buf[i + 3] == 0xff) {
            uint16_t v1 = (uint16_t)(buf[i + 4] | (buf[i + 5] << 8)); /* word@+4 */
            uint16_t v2 = (uint16_t)(buf[i + 6] | (buf[i + 7] << 8)); /* word@+6 */
            if (v1 < v2) {
                uint8_t b4 = buf[i + 4], b5 = buf[i + 5];
                buf[i + 4] = buf[i + 6];
                buf[i + 5] = buf[i + 7];
                buf[i + 6] = b4;
                buf[i + 7] = b5;
                return TUNE_OK;
            }
            return TUNE_ALREADY_DONE;    /* v1 >= v2: already fixed */
        }
    }
    return TUNE_NOT_IKCO_ME17;           /* signature not found */
}

/* --------------------------------------------------------------------------
 * Tune_Result_Text -- map a result code to a short English message.
 *
 * Returns a constant string (never nullptr). The text is embedded as-is in
 * the /api/tune JSON reply, so it must not contain '"' or '\' characters.
 * ------------------------------------------------------------------------ */
const char *Tune_Result_Text(tuneResult_t result)
{
    switch (result) {
        case TUNE_OK:            return "OK (patched)";
        case TUNE_ALREADY_DONE:  return "already applied";
        case TUNE_NOT_IKCO_ME17: return "not an IKCO ME17 dump (signatures not found)";
        case TUNE_DTC_NOT_FOUND: return "DTC code not present in this dump";
        case TUNE_BAD_ARG:       return "bad argument (DTC code cannot be zero)";
        default:                 return "unknown result";
    }
}
