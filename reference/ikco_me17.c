/* ============================================================================
 * ikco_me17.c  -  Portable reimplementation of three "IKCO" Bosch ME17 tunes
 *                 (Iran-Khodro) reverse-engineered from the mup.exe "Calc"
 *                 plugins: DTCR (032), O2-off (052), Misfire-Fix (078).
 *
 * This is a clean, self-contained reimplementation. It operates on an
 * in-memory copy of a full ME17 flash dump (no Windows / no host app / no
 * dongle). Drop-in ready for ESP32 firmware: only <stdint.h>/<string.h>.
 *
 * Confidence legend used in comments:
 *   [PROVEN]      taken directly from the plugin x86 disassembly
 *   [INFERRED]    deduced from code + validated against real dumps
 *   [SPECULATIVE] best interpretation, not fully proven
 *
 * Validated against real IKCO ME17 dumps on disk (1.5 MB each):
 *   10SW036978.bin, 10SW036979.bin, S10311TEST.bin, S10317TEST.bin
 * All four contain the signatures the plugins look for.
 *
 * IMPORTANT FINDING: these three plugins recompute NO ECU flash checksum.
 * The "0x10001130 helper" is NOT a checksum routine - it is the plugin->host
 * callback forwarder (export "xsub") used for a hardware/dongle gate, and the
 * 4-byte 0xAA/.. "trailer" is written into the HOST's status buffer (not the
 * dump) as the plugin->host success protocol. See FINDINGS_ikco_me17.md.
 * ==========================================================================*/

#include <stdint.h>
#include <string.h>

/* --------------------------------------------------------------------------
 * Result codes. Mirror the plugin internal "state" variable so callers can
 * map them to the same user messages the Windows app showed.
 * ------------------------------------------------------------------------ */
typedef enum {
    IKCO_OK                 = 0,  /* patched successfully                    */
    IKCO_ALREADY_DONE       = 1,  /* target already in patched state         */
    IKCO_NOT_IKCO_ME17      = 2,  /* required signatures not found           */
    IKCO_DTC_NOT_FOUND      = 3,  /* DTCR: that DTC code is not in this dump */
    IKCO_BAD_ARG            = 4   /* bad parameter (e.g. DTC code == 0)      */
} ikco_result_t;

/* --------------------------------------------------------------------------
 * Dump geometry.  [PROVEN] All three plugins scan a fixed window of the dump.
 *   DTCR / O2-off : bytes 0x20000 .. 0x22000   (the DTC / EEPROM map area)
 *   Misfire-Fix   : bytes 0x20000 .. 0x30000   (wider window)
 * The real dumps are 0x180000 (1.5 MB); any dump at least 0x30000 long works.
 * ------------------------------------------------------------------------ */
#define IKCO_SCAN_START     0x20000u
#define IKCO_DTC_SCAN_END   0x22000u   /* [PROVEN] cmp ...,0x22000 / jge     */
#define IKCO_MF_SCAN_END    0x30000u   /* [PROVEN] cmp ...,0x30000 / jge     */

/* ==========================================================================
 * Internal helpers
 * ========================================================================*/

/* [PROVEN] Locate the DTC code table and the parallel status table.
 *
 * The DTCR and O2-off plugins run a 3-phase locate over [0x20000,0x22000):
 *
 *  Phase 1: find signature  41 06 06 06           -> code_table_start
 *           find signature  23 16 64              -> code_table_end  (+1)
 *  Phase 2: find pattern     00 00 00 00 00 01 (00|01)
 *                                                 -> status_table = idx+6
 *
 * code_table holds 2-byte little-endian DTC entries starting at
 * code_table_start, and advances in step with a 1-byte-per-entry status
 * table starting at status_table. Disabling a DTC means writing 0 to its
 * status byte.                                                              */
static int ikco_locate(const uint8_t *buf, uint32_t len,
                       uint32_t *code_start, uint32_t *code_end,
                       uint32_t *status_table)
{
    uint32_t i;
    int found_sig1 = 0, found_end = 0, found_tab = 0;
    uint32_t end = (len < IKCO_DTC_SCAN_END) ? len : IKCO_DTC_SCAN_END;

    if (len <= IKCO_SCAN_START) return 0;

    /* Phase 1a: first 41 06 06 06  [PROVEN @0x10001928..] */
    for (i = IKCO_SCAN_START; i + 4 <= end; i++) {
        if (buf[i] == 0x41 && buf[i+1] == 0x06 &&
            buf[i+2] == 0x06 && buf[i+3] == 0x06) {
            *code_start = i;
            found_sig1 = 1;
            break;
        }
        /* Phase 1b in the original also watches for 23 16 64 but only AFTER
         * sig1; we fold it into the next loop. */
    }
    if (!found_sig1) return 0;

    /* Phase 1b: first 23 16 64 AFTER sig1 -> end marker [PROVEN @0x1000197c] */
    for (i = *code_start; i + 3 <= end; i++) {
        if (buf[i] == 0x23 && buf[i+1] == 0x16 && buf[i+2] == 0x64) {
            *code_end = i + 1;     /* [PROVEN] stores idx+1 */
            found_end = 1;
            break;
        }
    }
    if (!found_end) return 0;

    /* Phase 2: 00 00 00 00 00 01 (00|01) -> status table = idx+6
     * [PROVEN @0x100019e7..0x10001a66] */
    for (i = IKCO_SCAN_START; i + 7 <= end; i++) {
        if (buf[i]   == 0 && buf[i+1] == 0 && buf[i+2] == 0 &&
            buf[i+3] == 0 && buf[i+4] == 0 && buf[i+5] == 1 &&
            (buf[i+6] == 1 || buf[i+6] == 0)) {
            *status_table = i + 6;  /* [PROVEN] stores idx+6 */
            found_tab = 1;
            break;
        }
    }
    if (!found_tab) return 0;

    return 1;
}

/* [PROVEN] Disable a single 16-bit DTC code in an already-located table set.
 * Walks code entries 2 bytes at a time from code_start to code_end; the
 * status index advances +1 per entry. On the entry whose little-endian value
 * equals `code`, if the status byte is nonzero it is zeroed (disabled) and 1
 * is returned; if already zero, 2 (already removed) is returned. 0 = not
 * present in table.  (see func @0x10001a81..0x10001aff) */
static int ikco_disable_dtc(uint8_t *buf, uint32_t code_start,
                            uint32_t code_end, uint32_t status_table,
                            uint16_t code)
{
    uint8_t lo = (uint8_t)(code & 0xff);
    uint8_t hi = (uint8_t)((code >> 8) & 0xff);
    uint32_t j;
    uint32_t k = 0;             /* status index offset, +1 per entry */

    for (j = code_start; j + 1 < code_end; j += 2, k++) {
        if (buf[j] == lo && buf[j+1] == hi) {
            uint32_t s = status_table + k;
            if (buf[s] != 0) {
                buf[s] = 0;     /* [PROVEN] mov byte[...],0  -> disable DTC */
                return 1;       /* removed now */
            }
            return 2;           /* already removed */
        }
    }
    return 0;                   /* code not found in this dump */
}

/* ==========================================================================
 * PUBLIC API  (one call per tune; all operate on an in-RAM dump buffer)
 * ========================================================================*/

/* --------------------------------------------------------------------------
 * 032 - BOSCH ME17 IKCO DTC Remover.  [PROVEN]
 *
 * Original ABI (export "func"): func(param1, buf, out_msg)
 *   param1  = the DTC code (16-bit). If 0 -> "DTC code can not be zero".
 *   buf     = pointer to full dump      ([ebp+0xc])
 *   out_msg = host status/message buffer ([ebp+0x10])
 *
 * Portable form: pass the dump buffer, its length, and the DTC code to remove.
 * Removes ONE DTC per call (call repeatedly for a list).
 * ------------------------------------------------------------------------ */
ikco_result_t ikco_me17_dtc_remove(uint8_t *buf, uint32_t len, uint16_t dtc_code)
{
    uint32_t cs = 0, ce = 0, st = 0;
    int r;

    if (dtc_code == 0) return IKCO_BAD_ARG;        /* [PROVEN] zero guard */
    if (!ikco_locate(buf, len, &cs, &ce, &st))
        return IKCO_NOT_IKCO_ME17;

    r = ikco_disable_dtc(buf, cs, ce, st, dtc_code);
    if (r == 1) return IKCO_OK;
    if (r == 2) return IKCO_ALREADY_DONE;
    return IKCO_DTC_NOT_FOUND;
}

/* --------------------------------------------------------------------------
 * 052 - Bosch ME17 IKCO O2 Off.  [PROVEN]
 *
 * Same table-locate as DTCR, but with a FIXED built-in list of 9 O2/lambda
 * related DTC codes (no user parameter). Disables every one it finds.
 * [PROVEN] code list @0x100011be..0x100011fd, count=9 @ [ebp-0x24].
 * ------------------------------------------------------------------------ */
ikco_result_t ikco_me17_o2_off(uint8_t *buf, uint32_t len)
{
    /* [PROVEN] the nine O2/lambda DTC codes the plugin targets */
    static const uint16_t O2_CODES[9] = {
        0x0036, 0x0037, 0x0038, 0x0054,
        0x0136, 0x0137, 0x0138, 0x0139,
        0x0420
    };
    uint32_t cs = 0, ce = 0, st = 0;
    int any = 0, i;

    if (!ikco_locate(buf, len, &cs, &ce, &st))
        return IKCO_NOT_IKCO_ME17;

    /* The plugin walks the table once and, for each code in the list that is
     * present AND still enabled, zeroes its status byte (-> state 3). We do
     * the same: disable each code we find that is still enabled. */
    for (i = 0; i < 9; i++) {
        int r = ikco_disable_dtc(buf, cs, ce, st, O2_CODES[i]);
        if (r == 1) any = 1;       /* at least one newly disabled */
    }

    return any ? IKCO_OK : IKCO_ALREADY_DONE;
}

/* --------------------------------------------------------------------------
 * 078 - Bosch ME17 IKCO Misfire Fix.  [PROVEN]
 *
 * Scans [0x20000,0x30000) for signature  9A 19 FF FF . At the match:
 *   v1 = little-endian word at +4 (bytes [+4],[+5])
 *   v2 = little-endian word at +6 (bytes [+6],[+7])
 * If v1 < v2 the two 16-bit words are SWAPPED in place (so the larger value
 * ends up first). This reorders a misfire threshold/limit pair, effectively
 * disabling the misfire fault. If v1 >= v2 it is already fixed.
 * [PROVEN] func @0x1000124e..0x100012e6.
 * ------------------------------------------------------------------------ */
ikco_result_t ikco_me17_misfire_fix(uint8_t *buf, uint32_t len)
{
    uint32_t i;
    uint32_t end = (len < IKCO_MF_SCAN_END) ? len : IKCO_MF_SCAN_END;

    if (len <= IKCO_SCAN_START) return IKCO_NOT_IKCO_ME17;

    for (i = IKCO_SCAN_START; i + 8 <= end; i++) {
        if (buf[i]   == 0x9a && buf[i+1] == 0x19 &&
            buf[i+2] == 0xff && buf[i+3] == 0xff) {
            uint16_t v1 = (uint16_t)(buf[i+4] | (buf[i+5] << 8)); /* word@+4 */
            uint16_t v2 = (uint16_t)(buf[i+6] | (buf[i+7] << 8)); /* word@+6 */
            if (v1 < v2) {
                /* swap the two words [PROVEN byte-for-byte] */
                uint8_t b4 = buf[i+4], b5 = buf[i+5];
                buf[i+4] = buf[i+6];
                buf[i+5] = buf[i+7];
                buf[i+6] = b4;
                buf[i+7] = b5;
                return IKCO_OK;
            }
            return IKCO_ALREADY_DONE;   /* v1 >= v2: already fixed */
        }
    }
    return IKCO_NOT_IKCO_ME17;          /* signature not found */
}

/* ==========================================================================
 * OPTIONAL: tiny self-test harness (host build only).
 * Build:  cc -DIKCO_ME17_MAIN ikco_me17.c -o ikco_me17
 * Run:    ./ikco_me17 dump.bin misfire
 *         ./ikco_me17 dump.bin o2
 *         ./ikco_me17 dump.bin dtc 0x0036
 * Writes "<dump>.patched". Not compiled into ESP32 firmware.
 * ========================================================================*/
#ifdef IKCO_ME17_MAIN
#include <stdio.h>
#include <stdlib.h>
int main(int argc, char **argv)
{
    if (argc < 3) { fprintf(stderr,"usage: %s dump.bin dtc|o2|misfire [code]\n",argv[0]); return 2; }
    FILE *f = fopen(argv[1],"rb"); if(!f){perror("open");return 1;}
    fseek(f,0,SEEK_END); long n=ftell(f); fseek(f,0,SEEK_SET);
    uint8_t *b = (uint8_t*)malloc(n); fread(b,1,n,f); fclose(f);
    ikco_result_t r;
    if (!strcmp(argv[2],"dtc"))          r = ikco_me17_dtc_remove(b,(uint32_t)n,(uint16_t)strtol(argv[3],0,0));
    else if (!strcmp(argv[2],"o2"))      r = ikco_me17_o2_off(b,(uint32_t)n);
    else if (!strcmp(argv[2],"misfire")) r = ikco_me17_misfire_fix(b,(uint32_t)n);
    else { fprintf(stderr,"unknown op\n"); return 2; }
    printf("result = %d\n", r);
    if (r==IKCO_OK) {
        char out[512]; snprintf(out,sizeof out,"%s.patched",argv[1]);
        FILE *o=fopen(out,"wb"); fwrite(b,1,n,o); fclose(o);
        printf("wrote %s\n", out);
    }
    free(b); return 0;
}
#endif
