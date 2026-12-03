/* ============================================================================
 * Me17_Tune.h -- the three IKCO Bosch ME17 tune transforms.
 *
 * Direct port of reference/ikco_me17.c (reverse-engineered, byte-exact, and
 * validated against 4 real 1.5 MB dumps). The logic is unchanged; only the
 * identifiers were renamed to this project's convention:
 *   Functions  Each_Word_Capitalized  (e.g. Tune_Apply_O2_Off)
 *   Variables  lowerCamelCase         (e.g. codeStart, statusTable)
 *
 * Each transform operates in place on an in-RAM copy of the full dump buffer.
 * IMPORTANT: none of these recomputes an ECU flash checksum (PROVEN); if the
 * ME17 needs a checksum before flashing, that happens in Me17_Flash per the
 * protocol spec, not here.
 * ==========================================================================*/

#ifndef ME17_TUNE_H
#define ME17_TUNE_H

#include <stdint.h>

/* Result codes mirror the original plugin "state" values so the UI can show
 * the same meanings the Windows tool did. */
typedef enum {
    TUNE_OK            = 0,   /* patched successfully                         */
    TUNE_ALREADY_DONE  = 1,   /* target already in the patched state          */
    TUNE_NOT_IKCO_ME17 = 2,   /* required signatures not found in the dump    */
    TUNE_DTC_NOT_FOUND = 3,   /* DTCR: that DTC code is not present            */
    TUNE_BAD_ARG       = 4    /* bad parameter (e.g. DTC code == 0)           */
} tuneResult_t;

/* All three transforms take the full dump (`buf`, `len` bytes) and patch it
 * in place. They never touch anything outside the dump buffer and send
 * nothing to the ECU. */

/* 032 - DTC Remover. Removes ONE 16-bit DTC per call (call once per code).
 * `dtcCode` must be non-zero. Clears the code's status byte.
 * Returns TUNE_OK / TUNE_ALREADY_DONE / TUNE_DTC_NOT_FOUND /
 * TUNE_NOT_IKCO_ME17 / TUNE_BAD_ARG. */
tuneResult_t Tune_Apply_Dtc_Remove(uint8_t *buf, uint32_t len, uint16_t dtcCode);

/* 052 - O2 Off. Disables a fixed built-in list of 9 lambda/O2 DTC codes.
 * Returns TUNE_OK if at least one was disabled now, TUNE_ALREADY_DONE if
 * nothing changed, TUNE_NOT_IKCO_ME17 if the tables were not found. */
tuneResult_t Tune_Apply_O2_Off(uint8_t *buf, uint32_t len);

/* 078 - Misfire Fix. Swaps the misfire threshold word pair to disable it.
 * Returns TUNE_OK / TUNE_ALREADY_DONE / TUNE_NOT_IKCO_ME17. */
tuneResult_t Tune_Apply_Misfire_Fix(uint8_t *buf, uint32_t len);

/* Map a tuneResult_t to a short human-readable message for logs / the UI. */
const char *Tune_Result_Text(tuneResult_t result);

#endif /* ME17_TUNE_H */
