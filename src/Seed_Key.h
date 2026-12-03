/* ============================================================================
 * Seed_Key.h -- UDS SecurityAccess (0x27) seed -> key algorithm.
 *
 * Self-contained C port of reference/seedkey.py (clean-room reimplementation
 * of mask.dll / mahindraSeedKey.dll), validated against the real DLL over
 * 200,000 random seeds per level. Two algorithms are provided:
 *
 *   Seed_Key_Level1(seed32)                   -> 32-bit key
 *   Seed_Key_Level3(seedLo, seedHi)           -> 64-bit key
 *
 * Plus a byte-oriented helper that matches the on-the-wire layout used during
 * the UDS exchange.
 *
 * NOTE: this is the MAHINDRA-family algorithm. ME17 IKCO does NOT use it --
 * its SecurityAccess is AES-128 (see Me17_SecAccess.*). The code is kept as a
 * generic library for the generic Uds_Client (level selected by SEEDKEY_LEVEL
 * in Me17_Config.h). The functions are pure: no global state, no I/O.
 * ==========================================================================*/

#ifndef SEED_KEY_H
#define SEED_KEY_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Level 1: 32-bit seed -> 32-bit key (returns 0 when seed == 0). */
uint32_t Seed_Key_Level1(uint32_t seed);

/* Level 3: 64-bit seed (given as low/high 32-bit halves) -> 64-bit key
 * (returns 0 when the combined seed == 0). */
uint64_t Seed_Key_Level3(uint32_t seedLo, uint32_t seedHi);

/* Convenience: seed bytes -> key bytes, matching the wire byte order.
 *   seedBytes/seedLen : the seed as received in the 0x27 response
 *   keyOut            : buffer for the computed key
 *   keyLen            : expected key length (4 for level 1, 8 for level 3)
 *   level             : 1 or 3
 *   bigEndian         : 1 if seed/key are big-endian on the wire, else 0
 * Returns the number of key bytes written, or 0 on bad arguments. */
uint32_t Seed_Key_Compute_Bytes(const uint8_t *seedBytes, uint32_t seedLen,
                                uint8_t *keyOut, uint32_t keyLen,
                                int level, int bigEndian);

#ifdef __cplusplus
}
#endif

#endif /* SEED_KEY_H */
