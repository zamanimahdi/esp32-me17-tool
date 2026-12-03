/* ============================================================================
 * Seed_Key.cpp -- C port of reference/seedkey.py.
 *
 * Faithful, logic-for-logic translation of the clean-room Python, which was
 * itself validated byte-for-byte against the real mask.dll. The custom rotate
 * helpers reproduce the DLL's x86 shift-count masking exactly; see the Python
 * comments for the disassembly addresses.
 * ==========================================================================*/

#include "Seed_Key.h"

/* --------------------------------------------------------------------------
 * Constant tables (extracted verbatim from mask.dll via seedkey.py).
 * ------------------------------------------------------------------------ */
static const uint32_t TABLE16[16] = {
    0xF549506A, 0x47152AB0, 0x2E31DA76, 0x53266FE2,
    0x874318C0, 0x2FE296BF, 0xCB84F0FE, 0xE806EC53,
    0x018F28ED, 0x487E89DE, 0xCDC1B660, 0xFC0829D3,
    0x847FCE7C, 0x17E8DD4D, 0xC666FF1C, 0xBDC5DBE9,
};

static const uint32_t SBOX[256] = {
    0xCDCC44AD, 0x4709A45C, 0xFDD05B8C, 0xA034C50B, 0x4E3F6FD3, 0xDB31B79B, 0xE66108D4, 0x942FDDF0,
    0xC0A1E39C, 0xE856356A, 0x1F05631B, 0x908B0944, 0x49357431, 0xE17D0E7D, 0xB31B46AF, 0x2BCF9D65,
    0x6F6F215B, 0xC4E48957, 0x20E79E63, 0xABABF122, 0xB925F0A4, 0xF0785F02, 0x4F7AF3F5, 0x30EC3B29,
    0x63E50064, 0xEB8DDA5E, 0xD4517D00, 0xCE063AB9, 0x4CA8EC66, 0xEE87EF14, 0x39BBDF5A, 0x98F41020,
    0xE844B324, 0x66AF03F3, 0x403FD5CB, 0x12D73F2D, 0x142DEC9D, 0x7FF8454B, 0x18737DF4, 0x79D8080D,
    0xF0D4ED45, 0x8B19F5B4, 0x2744C246, 0xEE6FEBB4, 0x657FA6BB, 0x35479CE8, 0x7BBFFBFF, 0x450BAE91,
    0xF13340CA, 0xA9540109, 0xF30FD0C5, 0x6C7BF9B5, 0xCFFFF991, 0xE9D05EC6, 0x37F1E734, 0x2A885C7B,
    0xFCAFA810, 0xE6163386, 0x9F58376C, 0xF47724F9, 0xA85946D3, 0xA6E00B26, 0xBC0E54CF, 0xBA6B914F,
    0x3445323F, 0x11822D39, 0xF5D66C08, 0x732B39F7, 0x3A33A847, 0xBFF29266, 0x97A67FC7, 0x6076130C,
    0xACAEE3E7, 0xAD978FDD, 0xA5F391CA, 0xC4D793A6, 0x13F8DE67, 0xE0A14D72, 0xA432D2C3, 0x370D8EAB,
    0xF1F77D3A, 0xBB23EBD8, 0x41AACDCF, 0x2D668A8C, 0x8A5FD9AC, 0x123F8795, 0xA581AA1C, 0x3F94A12F,
    0x71F55259, 0x4A91A903, 0xB4AC4257, 0x1D84ECE1, 0xDC5BCC49, 0xEC01332F, 0x7E04E374, 0xA36EE85C,
    0x9A77271B, 0x1ACA79BB, 0xB1C5D41A, 0x3820A25E, 0xDC410F27, 0x754929A2, 0xCCB7CDA6, 0x1051AE06,
    0x3266E2BC, 0xE23E6F3C, 0x3EEFC769, 0x8FFCB1B1, 0x3B9D8408, 0xE7D840BA, 0xAF965884, 0x3CB2CFFE,
    0xEDD68087, 0x9B839ABC, 0x8DC8CE43, 0x3E316769, 0x4D01AA1B, 0xFD3E1212, 0x40A88E30, 0x57FC2051,
    0x97774857, 0x3BD679DA, 0x7C3DF001, 0x4C2B1A62, 0xC0F27F62, 0xF8B8684D, 0x56659339, 0xF9A8DB20,
    0xEF32F810, 0xFF02C6CA, 0x5526D521, 0xA71CFE65, 0xCDB66BD3, 0xD3C8D704, 0x18ABCAA3, 0x2516E0BC,
    0xB7DFDB23, 0xF71ECCD4, 0xD34184B5, 0x34868ECF, 0xEDDEC9AC, 0xD2B1A352, 0x573A37EB, 0x3079BBBA,
    0xA3CD3103, 0x7C1052A1, 0x5673B92E, 0xDF70399E, 0xE189392E, 0x744FFEED, 0x4954AF94, 0xA39C7FE3,
    0x379AE82A, 0x9DB0B4A4, 0x510EB251, 0x4321FA4F, 0xA439AC3B, 0x1EDBD29F, 0xA257A930, 0xA3A6FECA,
    0x5375637D, 0x1B65AB6D, 0x62C09DDC, 0xB14E2101, 0x1278C4C7, 0xE2D02410, 0x87350CB8, 0xBA13721C,
    0xFE066302, 0x24AC1ECD, 0x826A0050, 0xCADB40D7, 0xCD20ACF0, 0x1D448341, 0xF7BE82C9, 0x6EB6F577,
    0x89ED3E60, 0xD614E39B, 0xF656834E, 0x7BCBB2F0, 0x94EE6403, 0x7FC614D3, 0x11904C94, 0xEF601D04,
    0xD217CE8D, 0x504C286B, 0x38F022F8, 0xB0C44C67, 0xB39C9E57, 0x17E8403C, 0xDCE7768B, 0x1F0F69C0,
    0xA5F4CB47, 0xFC5F7A46, 0x8FB747DA, 0xAF063DA2, 0x7C9814EA, 0x24290A8B, 0x58A88EBB, 0xB5E54DDB,
    0xE6F9A1C9, 0x703DAA55, 0x95EF92DF, 0x595ED44A, 0x16552CC8, 0x2B747059, 0x662610D1, 0x328BE27F,
    0x7DD29C36, 0xA5FF8C98, 0x38AA86B8, 0xA7765949, 0x56B5C495, 0x54A05334, 0x1B480216, 0x48339FC6,
    0xA6274199, 0x445171E9, 0x2736FCC9, 0x44A468D2, 0x76ED4B20, 0x65B48559, 0x1308521A, 0xC4D27CE7,
    0xB8EF54C6, 0x47CD8908, 0xA17B2F67, 0xE4088DA1, 0xC480B792, 0xAFF5B3EE, 0x2A6DFD68, 0x19BB5062,
    0x42CB6F28, 0x7E86811A, 0x19819940, 0x3D560926, 0x1B77BD54, 0x27F673D0, 0xC00D84D3, 0x27128926,
    0xFAFF6311, 0xB8B2CD2E, 0x792226DE, 0x4BB270D9, 0xEBC71624, 0xF6E1ED2F, 0x9432A2BC, 0xB1DD04AD,
    0xB2FDA210, 0xAE08F7D1, 0x547BDEDE, 0x93E5065B, 0x9E06C0C9, 0x5EDC92AC, 0x8D771DBD, 0xA799B197,
};

/* --------------------------------------------------------------------------
 * Low-level "rotate within width" helpers -- faithful to the DLL, which does
 * NOT use a plain ROL/ROR but (value << shift) | (value >> (width - shift))
 * with x86 shift-count masking (& 0x1F for 32-bit, & 0x3F for 64-bit).
 *
 * Common parameters of the four helpers:
 *   value : the word to rotate.
 *   shift : rotate distance. In this algorithm it is always a 4-bit nibble
 *           (0..15) taken from the data itself.
 *   width : nominal word width (always 32 or 64 here); only used to derive
 *           the opposite shift (width - shift).
 * With shift == 0 the masked opposite shift is also 0, so the result is
 * value | value == value, exactly as in the DLL.
 * ------------------------------------------------------------------------ */

/* Rotate a 32-bit word LEFT by `shift` bits (DLL-exact, see block above). */
static uint32_t Rotate_Left_32(uint32_t value, uint32_t shift, uint32_t width)
{
    uint32_t left  = value << (shift & 0x1F);
    uint32_t right = value >> ((width - shift) & 0x1F);
    return left | right;
}

/* Rotate a 32-bit word RIGHT by `shift` bits (DLL-exact). */
static uint32_t Rotate_Right_32(uint32_t value, uint32_t shift, uint32_t width)
{
    uint32_t right = value >> (shift & 0x1F);
    uint32_t left  = value << ((width - shift) & 0x1F);
    return right | left;
}

/* Rotate a 64-bit word LEFT by `shift` bits (DLL-exact, 6-bit count mask). */
static uint64_t Rotate_Left_64(uint64_t value, uint32_t shift, uint32_t width)
{
    uint64_t left  = value << (shift & 0x3F);
    uint64_t right = value >> ((width - shift) & 0x3F);
    return left | right;
}

/* Rotate a 64-bit word RIGHT by `shift` bits (DLL-exact, 6-bit count mask). */
static uint64_t Rotate_Right_64(uint64_t value, uint32_t shift, uint32_t width)
{
    uint64_t right = value >> (shift & 0x3F);
    uint64_t left  = value << ((width - shift) & 0x3F);
    return right | left;
}

/* ==========================================================================
 * Level 1
 * ========================================================================*/

/* --------------------------------------------------------------------------
 * Rotate_Level1 -- data-dependent rotation that finishes the level-1 key.
 *
 * Params:
 *   x : TABLE16[seed & 0x0F] ^ seed.
 *
 * The rotate distance is bits 16..19 of x. A distance of 0 returns x
 * unchanged. Otherwise the top bit of x picks the direction: set -> rotate
 * right, clear -> rotate left.
 * ------------------------------------------------------------------------ */
static uint32_t Rotate_Level1(uint32_t x)        /* _rotateLevel1 @0x669412ED */
{
    uint32_t nib = (x & 0x000F0000u) >> 16;
    if (nib == 0) return x;
    if (x & 0x80000000u) return Rotate_Right_32(x, nib, 32);
    return Rotate_Left_32(x, nib, 32);
}

/* --------------------------------------------------------------------------
 * Seed_Key_Level1 -- 32-bit seed -> 32-bit key (Mahindra family, level 1).
 *
 * Params:
 *   seed : the 4-byte seed from the 0x67 response, as a host-order integer.
 *
 * Returns the key as a host-order integer, or 0 when seed == 0 (a zero seed
 * means "already unlocked", so no key is needed).
 *
 * Algorithm: XOR the seed with TABLE16[seed & 0x0F], then Rotate_Level1.
 * ------------------------------------------------------------------------ */
uint32_t Seed_Key_Level1(uint32_t seed)          /* generateKeyLevel1 @0x66941280 */
{
    uint32_t idx, x;
    if (seed == 0) return 0;
    idx = seed & 0x0F;
    x = TABLE16[idx] ^ seed;
    return Rotate_Level1(x);
}

/* ==========================================================================
 * Level 3 helpers
 * ========================================================================*/

/* --------------------------------------------------------------------------
 * Find_Largest_Byte -- largest of the 8 bytes of the 64-bit seed.
 * The result is used as a bit mask by Seed_Separate_Left_Right.
 * ------------------------------------------------------------------------ */
static uint8_t Find_Largest_Byte(uint64_t value64)   /* _findLargestByte @0x669415D6 */
{
    uint8_t largest = 0;
    for (int i = 0; i < 8; i++) {
        uint8_t b = (uint8_t)((value64 >> (i * 8)) & 0xFF);
        if (largest < b) largest = b;
    }
    return largest;
}

/* --------------------------------------------------------------------------
 * Seed_Separate_Left_Right -- split the 8 seed bytes into two 32-bit words.
 * _seedSeparateLeftRight @0x6694167E. Writes right32 and left32 out-params to
 * match the DLL's (eax = right, edx = left).
 *
 * Params:
 *   value64  : the 64-bit seed.
 *   largest  : Find_Largest_Byte(value64); bit k decides the group of byte k.
 *   rightOut : receives the word packed from the "bit clear" group.
 *   leftOut  : receives the word packed from the "bit set" group.
 *
 * Steps (numbered in the body):
 *   1. Reverse the byte order of the seed.
 *   2. Byte k goes to the "set" group when bit k of `largest` is 1, else to
 *      the "clear" group. Each group holds at most 4 bytes; bits18 records
 *      which bytes were consumed.
 *   3. If the groups are uneven, the smaller one is topped up with the bytes
 *      that were not consumed in step 2, so both end up with 4 bytes.
 *   4. Each group is packed big-endian into one 32-bit word.
 * ------------------------------------------------------------------------ */
static void Seed_Separate_Left_Right(uint64_t value64, uint8_t largest,
                                     uint32_t *rightOut, uint32_t *leftOut)
{
    uint8_t rev[8];
    uint8_t setSlots[8] = {0, 0, 0, 0, 0, 0, 0, 0};
    uint32_t cntHi = 0, cntLo = 0, bits18 = 0;
    uint32_t left = 0, right = 0;
    int k;

    /* Step 1: reverse byte order -> rev[k] = byte (7 - k) */
    for (k = 0; k < 8; k++)
        rev[k] = (uint8_t)((value64 >> ((7 - k) * 8)) & 0xFF);

    /* Step 2: distribute bytes where bit k of `largest` is set */
    for (k = 0; k < 8; k++) {
        if (largest & (1u << k)) {
            if (cntHi <= 3) { setSlots[cntHi] = rev[k]; bits18 |= (1u << k); cntHi++; }
        } else {
            if (cntLo <= 3) { setSlots[cntLo + 4] = rev[k]; bits18 |= (1u << k); cntLo++; }
        }
    }

    /* Step 3: fill the smaller group with the still-unconsumed bytes */
    if (cntLo != cntHi) {
        if (cntLo < cntHi) {
            for (k = 0; k < 8; k++)
                if (((bits18 >> k) & 1) == 0 && cntLo <= 3) {
                    setSlots[cntLo + 4] = rev[k]; bits18 |= (1u << k); cntLo++;
                }
        } else {
            for (k = 0; k < 8; k++)
                if (((bits18 >> k) & 1) == 0 && cntHi <= 3) {
                    setSlots[cntHi] = rev[k]; bits18 |= (1u << k); cntHi++;
                }
        }
    }

    /* Step 4: pack slots 0..3 -> left, slots 4..7 -> right, big-endian */
    for (k = 0; k < 4; k++) {
        left  |= (uint32_t)setSlots[k]     << ((3 - k) * 8);
        right |= (uint32_t)setSlots[k + 4] << ((3 - k) * 8);
    }
    *rightOut = right;
    *leftOut = left;
}

/* --------------------------------------------------------------------------
 * Rotate_Level3 -- rotate the two half-words by amounts taken from themselves.
 * _rotateLevel3 @0x6694194F. a = arg_4h, b = arg_8h; out = (procRight, procLeft).
 *
 * Params:
 *   a            : first word  (the caller passes `left`).
 *   b            : second word (the caller passes `right`).
 *   procRightOut : receives rotated b.
 *   procLeftOut  : receives rotated a.
 *
 * a is rotated by its low nibble, direction chosen by bit 15 of a.
 * b is rotated by bits 24..27, direction chosen by bit 23 of b.
 * (Set bit -> rotate right, clear bit -> rotate left.)
 * ------------------------------------------------------------------------ */
static void Rotate_Level3(uint32_t a, uint32_t b,
                          uint32_t *procRightOut, uint32_t *procLeftOut)
{
    uint32_t dh = a & 0x0F;
    uint32_t eh = (b & 0x0F000000u) >> 24;
    uint32_t rA = (a & 0x8000u)   ? Rotate_Right_32(a, dh, 32) : Rotate_Left_32(a, dh, 32);
    uint32_t rB = (b & 0x800000u) ? Rotate_Right_32(b, eh, 32) : Rotate_Left_32(b, eh, 32);
    *procRightOut = rB;   /* DLL returns eax = rotated b */
    *procLeftOut = rA;    /* DLL returns edx = rotated a */
}

/* --------------------------------------------------------------------------
 * Rotate_Level3_64 -- eight chained data-dependent rotations of the seed.
 *
 * For byte positions 7 down to 0 (most significant first): take the low
 * nibble of that byte as the distance and its top bit as the direction (set
 * -> right, clear -> left), and rotate the whole 64-bit value. Each round
 * reads the value produced by the previous round, not the original seed.
 * ------------------------------------------------------------------------ */
static uint64_t Rotate_Level3_64(uint64_t v)     /* _rotateLevel3_uint64 @0x66941A10 */
{
    for (int i = 0; i < 8; i++) {
        uint32_t shift = (uint32_t)((7 - i) * 8);
        uint32_t nib = (uint32_t)((v >> shift) & 0x0F);
        if (v & ((uint64_t)0x80 << shift))
            v = Rotate_Right_64(v, nib, 64);
        else
            v = Rotate_Left_64(v, nib, 64);
    }
    return v;
}

/* --------------------------------------------------------------------------
 * Find_Data_Mask -- derive a 32-bit mask from the S-box.
 *
 * Params:
 *   x : selector; only its top byte is used, as the SBOX index.
 *
 * The SBOX entry is rotated by its own bits 24..27; bit 7 of the entry picks
 * the direction (set -> right, clear -> left). Returns the rotated entry.
 * ------------------------------------------------------------------------ */
static uint32_t Find_Data_Mask(uint32_t x)       /* _findDataMask @0x66941B53 */
{
    uint32_t idx = (x >> 24) & 0xFF;
    uint32_t t = SBOX[idx];
    uint32_t nib = (t & 0x0F000000u) >> 24;
    if (t & 0x80) return Rotate_Right_32(t, nib, 32);
    return Rotate_Left_32(t, nib, 32);
}

/* --------------------------------------------------------------------------
 * Key_Shift -- final mixing loop of the level-3 key.
 *
 * Params:
 *   v     : 64-bit intermediate value.
 *   count : number of rounds (only the low 16 bits are used).
 *
 * Each round e = 0..count-1: rotate v by bits 56..59 of v (left on even
 * rounds, right on odd rounds), then add the round number e. Returns v.
 * ------------------------------------------------------------------------ */
static uint64_t Key_Shift(uint64_t v, uint32_t count)   /* _keyShift @0x66941BDF */
{
    count &= 0xFFFF;
    for (uint32_t e = 0; e < count; e++) {
        uint32_t fh = (uint32_t)(((v >> 32) & 0x0F000000u) >> 24);
        if (e & 1) v = Rotate_Right_64(v, fh, 64);
        else       v = Rotate_Left_64(v, fh, 64);
        v = v + e;
    }
    return v;
}

/* --------------------------------------------------------------------------
 * Seed_Key_Level3 -- 64-bit seed -> 64-bit key (Mahindra family, level 3).
 *
 * Params:
 *   seedLo : low  32 bits of the seed.
 *   seedHi : high 32 bits of the seed.
 *
 * Returns the 64-bit key, or 0 when the whole seed is 0.
 *
 * Pipeline:
 *   1. largest       = biggest seed byte.
 *   2. left / right  = Seed_Separate_Left_Right(seed, largest).
 *   3. procRight / procLeft = Rotate_Level3(left, right).
 *   4. var24         = procRight ^ procLeft   (or ~(procRight & procLeft)
 *                      when the XOR is 0).
 *   5. rotated       = Rotate_Level3_64(seed).
 *   6. datamask      = Find_Data_Mask(var24).
 *   7. v1            = (var24 << 32) | datamask.
 *      x  = v1 ^ rotated   (or ~(v1 & rotated) when the XOR is 0).
 *      v2 = v1 | rotated.
 *   8. rounds        = (sum of the 8 bytes of v2) >> 3.
 *   9. key           = Key_Shift(x, rounds).
 * ------------------------------------------------------------------------ */
uint64_t Seed_Key_Level3(uint32_t seedLo, uint32_t seedHi)   /* generateKeyLevel3 @0x66941364 */
{
    uint64_t value64 = ((uint64_t)seedHi << 32) | (uint64_t)seedLo;
    uint8_t largest;
    uint32_t right, left, procRight, procLeft, var24;
    uint64_t rotated;
    uint32_t rotLo, rotHi, datamask, v1Lo, v1Hi, xLo, xHi, v2Lo, v2Hi;
    uint64_t v2, x64;
    uint32_t bsum = 0;

    if (value64 == 0) return 0;

    largest = Find_Largest_Byte(value64);
    Seed_Separate_Left_Right(value64, largest, &right, &left);
    Rotate_Level3(left, right, &procRight, &procLeft);

    var24 = procRight ^ procLeft;
    if (var24 == 0) var24 = ~(procRight & procLeft);

    rotated = Rotate_Level3_64(value64);
    rotLo = (uint32_t)(rotated & 0xFFFFFFFFu);
    rotHi = (uint32_t)(rotated >> 32);

    datamask = Find_Data_Mask(var24);

    v1Lo = datamask;
    v1Hi = var24;

    xLo = v1Lo ^ rotLo;
    xHi = v1Hi ^ rotHi;
    if ((xLo | xHi) == 0) {
        xLo = ~(v1Lo & rotLo);
        xHi = ~(v1Hi & rotHi);
    }

    v2Lo = v1Lo | rotLo;
    v2Hi = v1Hi | rotHi;
    v2 = ((uint64_t)v2Hi << 32) | (uint64_t)v2Lo;

    for (int j = 0; j < 8; j++)
        bsum = (bsum + (uint32_t)((v2 >> (j * 8)) & 0xFF)) & 0xFFFF;
    bsum = (bsum >> 3) & 0xFFFF;

    x64 = ((uint64_t)xHi << 32) | (uint64_t)xLo;
    return Key_Shift(x64, bsum);
}

/* --------------------------------------------------------------------------
 * Seed_Key_Compute_Bytes -- byte-oriented convenience wrapper used by the
 * UDS layer (Uds_Security_Access).
 *
 * Params:
 *   seedBytes, seedLen : seed exactly as received after "67 <sub>".
 *   keyOut, keyLen     : output buffer and its capacity; needs >= 4 bytes
 *                        for level 1 and >= 8 bytes for level 3.
 *   level              : 1 (32-bit key) or 3 (64-bit key).
 *   bigEndian          : non-zero when seed and key travel most-significant
 *                        byte first on the wire.
 *
 * Returns the number of key bytes written (4 or 8), or 0 on a null pointer,
 * an unknown level, or a too-small keyOut.
 *
 * Seed bytes beyond 4 (level 1) / 8 (level 3) are ignored. A shorter
 * big-endian seed is right-justified; a shorter little-endian seed fills the
 * low bytes.
 * ------------------------------------------------------------------------ */
uint32_t Seed_Key_Compute_Bytes(const uint8_t *seedBytes, uint32_t seedLen,
                                uint8_t *keyOut, uint32_t keyLen,
                                int level, int bigEndian)
{
    if (!seedBytes || !keyOut) return 0;

    if (level == 1) {
        /* Assemble a 32-bit seed from up to 4 bytes (right-justified). */
        uint32_t seed = 0;
        if (keyLen < 4) return 0;
        if (bigEndian) {
            for (uint32_t i = 0; i < seedLen && i < 4; i++)
                seed = (seed << 8) | seedBytes[i];
        } else {
            for (uint32_t i = 0; i < seedLen && i < 4; i++)
                seed |= (uint32_t)seedBytes[i] << (i * 8);
        }
        uint32_t key = Seed_Key_Level1(seed);
        if (bigEndian) {
            keyOut[0] = (uint8_t)(key >> 24); keyOut[1] = (uint8_t)(key >> 16);
            keyOut[2] = (uint8_t)(key >> 8);  keyOut[3] = (uint8_t)(key);
        } else {
            keyOut[0] = (uint8_t)(key);       keyOut[1] = (uint8_t)(key >> 8);
            keyOut[2] = (uint8_t)(key >> 16); keyOut[3] = (uint8_t)(key >> 24);
        }
        return 4;
    }

    if (level == 3) {
        /* Assemble a 64-bit seed from up to 8 bytes (right-justified). */
        uint64_t seed64 = 0;
        if (keyLen < 8) return 0;
        if (bigEndian) {
            for (uint32_t i = 0; i < seedLen && i < 8; i++)
                seed64 = (seed64 << 8) | seedBytes[i];
        } else {
            for (uint32_t i = 0; i < seedLen && i < 8; i++)
                seed64 |= (uint64_t)seedBytes[i] << (i * 8);
        }
        uint64_t key = Seed_Key_Level3((uint32_t)(seed64 & 0xFFFFFFFFu),
                                       (uint32_t)(seed64 >> 32));
        if (bigEndian) {
            for (int i = 0; i < 8; i++)
                keyOut[i] = (uint8_t)(key >> ((7 - i) * 8));
        } else {
            for (int i = 0; i < 8; i++)
                keyOut[i] = (uint8_t)(key >> (i * 8));
        }
        return 8;
    }

    return 0;   /* unknown level */
}
