#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
seedkey.py  -  Clean-room Python re-implementation of  mask.dll  (= mahindraSeedKey.dll)

The original is a 32-bit Windows DLL (ImageBase 0x66940000) used by the TNM7000 /
mup.exe ECU tool to answer UDS "Security Access" (service 0x27) seed->key challenges.

This module reproduces, byte-for-byte, the two exported entry points and every
internal helper, directly from the disassembly in ANALYSIS_mask.md:

    export  generateKeyLevel1(seed)            -> 32-bit key   (simple, 1 table lookup + rotate)
    export  generateKeyLevel3(seed_lo, seed_hi)-> 64-bit key   (multi-stage, S-box, rotations)

No part of mup.exe's license / dongle / activation layer is reproduced here.
This is only the ECU seed->key algorithm, needed to talk to ECUs you own when the
original tool / server is no longer available.

Validate against the real DLL with  seedkey_validate.py  (needs a 32-bit Python).

Constant tables were extracted from Lib5/mask.dll:
    TABLE16 : 16 x uint32 @ VA 0x66944080   (used by generateKeyLevel1)
    SBOX    : 256 x uint32 @ VA 0x669440C0  (used by findDataMask / level3)
"""

MASK32 = 0xFFFFFFFF
MASK64 = 0xFFFFFFFFFFFFFFFF

# ---------------------------------------------------------------------------
# Constant tables (extracted verbatim from mask.dll)
# ---------------------------------------------------------------------------
TABLE16 = [
    0xF549506A, 0x47152AB0, 0x2E31DA76, 0x53266FE2,
    0x874318C0, 0x2FE296BF, 0xCB84F0FE, 0xE806EC53,
    0x018F28ED, 0x487E89DE, 0xCDC1B660, 0xFC0829D3,
    0x847FCE7C, 0x17E8DD4D, 0xC666FF1C, 0xBDC5DBE9,
]

SBOX = [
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
]

assert len(TABLE16) == 16 and len(SBOX) == 256


# ---------------------------------------------------------------------------
# Low-level rotate helpers  (faithful to the DLL's custom "rotate within width")
#
# The DLL does NOT use a plain ROL/ROR; it computes
#       (value << shift) | (value >> (width - shift))
# with x86 shift-count masking.  For width == 32 and shift in 0..15 this equals
# a normal 32-bit rotate (and returns `value` unchanged when shift == 0, because
# x86 masks a 32-count to 0).  width == 64 variants behave the same at 64 bits.
# ---------------------------------------------------------------------------
# 32-bit rotate-left as the DLL does it: (v << s) | (v >> (width - s)), with the
# x86 5-bit shift-count mask applied to both shifts.
def _rotateLeft(value, shift, width=32):          # sym._rotateLeft @ 0x66941DAA
    value &= MASK32
    left = (value << (shift & 0x1F)) & MASK32
    right = (value >> ((width - shift) & 0x1F)) & MASK32
    return (left | right) & MASK32


# 32-bit rotate-right, DLL-exact (same shift-count masking as _rotateLeft).
def _rotateRight(value, shift, width=32):         # sym._rotateRight @ 0x66941DED
    value &= MASK32
    right = (value >> (shift & 0x1F)) & MASK32
    left = (value << ((width - shift) & 0x1F)) & MASK32
    return (right | left) & MASK32


# 64-bit rotate-left, DLL-exact (6-bit shift-count mask).
def _rotateLeft_uint64(value, shift, width=64):   # sym._rotateLeft_uint64 @ 0x66941CBC
    value &= MASK64
    left = (value << (shift & 0x3F)) & MASK64
    right = (value >> ((width - shift) & 0x3F)) & MASK64
    return (left | right) & MASK64


# 64-bit rotate-right, DLL-exact (6-bit shift-count mask).
def _rotateRight_uint64(value, shift, width=64):  # sym._rotateRight_uint64 @ 0x66941D33
    value &= MASK64
    right = (value >> (shift & 0x3F)) & MASK64
    left = (value << ((width - shift) & 0x3F)) & MASK64
    return (right | left) & MASK64


# ---------------------------------------------------------------------------
# Level 1  -  export generateKeyLevel1
# ---------------------------------------------------------------------------
# Level-1 final step: rotate x by its bits 16..19; top bit set -> right, else left.
# A distance of 0 returns x unchanged.
def _rotateLevel1(x):                             # sym._rotateLevel1 @ 0x669412ED
    x &= MASK32
    nib = (x & 0x000F0000) >> 16
    if nib == 0:
        return x
    if x & 0x80000000:          # original: `test eax,eax; jns` -> negative => rotate right
        return _rotateRight(x, nib, 32)
    return _rotateLeft(x, nib, 32)


def generateKeyLevel1(seed):
    """mahindraSeedKey.dll!generateKeyLevel1  (@ 0x66941280)

    seed : 32-bit unsigned.  Returns 32-bit key (0 if seed == 0)."""
    seed &= MASK32
    if seed == 0:
        return 0
    idx = seed & 0x0F
    x = (TABLE16[idx] ^ seed) & MASK32
    return _rotateLevel1(x)


# ---------------------------------------------------------------------------
# Level 3 helpers
# ---------------------------------------------------------------------------
def _findLargestByte(value64):                    # sym._findLargestByte @ 0x669415D6
    """Largest of the 8 bytes of the 64-bit value."""
    value64 &= MASK64
    largest = 0
    for i in range(8):
        b = (value64 >> (i * 8)) & 0xFF
        if largest < b:
            largest = b
    return largest & 0xFF


def _seedSeparateLeftRight(value64, largest):     # sym._seedSeparateLeftRight @ 0x6694167E
    """Split the 8 bytes into 'set' (bit of `largest` is 1) and 'clear' groups,
    pack each group (max 4 bytes) big-endian into a 32-bit word.
    Returns (right32, left32) matching the DLL's (eax, edx)."""
    value64 &= MASK64
    # Step 1: reverse byte order -> rev[k] = byte (7-k)
    rev = [(value64 >> ((7 - k) * 8)) & 0xFF for k in range(8)]

    set_slots = [0, 0, 0, 0, 0, 0, 0, 0]   # var_15h+0x11 .. (8 byte scratch)
    cnt_hi = 0   # var_17h  (how many bytes went to the 'set' group,   slots 0..3)
    cnt_lo = 0   # var_16h  (how many bytes went to the 'clear' group, slots 4..7)
    bits18 = 0   # var_18h  bitmap of which of the 8 positions were consumed

    # Step 2: distribute bytes where bit `k` of `largest` is set
    for k in range(8):
        if (largest & (1 << k)) != 0:
            if cnt_hi <= 3:
                set_slots[cnt_hi] = rev[k]
                bits18 |= (1 << k)
                cnt_hi += 1
        else:
            if cnt_lo <= 3:
                set_slots[cnt_lo + 4] = rev[k]
                bits18 |= (1 << k)
                cnt_lo += 1

    # Step 3: fill the smaller group with the still-unconsumed bytes
    if cnt_lo != cnt_hi:
        if cnt_lo < cnt_hi:
            for k in range(8):
                if ((bits18 >> k) & 1) == 0 and cnt_lo <= 3:
                    set_slots[cnt_lo + 4] = rev[k]
                    bits18 |= (1 << k)
                    cnt_lo += 1
        else:
            for k in range(8):
                if ((bits18 >> k) & 1) == 0 and cnt_hi <= 3:
                    set_slots[cnt_hi] = rev[k]
                    bits18 |= (1 << k)
                    cnt_hi += 1

    # Step 4: pack slots 0..3 -> left (var_30h), slots 4..7 -> right (var_34h), big-endian
    left = 0
    right = 0
    for k in range(4):
        left = (left | (set_slots[k] << ((3 - k) * 8))) & MASK32
        right = (right | (set_slots[k + 4] << ((3 - k) * 8))) & MASK32
    # DLL returns eax = var_34h (right), edx = var_30h (left)
    return right, left


def _rotateLevel3(a, b):                          # sym._rotateLevel3 @ 0x6694194F
    """a = arg_4h, b = arg_8h.  Returns (processed_b, processed_a) as (eax, edx)."""
    a &= MASK32
    b &= MASK32
    dh = a & 0x0F
    eh = (b & 0x0F000000) >> 24
    r_a = _rotateRight(a, dh, 32) if (a & 0x8000) else _rotateLeft(a, dh, 32)
    r_b = _rotateRight(b, eh, 32) if (b & 0x800000) else _rotateLeft(b, eh, 32)
    return r_b, r_a


# Eight chained rotations of the 64-bit seed: for byte 7 down to 0, rotate by that
# byte's low nibble (top bit of the byte set -> right, else left).
def _rotateLevel3_uint64(value64):                # sym._rotateLevel3_uint64 @ 0x66941A10
    v = value64 & MASK64
    for i in range(8):
        shift = (7 - i) * 8
        nib = (v >> shift) & 0x0F
        if (v & (0x80 << shift)) != 0:
            v = _rotateRight_uint64(v, nib, 64)
        else:
            v = _rotateLeft_uint64(v, nib, 64)
    return v


# SBOX[top byte of x], rotated by its own bits 24..27 (bit 7 set -> right, else left).
def _findDataMask(x):                             # sym._findDataMask @ 0x66941B53
    x &= MASK32
    idx = (x >> 24) & 0xFF
    t = SBOX[idx]
    nib = (t & 0x0F000000) >> 24
    if t & 0x80:
        return _rotateRight(t, nib, 32)
    return _rotateLeft(t, nib, 32)


# Final mixing: `count` rounds of rotate-by-bits-56..59 (left on even rounds, right
# on odd rounds), each followed by adding the round number.
def _keyShift(value64, count):                    # sym._keyShift @ 0x66941BDF
    v = value64 & MASK64
    count &= 0xFFFF
    e = 0
    while e < count:
        fh = ((v >> 32) & 0x0F000000) >> 24       # nibble from high dword: (hi & 0x0f000000)>>24
        if (e & 1):
            v = _rotateRight_uint64(v, fh, 64)
        else:
            v = _rotateLeft_uint64(v, fh, 64)
        v = (v + e) & MASK64
        e += 1
    return v


def generateKeyLevel3(seed_lo, seed_hi=None):
    """mahindraSeedKey.dll!generateKeyLevel3  (@ 0x66941364)

    Accepts either a single 64-bit seed (seed_lo) or (seed_lo, seed_hi) 32-bit halves.
    Returns the 64-bit key (0 if seed == 0)."""
    if seed_hi is None:
        value64 = seed_lo & MASK64
    else:
        value64 = ((seed_hi & MASK32) << 32) | (seed_lo & MASK32)

    if value64 == 0:
        return 0

    largest = _findLargestByte(value64)                     # var_55h
    right, left = _seedSeparateLeftRight(value64, largest)  # var_60h=right, var_5ch=left
    # rotateLevel3(arg_4h=left, arg_8h=right) -> (eax=proc_right, edx=proc_left)
    proc_right, proc_left = _rotateLevel3(left, right)       # var_68h, var_64h
    var_24h = (proc_right ^ proc_left) & MASK32
    if var_24h == 0:
        var_24h = (~(proc_right & proc_left)) & MASK32

    rotated = _rotateLevel3_uint64(value64)                 # var_3ch(lo), var_38h(hi)
    rot_lo = rotated & MASK32
    rot_hi = (rotated >> 32) & MASK32

    datamask = _findDataMask(var_24h)                       # var_40h

    # V1 = (hi = var_24h, lo = datamask)
    v1_lo = datamask & MASK32
    v1_hi = var_24h & MASK32

    x_lo = (v1_lo ^ rot_lo) & MASK32                        # var_2ch
    x_hi = (v1_hi ^ rot_hi) & MASK32                        # var_28h
    if (x_lo | x_hi) == 0:
        x_lo = (~(v1_lo & rot_lo)) & MASK32
        x_hi = (~(v1_hi & rot_hi)) & MASK32

    # V2 = V1 OR rotated
    v2_lo = (v1_lo | rot_lo) & MASK32                       # var_54h
    v2_hi = (v1_hi | rot_hi) & MASK32                       # var_50h
    v2 = ((v2_hi << 32) | v2_lo) & MASK64

    # byte-sum of the 8 bytes of V2, then >> 3
    bsum = 0
    for j in range(8):
        bsum = (bsum + ((v2 >> (j * 8)) & 0xFF)) & 0xFFFF
    bsum = (bsum >> 3) & 0xFFFF                              # var_2eh

    x64 = ((x_hi << 32) | x_lo) & MASK64                    # (var_2ch, var_28h)
    key = _keyShift(x64, bsum)
    return key & MASK64


# ---------------------------------------------------------------------------
# Convenience / CLI
# ---------------------------------------------------------------------------
def level3_key_bytes(seed_bytes, big_endian=True):
    """Helper: seed as 8 bytes -> key as 8 bytes (default big-endian on the wire)."""
    order = "big" if big_endian else "little"
    seed64 = int.from_bytes(bytes(seed_bytes).rjust(8, b"\x00"), order)
    key64 = generateKeyLevel3(seed64)
    return key64.to_bytes(8, order)


if __name__ == "__main__":
    import sys
    if len(sys.argv) >= 3 and sys.argv[1] == "l1":
        s = int(sys.argv[2], 0)
        print("0x%08X" % generateKeyLevel1(s))
    elif len(sys.argv) >= 3 and sys.argv[1] == "l3":
        s = int(sys.argv[2], 0)
        print("0x%016X" % generateKeyLevel3(s))
    else:
        print(__doc__)
        print("Usage:")
        print("  python seedkey.py l1 0x1234ABCD      # Level-1 32-bit key")
        print("  python seedkey.py l3 0x1122334455667788  # Level-3 64-bit key")
        print()
        print("Examples:")
        for s in (0x00000001, 0x1234ABCD, 0xDEADBEEF):
            print("  L1(0x%08X) = 0x%08X" % (s, generateKeyLevel1(s)))
        for s in (0x1122334455667788, 0x0000000000000001):
            print("  L3(0x%016X) = 0x%016X" % (s, generateKeyLevel3(s)))
