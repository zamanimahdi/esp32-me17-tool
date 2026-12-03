#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
seedkey_validate.py  -  prove seedkey.py matches the real mask.dll.

mask.dll is a 32-bit DLL, so this MUST be run with a 32-bit Python interpreter
(a 64-bit Python cannot load a 32-bit DLL).  Install one from python.org
("Windows installer (32-bit)") and run, e.g.:

    "C:\\Python312-32\\python.exe" seedkey_validate.py

It loads mask.dll via ctypes, calls the real generateKeyLevel1 / generateKeyLevel3
over many random seeds, and compares against the pure-Python seedkey.py.

Exported C signatures (cdecl), recovered from the disassembly:
    unsigned int  generateKeyLevel1(unsigned int seed);
    unsigned char generateKeyLevel3(unsigned int seed_lo,
                                     unsigned int seed_hi,
                                     unsigned long long *out_key);   // out via pointer
"""
import ctypes
import os
import random
import struct
import sys

import seedkey

DLL_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "Lib5", "mask.dll")


# Compare the Python port with the real DLL over many random seeds per level.
# Needs a 32-bit Python on Windows, because the vendor DLL is 32-bit.
def main():
    if struct.calcsize("P") * 8 != 32:
        print("ERROR: run this with a 32-bit Python. Current interpreter is %d-bit."
              % (struct.calcsize("P") * 8))
        return 2

    dll = ctypes.CDLL(DLL_PATH)

    dll.generateKeyLevel1.argtypes = [ctypes.c_uint32]
    dll.generateKeyLevel1.restype = ctypes.c_uint32

    # generateKeyLevel3 writes the 64-bit key through a pointer (3rd arg) and
    # returns a status byte. We pass a uint64 buffer.
    dll.generateKeyLevel3.argtypes = [ctypes.c_uint32, ctypes.c_uint32,
                                      ctypes.POINTER(ctypes.c_uint64)]
    dll.generateKeyLevel3.restype = ctypes.c_uint8

    rnd = random.Random(0xC0FFEE)
    n = 200000
    fails1 = fails3 = 0

    for _ in range(n):
        s = rnd.getrandbits(32)
        ref = dll.generateKeyLevel1(s) & 0xFFFFFFFF
        got = seedkey.generateKeyLevel1(s)
        if ref != got:
            fails1 += 1
            if fails1 <= 5:
                print("L1 MISMATCH seed=0x%08X ref=0x%08X got=0x%08X" % (s, ref, got))

    for _ in range(n):
        lo = rnd.getrandbits(32)
        hi = rnd.getrandbits(32)
        out = ctypes.c_uint64(0)
        dll.generateKeyLevel3(lo, hi, ctypes.byref(out))
        ref = out.value & 0xFFFFFFFFFFFFFFFF
        got = seedkey.generateKeyLevel3(lo, hi)
        if ref != got:
            fails3 += 1
            if fails3 <= 5:
                print("L3 MISMATCH lo=0x%08X hi=0x%08X ref=0x%016X got=0x%016X"
                      % (lo, hi, ref, got))

    print("Level1: %d/%d OK" % (n - fails1, n))
    print("Level3: %d/%d OK" % (n - fails3, n))
    if fails1 == 0 and fails3 == 0:
        print("PASS - pure-Python matches mask.dll exactly.")
        return 0
    print("FAIL - see mismatches above.")
    return 1


if __name__ == "__main__":
    sys.exit(main())
