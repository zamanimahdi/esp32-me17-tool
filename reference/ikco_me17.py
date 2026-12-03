#!/usr/bin/env python3
# Portable Python port of the three IKCO Bosch ME17 tune plugins.
# Mirrors ikco_me17.c exactly. Operates on an in-memory bytearray dump.
# Reverse-engineered from mup.exe Calc plugins 032 (DTCR), 052 (O2-off),
# 078 (Misfire). Validated against real IKCO ME17 dumps (1.5 MB).
#
# Result codes: 0=OK, 1=already done, 2=not IKCO ME17 (sig missing),
#               3=DTC not found, 4=bad arg (DTC code 0).

SCAN_START   = 0x20000
DTC_SCAN_END = 0x22000
MF_SCAN_END  = 0x30000

def _locate(b):
    """Find DTC code table and parallel status table. Returns (cs,ce,st) or None."""
    end = min(len(b), DTC_SCAN_END)
    if len(b) <= SCAN_START: return None
    cs = b.find(b'\x41\x06\x06\x06', SCAN_START, end)      # phase1a
    if cs < 0: return None
    ce = b.find(b'\x23\x16\x64', cs, end)                  # phase1b
    if ce < 0: return None
    ce += 1
    st = -1                                                # phase2
    i = SCAN_START
    while i + 7 <= end:
        if b[i:i+6] == b'\x00\x00\x00\x00\x00\x01' and b[i+6] in (0, 1):
            st = i + 6; break
        i += 1
    if st < 0: return None
    return cs, ce, st

# Disable one DTC in the tables found by _locate().
#   b            : bytearray dump, patched in place
#   cs, ce, st   : code-table start, code-table end, status-table start
#   code         : 16-bit DTC value (stored little-endian, 2 bytes per entry)
# Returns 1 = status byte cleared now, 2 = was already 0, 0 = code not present.
def _disable(b, cs, ce, st, code):
    lo = code & 0xff; hi = (code >> 8) & 0xff
    j = cs; k = 0
    while j + 1 < ce:
        if b[j] == lo and b[j+1] == hi:
            s = st + k
            if b[s] != 0:
                b[s] = 0; return 1          # removed now
            return 2                         # already removed
        j += 2; k += 1
    return 0                                 # not present

# Plugin 032 (DTC Remover): disable ONE DTC code in dump `b`.
# Returns a result code (see the table at the top of this file).
def dtc_remove(b, dtc_code):
    if dtc_code == 0: return 4
    L = _locate(b)
    if not L: return 2
    r = _disable(b, *L, dtc_code)
    return {1: 0, 2: 1, 0: 3}[r]

O2_CODES = (0x0036, 0x0037, 0x0038, 0x0054,
            0x0136, 0x0137, 0x0138, 0x0139, 0x0420)

# Plugin 052 (O2 Off): disable the 9 fixed O2/lambda codes in O2_CODES.
# Returns 0 if at least one was disabled now, 1 if nothing changed,
# 2 if the DTC tables were not found.
def o2_off(b):
    L = _locate(b)
    if not L: return 2
    any_done = False
    for c in O2_CODES:
        if _disable(b, *L, c) == 1: any_done = True
    return 0 if any_done else 1

# Plugin 078 (Misfire Fix): find signature 9A 19 FF FF in [0x20000,0x30000)
# and swap the two little-endian words at +4 / +6 so the larger comes first.
# Returns 0 = swapped now, 1 = already fixed, 2 = signature not found.
def misfire_fix(b):
    end = min(len(b), MF_SCAN_END)
    if len(b) <= SCAN_START: return 2
    i = SCAN_START
    while i + 8 <= end:
        if b[i:i+4] == b'\x9a\x19\xff\xff':
            v1 = b[i+4] | (b[i+5] << 8)      # word @ +4 (LE)
            v2 = b[i+6] | (b[i+7] << 8)      # word @ +6 (LE)
            if v1 < v2:
                b[i+4], b[i+5], b[i+6], b[i+7] = b[i+6], b[i+7], b[i+4], b[i+5]
                return 0
            return 1                          # already fixed
        i += 1
    return 2                                   # signature not found

# Command-line use:  ikco_me17.py dump.bin dtc|o2|misfire [code]
# Writes "<dump>.patched" only when the result is 0 (patched now).
if __name__ == "__main__":
    import sys
    if len(sys.argv) < 3:
        print("usage: ikco_me17.py dump.bin dtc|o2|misfire [code]"); sys.exit(2)
    b = bytearray(open(sys.argv[1], "rb").read())
    op = sys.argv[2]
    if op == "dtc":      r = dtc_remove(b, int(sys.argv[3], 0))
    elif op == "o2":     r = o2_off(b)
    elif op == "misfire":r = misfire_fix(b)
    else: print("unknown op"); sys.exit(2)
    print("result =", r)
    if r == 0:
        out = sys.argv[1] + ".patched"
        open(out, "wb").write(b); print("wrote", out)
