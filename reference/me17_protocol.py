#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
me17_protocol.py - Bosch ME17 Iran-Khodro (IKCO) ECU READ/WRITE over CAN/UDS.

ESP32-TWAI-ready pseudocode/reference, reverse-engineered from mup.exe (TNM "ECU Prog").
See FINDINGS_me17_protocol.md for the full derivation and PROVEN/INFERRED labels.

Two independent capabilities:
  * read_image()  -> works against the STOCK ECU firmware (no bootloader). PROVEN sequence.
  * write_image() -> needs the FWSBECUSEC10 bootloader stub uploaded into ECU RAM first,
                     then uses the stub's vendor command set (0x30/0x32/0x25). PROVEN sequence.

This file is transport-agnostic: provide a CanBus with send()/recv(), and an IsoTp layer.
On an ESP32 you back CanBus with the TWAI driver and AES with mbedTLS. On a PC you can back
it with python-can + a seedkey import (seedkey.py lives next to mup.exe's analysis).
"""

from __future__ import annotations
import time, struct

# ---- CAN identifiers (PROVEN) -------------------------------------------------
REQ_ID        = 0x7E0   # tester -> ECU  (UDS phase)
RESP_ID       = 0x7E8   # ECU -> tester
REQ_ID_VENDOR = 0x101   # tester -> ECU  (early vendor handshake phase, Stage A only)

# ---- Flash geometry (PROVEN from E:\ECU\App dumps) ---------------------------
FLASH_BASE      = 0x000000
FLASH_SIZE_1MB  = 0x100000      # 1 MB IKCO parts
FLASH_SIZE_15MB = 0x180000      # 1.5 MB IKCO parts
CAL_START       = 0x020000      # calibration region (IKCO tune patches land here)
CAL_END         = 0x030000

# ---- Read/write block sizes (PROVEN) -----------------------------------------
READ_BLOCK      = 0x20          # 32 bytes returned per 0x35 upload request
PROG_BLOCK      = 0x800         # 2048 bytes per program/verify step (orchestrator)
PROG_FRAME_MAX  = 0xF0          # 240 data bytes per 0x32 CAN payload frame
STUB_FRAME      = 0x80          # 128 bytes per 0x36 TransferData frame (bootloader upload)

# ---- Vendor bootloader commands (PROVEN) -------------------------------------
BL_ERASE   = 0x30   # -> 0x70 'p'
BL_PROGRAM = 0x32   # -> 0x72 'r'
BL_VERIFY  = 0x25   # -> 0x65 'e'
BL_READ    = 0x52   # -> 0x92

# ---- CRC-32 verify polynomials (PROVEN, engine FUN_0068dc60) ------------------
CRC_POLY_STD    = 0x04C11DB7    # standard CRC-32
CRC_POLY_CUSTOM = 0xCAFEFADE    # TNM custom poly
CRC_INIT        = 0xFFFFFFFF
# both finalize with XOR 0xFFFFFFFF, MSB-first / non-reflected


def crc32_msb(data: bytes, poly: int, init: int = CRC_INIT) -> int:
    """Non-reflected (MSB-first) CRC-32 with final XOR 0xFFFFFFFF.
    Mirrors FUN_0068dc60: for each bit, if top bit XOR data differs -> (crc<<1)^poly."""
    crc = init & 0xFFFFFFFF
    for b in data:
        crc ^= (b << 24)
        for _ in range(8):
            if crc & 0x80000000:
                crc = ((crc << 1) ^ poly) & 0xFFFFFFFF
            else:
                crc = (crc << 1) & 0xFFFFFFFF
    return (~crc) & 0xFFFFFFFF


# =============================================================================
# Transport abstraction. Replace with ESP32 TWAI + a real ISO-TP implementation.
# =============================================================================
class IsoTp:
    """Standard ISO-15765-2 ISO-TP. On ESP32 implement SF/FF/CF/FC over TWAI.
    request(payload) sends a UDS/vendor payload and returns the full response payload.
    NOTE: the 0xA2/0xFE markers in mup.exe are PC<->programmer-link framing, NOT the CAN
    wire; on a direct-CAN ESP32 you use plain ISO-TP and never emit those bytes."""
    # bus      : CAN driver object supplied by the user (not defined here)
    # req_id   : CAN ID requests are sent on;  resp_id : CAN ID replies come from
    # stmin_ms : gap between consecutive frames;  p2_ms : default reply timeout
    def __init__(self, bus, req_id=REQ_ID, resp_id=RESP_ID, stmin_ms=1, p2_ms=200):
        self.bus, self.req_id, self.resp_id = bus, req_id, resp_id
        self.stmin_ms, self.p2_ms = stmin_ms, p2_ms

    # Send one request and return the reassembled reply (timeout p2_ms, or the
    # instance default when None).
    def request(self, payload: bytes, p2_ms: int | None = None) -> bytes:
        self.send(payload)
        return self.recv(p2_ms if p2_ms is not None else self.p2_ms)

    def send(self, payload: bytes):
        """SF if <=7 bytes, else FF + CFs honouring the ECU's FC (BS/STmin)."""
        raise NotImplementedError  # ESP32: TWAI frames

    def recv(self, p2_ms: int) -> bytes:
        """Reassemble SF/FF+CF from resp_id; send FC (0x30 00 00) after a FF."""
        raise NotImplementedError  # ESP32: TWAI frames


# True when `resp` is a UDS negative response (first byte 0x7F).
def is_negative(resp: bytes) -> bool:
    return len(resp) >= 1 and resp[0] == 0x7F

# True when the ECU / stub says "still working" and the tester must keep polling.
def is_pending(resp: bytes) -> bool:
    # 0x7F xx 0x78 = requestCorrectlyReceived-ResponsePending; also stub uses 0x78
    return (len(resp) >= 3 and resp[0] == 0x7F and resp[2] == 0x78) or \
           (len(resp) >= 1 and resp[0] == 0x78)


# =============================================================================
# SecurityAccess: ME17 IKCO = AES-128 (PROVEN). Mahindra family = seedkey.py (L1/L3).
# =============================================================================
def compute_key_aes128(seed: bytes, aes_key: bytes = b"", encrypt_fn=None) -> bytes:
    """IKCO ME17 (RECOVERED, seed-derived -- NO stored secret):
       key = AES128_ECB_Encrypt(plaintext = 0xFF*16, key = seed[0:16]); send ct[0:5].
    The ECU's seed IS the AES key; the plaintext is a fixed 0xFF block. encrypt_fn
    (key16, block16)->16 bytes; on ESP32 use mbedtls_aes_crypt_ecb. aes_key is
    unused, kept for call-site compatibility. Source: ecuprog-re FUN_0048e130
    (virtual_device/PROTOCOL_DONGLE.md). Assumes standard AES S-box/Rcon."""
    del aes_key                                     # seed-derived: no stored key
    seed_key = (bytes(seed) + b"\x00" * 16)[:16]    # first 16 seed bytes = AES key
    ct = encrypt_fn(seed_key, b"\xFF" * 16)
    return ct[:5]                                    # mup sends only the first 5 ct bytes

def compute_key_mahindra_level1(seed32: int) -> int:
    """Mahindra family only (NOT IKCO). Thin wrapper over the reversed DLL."""
    from seedkey import generateKeyLevel1
    return generateKeyLevel1(seed32)

# Mahindra family only (NOT IKCO): 64-bit seed -> 64-bit key via seedkey.py.
def compute_key_mahindra_level3(seed64: int) -> int:
    from seedkey import generateKeyLevel3
    return generateKeyLevel3(seed64)


def security_access(tp: IsoTp, level_req: int, compute_key, *, p2_ms=1200) -> None:
    """Generic 0x27 seed->key. level_req e.g. 0x81 (read) or 0x01 (stock-ecu stage A)."""
    resp = tp.request(bytes([0x27, level_req]), p2_ms)       # RequestSeed
    assert resp and resp[0] == 0x67, f"seed refused: {resp.hex()}"
    seed = resp[2:]                                          # bytes after 27 <level>
    key  = compute_key(seed)
    resp = tp.request(bytes([0x27, level_req + 1]) + key, p2_ms)  # SendKey
    assert resp and resp[0] == 0x67, f"key rejected: {resp.hex()}"


# =============================================================================
# READ  (stock ECU, no bootloader needed) -- PROVEN  (source 5607_FUN_006c6ce0.c)
# =============================================================================
# 24-bit big-endian address bytes, as used by the READ request (35 80 <addr24> 20).
def addr24(a: int) -> bytes:
    return bytes([(a >> 16) & 0xFF, (a >> 8) & 0xFF, a & 0xFF])

def read_image(tp: IsoTp, total_size: int, compute_key, *,
               start_addr=FLASH_BASE, block=READ_BLOCK) -> bytearray:
    """Dump [start_addr, start_addr+total_size) using 0x35 RequestUpload.
    Each request: 35 80 <addr24> <block>; response 0x75 + <block> data bytes. PROVEN."""
    security_access(tp, 0x81, compute_key)                  # 27 81 / 27 82
    # tp.request(b"\x10\x91")  # some variants need a session first (INFERRED per-variant)
    img  = bytearray(total_size)
    addr = start_addr
    got  = 0
    last_tp = time.time()
    while got < total_size:
        n = min(block, total_size - got)
        resp = tp.request(bytes([0x35, 0x80]) + addr24(addr) + bytes([n]), p2_ms=1000)
        if is_negative(resp):
            img[got:got + n] = b"\xAA\xBB" * (n // 2)       # placeholder, mirrors mup
        else:
            assert resp[0] == 0x75, f"upload resp bad @0x{addr:06X}: {resp.hex()}"
            data = resp[1:1 + n]                            # data in the 0x75 response
            img[got:got + len(data)] = data
        addr += n; got += n
        if time.time() - last_tp > 2.0:                    # TesterPresent cadence (INFERRED)
            tp.send(b"\x3E\x00"); last_tp = time.time()
    tp.request(b"\x82")                                     # StopCommunication
    tp.request(b"\x11\x01")                                 # ECUReset
    return img

def read_image_by_address(tp: IsoTp, start, total, compute_key) -> bytearray:
    """Alternative 0x23 ReadMemoryByAddress, 2 bytes/request (selector 0x28). PROVEN. Slow."""
    security_access(tp, 0x81, compute_key)
    img = bytearray(total); a = start; i = 0
    while i < total:
        resp = tp.request(bytes([0x23]) + addr24(a) + bytes([2]))
        img[i:i+2] = (b"\xAA\xBB" if is_negative(resp) else resp[1:3])
        a += 2; i += 2
    return img


# =============================================================================
# WRITE  (needs FWSBECUSEC10 stub in RAM) -- PROVEN  (3446/3440/3443/3444/3445)
# =============================================================================
# 32-bit big-endian address / length bytes, as used by the bootloader stub commands.
def addr32(a: int) -> bytes:
    return struct.pack(">I", a)   # 4-byte BIG-ENDIAN

def _wait_pos(tp: IsoTp, resp: bytes, want: int, *, p2_ms, retries=80) -> bytes:
    """Poll while the stub replies pending (0x7F/0x78); accept 'want' (cmd+0x40)."""
    for _ in range(retries):
        if resp and resp[0] == want:
            return resp
        if is_pending(resp):
            time.sleep(0.1)
            resp = tp.recv(p2_ms)
            continue
        raise RuntimeError(f"stub error: want 0x{want:02X} got {resp.hex()}")
    raise TimeoutError(f"stub timeout waiting 0x{want:02X}")

def upload_bootloader(tp_vendor: IsoTp, tp: IsoTp, stub_plain: bytes,
                      aes_key: bytes, encrypt_fn) -> None:
    """Stage A: stock-ECU session + AES unlock + 34/36 upload of the stub to RAM. PROVEN shape.
    stub_plain = FWSBECUSEC10 de-obfuscated (XOR every on-disk byte with 0xFF)."""
    # Vendor handshake on 0x101 (exact sub-bytes are device-specific; see FINDINGS 3.1)
    tp_vendor.request(b"\x3E")                                  # TesterPresent
    tp_vendor.request(b"\x10\x02")                              # programming session
    tp_vendor.request(bytes([0x28,0xAA,0xAA,0xAA,0xAA,0xAA]))   # vendor comm control
    tp_vendor.request(bytes([0x1A,0xB0]))                       # vendor/KWP
    tp_vendor.request(bytes([0xA5,0x01])); tp_vendor.request(bytes([0xA5,0x03]))
    # Switch to 0x7E0 (tp) for UDS
    tp.request(bytes([0x1A,0xB5]))                              # ReadEcuIdentification (detect)
    security_access(tp, 0x01,                                  # STOCK ECU unlock (27 01/27 02)
                    lambda seed: compute_key_aes128(seed, aes_key, encrypt_fn))
    # RequestDownload (0x34) of the stub into RAM, then TransferData (0x36) 128-byte frames
    ram_addr = 0  # stub load address: from mup data (DAT_00c15964); INFERRED exact value
    tp.request(bytes([0x34]) + addr32(ram_addr) + addr32(len(stub_plain)), p2_ms=3000)
    off = 0
    while off < len(stub_plain):
        chunk = stub_plain[off:off + STUB_FRAME]
        tp.request(bytes([0x36, 0x00]) + addr32(ram_addr + off) + chunk)
        off += len(chunk)
    resp = tp.request(bytes([0x36, 0x80]) + addr32(ram_addr), p2_ms=600)
    assert resp and resp[0] == 0x76, f"bootloader start failed: {resp.hex()}"   # 'v'

# Stage B: erase the flash sector starting at sector_addr (vendor cmd 0x30).
# Polls while the stub answers "pending"; raises if 0x70 never arrives.
def stub_erase(tp: IsoTp, sector_addr: int) -> None:
    resp = tp.request(bytes([BL_ERASE]) + addr32(sector_addr), p2_ms=8000)
    _wait_pos(tp, resp, BL_ERASE + 0x40, p2_ms=8000)            # 0x70 'p'

def stub_program(tp: IsoTp, addr: int, data: bytes) -> None:
    """Vendor "download" (0x32 setup) then 0x32 data frames of <=240 bytes. PROVEN."""
    length = len(data)
    chunk  = min(PROG_FRAME_MAX, length)
    # setup: 32 <addr32> <len hi2>  then  <len lo2> <chunk>
    tp.send(bytes([BL_PROGRAM]) + addr32(addr) + bytes([(length>>24)&0xFF,(length>>16)&0xFF]))
    resp = tp.request(bytes([(length>>8)&0xFF, length&0xFF, chunk]))
    _wait_pos(tp, resp, BL_PROGRAM + 0x40, p2_ms=1000)         # 0x72 'r'
    off = 0
    while off < length:
        frame = data[off:off + PROG_FRAME_MAX]
        resp = tp.request(bytes([BL_PROGRAM]) + frame)
        _wait_pos(tp, resp, BL_PROGRAM + 0x40, p2_ms=1000)     # 0x72 each
        off += len(frame)

def stub_verify(tp: IsoTp, addr: int, data: bytes) -> bool:
    """0x25 asks the stub for two CRC-32s of flash; compare to host CRCs of 'data'. PROVEN."""
    length = len(data)
    tp.send(bytes([BL_VERIFY]) + addr32(addr) + bytes([(length>>24)&0xFF,(length>>16)&0xFF]))
    resp = tp.request(bytes([(length>>8)&0xFF, length&0xFF]), p2_ms=3000)
    resp = _wait_pos(tp, resp, BL_VERIFY + 0x40, p2_ms=3000)   # 0x65 'e' + two 32-bit CRCs
    stub_crc1, stub_crc2 = struct.unpack(">II", resp[1:9])
    host_crc1 = crc32_msb(data, CRC_POLY_CUSTOM)
    host_crc2 = crc32_msb(data, CRC_POLY_STD)
    return host_crc1 == stub_crc1 and host_crc2 == stub_crc2

def write_image(tp_vendor: IsoTp, tp: IsoTp, image: bytes, sectors, stub_plain: bytes,
                aes_key: bytes, encrypt_fn, *, program_region=(CAL_START, CAL_END)) -> None:
    """Full flash. 'sectors' = [(start,end),...] from the stub's sector table (pin on bench).
    Only sectors overlapping program_region are touched (cal-only reflash by default). PROVEN loop."""
    upload_bootloader(tp_vendor, tp, stub_plain, aes_key, encrypt_fn)
    lo, hi = program_region
    for s_start, s_end in sectors:
        if s_end <= lo or s_start >= hi:
            continue
        stub_erase(tp, s_start)                                # 0x30
        addr = s_start
        while addr < s_end:
            n = min(PROG_BLOCK, s_end - addr)
            block = image[addr:addr + n]
            stub_program(tp, addr, block)                      # 0x32, 2048 B in 240 B frames
            if not stub_verify(tp, addr, block):               # 0x25 dual CRC-32
                raise RuntimeError(f"verify failed @0x{addr:06X} (-0x1A4)")
            addr += n
    tp.request(b"\x11\x01")                                    # ECUReset back to application


if __name__ == "__main__":
    # Self-test of the CRC engine against the known blank-flash constants (FINDINGS 3.3).
    blank = b"\xFF" * PROG_BLOCK
    print("custom CRC(blank 2K) = 0x%08X" % crc32_msb(blank, CRC_POLY_CUSTOM))
    print("std    CRC(blank 2K) = 0x%08X" % crc32_msb(blank, CRC_POLY_STD))
    print("(compare on-bench against stub 0x25 of an erased sector; FINDINGS lists 0xD194B88A/0x3F55D17F)")
