/* me17_protocol.c - Bosch ME17 Iran-Khodro (IKCO) ECU READ/WRITE over CAN/UDS.
 *
 * ESP32-TWAI reference sketch, reverse-engineered from mup.exe (TNM "ECU Prog").
 * See FINDINGS_me17_protocol.md for the full derivation and PROVEN/INFERRED labels.
 *
 * Wiring: ESP32 TWAI TX/RX -> external CAN transceiver (SN65HVD230 / TJA1050) -> OBD CAN-H/L.
 * Deps on ESP-IDF: driver/twai.h for CAN, mbedtls/aes.h for AES-128 SecurityAccess.
 *
 * This sketch gives the UDS/vendor byte sequences and the control flow. You must supply:
 *   - a real ISO-TP (ISO-15765-2) layer (SF/FF/CF/FC) on top of TWAI  -> isotp_request()
 *   - (SecurityAccess needs NO key: the seed is the AES key, PT = 0xFF x16, send 5 ct bytes)
 *   - the FWSBECUSEC10 bootloader stub (XOR every on-disk byte with 0xFF) for WRITE
 *   - the stub sector table (pin on the bench)
 *
 * NOTE: the 0xA2/0xFE markers seen in mup.exe are PC<->programmer-link framing, NOT the CAN
 * wire. On a direct-CAN ESP32 you use plain ISO-TP and never emit those bytes.
 */
#include <stdint.h>
#include <string.h>

/* ---- CAN IDs (PROVEN) ---- */
#define REQ_ID         0x7E0u   /* tester -> ECU (UDS phase)            */
#define RESP_ID        0x7E8u   /* ECU -> tester                        */
#define REQ_ID_VENDOR  0x101u   /* early vendor handshake (Stage A)     */

/* ---- Geometry / block sizes (PROVEN) ---- */
#define FLASH_SIZE_1MB  0x100000u
#define FLASH_SIZE_15MB 0x180000u
#define CAL_START       0x020000u   /* IKCO tune patch region */
#define CAL_END         0x030000u
#define READ_BLOCK      0x20u       /* 32 bytes per 0x35 upload response */
#define PROG_BLOCK      0x800u      /* 2048 bytes per program/verify step */
#define PROG_FRAME_MAX  0xF0u       /* 240 data bytes per 0x32 frame */
#define STUB_FRAME      0x80u       /* 128 bytes per 0x36 TransferData frame */

/* ---- Vendor bootloader commands (PROVEN): positive resp = cmd+0x40 ---- */
#define BL_ERASE   0x30u   /* -> 0x70 */
#define BL_PROGRAM 0x32u   /* -> 0x72 */
#define BL_VERIFY  0x25u   /* -> 0x65 */
#define BL_READ    0x52u   /* -> 0x92 */

/* ---- CRC-32 verify polys (PROVEN, engine FUN_0068dc60); MSB-first, init/xor 0xFFFFFFFF ---- */
#define CRC_POLY_STD     0x04C11DB7u
#define CRC_POLY_CUSTOM  0xCAFEFADEu

/* CRC-32 over d[0..n-1]: non-reflected (MSB-first), init 0xFFFFFFFF, final XOR
 * 0xFFFFFFFF. `poly` is CRC_POLY_STD or CRC_POLY_CUSTOM. */
static uint32_t crc32_msb(const uint8_t *d, uint32_t n, uint32_t poly) {
    uint32_t crc = 0xFFFFFFFFu;
    for (uint32_t i = 0; i < n; ++i) {
        crc ^= (uint32_t)d[i] << 24;
        for (int b = 0; b < 8; ++b)
            crc = (crc & 0x80000000u) ? (crc << 1) ^ poly : (crc << 1);
    }
    return ~crc;
}

/* ===========================================================================
 * Transport glue you implement on ESP32 (TWAI + ISO-TP).
 * isotp_request: send up to req_len bytes as one UDS message on 'can_req_id',
 * reassemble the response from RESP_ID into resp[], return response length (<0 on error).
 * =========================================================================== */
extern int isotp_request(uint32_t can_req_id, const uint8_t *req, int req_len,
                         uint8_t *resp, int resp_cap, int p2_ms);
extern void delay_ms(int ms);
/* mbedTLS AES-128 ECB encrypt of one 16-byte block with a 16-byte key */
extern void aes128_encrypt(const uint8_t key[16], const uint8_t in[16], uint8_t out[16]);

/* put24 / put32: store an address or length big-endian at p.
 * is_pending: true for "7F xx 78" (or the stub's bare 0x78) = keep polling. */
static inline void put24(uint8_t *p, uint32_t a){ p[0]=a>>16; p[1]=a>>8; p[2]=a; }
static inline void put32(uint8_t *p, uint32_t a){ p[0]=a>>24; p[1]=a>>16; p[2]=a>>8; p[3]=a; }
static inline int is_pending(const uint8_t *r,int n){ return (n>=3&&r[0]==0x7F&&r[2]==0x78)||(n>=1&&r[0]==0x78); }

/* ===========================================================================
 * SecurityAccess 0x27. IKCO ME17 = AES-128 (RECOVERED, seed-derived).
 * The ECU's seed IS the AES key; the plaintext is a fixed 0xFF x16 block; only
 * the first 5 ciphertext bytes are returned. No stored secret (aes_key unused,
 * kept for signature compatibility). Source: ecuprog-re PROTOCOL_DONGLE.md.
 * =========================================================================== */
static int security_access(uint32_t rid, uint8_t level, const uint8_t aes_key[16]) {
    (void)aes_key;                                   /* seed-derived: no stored key */
    uint8_t req[24], resp[64];
    int n;
    req[0]=0x27; req[1]=level;                       /* RequestSeed */
    n = isotp_request(rid, req, 2, resp, sizeof resp, 1200);
    if (n < 2 || resp[0] != 0x67) return -1;
    /* key = AES128_ECB_Enc(plaintext=0xFF x16, aesKey=seed[0:16]); send ct[0:5]. */
    static const uint8_t pt[16] = { 0xFF,0xFF,0xFF,0xFF, 0xFF,0xFF,0xFF,0xFF,
                                    0xFF,0xFF,0xFF,0xFF, 0xFF,0xFF,0xFF,0xFF };
    uint8_t seed_key[16] = {0}, ct[16];
    int sl = n - 2; if (sl > 16) sl = 16;
    memcpy(seed_key, &resp[2], sl);
    aes128_encrypt(seed_key, pt, ct);
    req[0]=0x27; req[1]=level+1; memcpy(&req[2], ct, 5);     /* SendKey: first 5 ct bytes */
    n = isotp_request(rid, req, 2+5, resp, sizeof resp, 1200);
    return (n >= 1 && resp[0] == 0x67) ? 0 : -2;
}

/* ===========================================================================
 * READ (stock ECU, no bootloader) -- PROVEN (source 5607_FUN_006c6ce0.c)
 *   27 81 -> key -> 27 82 ; loop 35 80 <addr24> 20 -> 0x75 + 32 data bytes ; 82 ; 11 01
 * =========================================================================== */
int me17_read_image(const uint8_t aes_key[16], uint32_t start, uint32_t total, uint8_t *out) {
    if (security_access(REQ_ID, 0x81, aes_key) != 0) return -1;
    uint8_t req[8], resp[64];
    uint32_t addr = start, got = 0; int since_tp = 0;
    while (got < total) {
        uint32_t nreq = (total - got < READ_BLOCK) ? (total - got) : READ_BLOCK;
        req[0]=0x35; req[1]=0x80; put24(&req[2], addr); req[5]=(uint8_t)nreq;
        int n = isotp_request(REQ_ID, req, 6, resp, sizeof resp, 1000);
        if (n >= 1 && resp[0] == 0x7F) {                      /* negative -> placeholder */
            for (uint32_t i = 0; i < nreq; ++i) out[got+i] = (i&1)?0xBB:0xAA;
        } else if (n >= 1 && resp[0] == 0x75) {
            memcpy(&out[got], &resp[1], nreq);                /* data in the 0x75 response */
        } else return -2;
        addr += nreq; got += nreq;
        if ((since_tp += nreq) > 0x4000) {                    /* ~TesterPresent cadence */
            uint8_t tp[2]={0x3E,0x00}; isotp_request(REQ_ID, tp, 2, resp, sizeof resp, 200);
            since_tp = 0;
        }
    }
    uint8_t stop[1]={0x82};   isotp_request(REQ_ID, stop, 1, resp, sizeof resp, 200);
    uint8_t rst[2]={0x11,0x01}; isotp_request(REQ_ID, rst, 2, resp, sizeof resp, 200);
    return 0;
}

/* ===========================================================================
 * WRITE (needs FWSBECUSEC10 stub) -- PROVEN (3446/3440/3443/3444/3445)
 * =========================================================================== */
/* Wait for the positive response `want` (command + 0x40).
 *   r, n  : the response already received for the command
 *   p2_ms : timeout of each further poll
 * While the stub answers "pending" it polls again every 100 ms (max 80 tries).
 * Returns 0 = got `want`, -1 = other (negative) response, -2 = gave up. */
static int wait_pos(const uint8_t *r, int n, uint8_t want, int p2_ms) {
    for (int tries = 0; tries < 80; ++tries) {
        if (n >= 1 && r[0] == want) return 0;
        if (!is_pending(r, n)) return -1;
        delay_ms(100);
        uint8_t tmp[16]; n = isotp_request(REQ_ID, NULL, 0, tmp, sizeof tmp, p2_ms);
        r = tmp;
    }
    return -2;
}

/* Stage A: stock-ECU session + AES unlock + 34/36 upload of stub to RAM. PROVEN shape. */
int me17_upload_bootloader(const uint8_t *stub, uint32_t stub_len,
                           uint32_t ram_addr, const uint8_t aes_key[16]) {
    uint8_t req[8+STUB_FRAME], resp[64];
    isotp_request(REQ_ID_VENDOR, (uint8_t[]){0x3E}, 1, resp, sizeof resp, 200);          /* TesterPresent */
    isotp_request(REQ_ID_VENDOR, (uint8_t[]){0x10,0x02}, 2, resp, sizeof resp, 200);     /* prog session */
    isotp_request(REQ_ID_VENDOR, (uint8_t[]){0x28,0xAA,0xAA,0xAA,0xAA,0xAA}, 6, resp, sizeof resp, 200);
    isotp_request(REQ_ID_VENDOR, (uint8_t[]){0x1A,0xB0}, 2, resp, sizeof resp, 200);
    isotp_request(REQ_ID_VENDOR, (uint8_t[]){0xA5,0x01}, 2, resp, sizeof resp, 200);
    isotp_request(REQ_ID_VENDOR, (uint8_t[]){0xA5,0x03}, 2, resp, sizeof resp, 200);
    isotp_request(REQ_ID, (uint8_t[]){0x1A,0xB5}, 2, resp, sizeof resp, 200);            /* detect */
    if (security_access(REQ_ID, 0x01, aes_key) != 0) return -1;                          /* 27 01/27 02 */
    req[0]=0x34; put32(&req[1], ram_addr); put32(&req[5], stub_len);                      /* RequestDownload */
    isotp_request(REQ_ID, req, 9, resp, sizeof resp, 3000);
    for (uint32_t off = 0; off < stub_len; ) {                                           /* TransferData */
        uint32_t c = (stub_len-off < STUB_FRAME) ? (stub_len-off) : STUB_FRAME;
        req[0]=0x36; req[1]=0x00; put32(&req[2], ram_addr+off); memcpy(&req[6], &stub[off], c);
        isotp_request(REQ_ID, req, 6+c, resp, sizeof resp, 400);
        off += c;
    }
    req[0]=0x36; req[1]=0x80; put32(&req[2], ram_addr);                                   /* start stub */
    int n = isotp_request(REQ_ID, req, 6, resp, sizeof resp, 600);
    return (n >= 1 && resp[0] == 0x76) ? 0 : -2;                                          /* expect 'v' */
}

/* Stage B: erase the flash sector that starts at sector_addr.
 * TX 30 <addr32>  ->  RX 70. Returns 0 on success. */
int me17_stub_erase(uint32_t sector_addr) {
    uint8_t req[5], resp[16];
    req[0]=BL_ERASE; put32(&req[1], sector_addr);
    int n = isotp_request(REQ_ID, req, 5, resp, sizeof resp, 8000);
    return wait_pos(resp, n, BL_ERASE+0x40, 8000);                                        /* 0x70 */
}

/* Stage B: program `len` bytes (normally 2048) at flash address `addr`.
 * Setup: 32 <addr32> <len hi 2 bytes>, then <len lo 2 bytes> <chunk> -> 72;
 * data : 32 <up to 240 bytes> -> 72, repeated. Returns 0 on success. */
int me17_stub_program(uint32_t addr, const uint8_t *data, uint32_t len) {
    uint8_t req[2+PROG_FRAME_MAX], resp[16];
    uint32_t chunk = (len < PROG_FRAME_MAX) ? len : PROG_FRAME_MAX;
    req[0]=BL_PROGRAM; put32(&req[1], addr); req[5]=(len>>24); req[6]=(len>>16);          /* setup 8B */
    isotp_request(REQ_ID, req, 7, resp, sizeof resp, 1000);
    req[0]=(len>>8)&0xFF; req[1]=len&0xFF; req[2]=(uint8_t)chunk;                         /* setup2 3B */
    int n = isotp_request(REQ_ID, req, 3, resp, sizeof resp, 1000);
    if (wait_pos(resp, n, BL_PROGRAM+0x40, 1000)) return -1;                              /* 0x72 */
    for (uint32_t off = 0; off < len; ) {                                                /* data frames */
        uint32_t c = (len-off < PROG_FRAME_MAX) ? (len-off) : PROG_FRAME_MAX;
        req[0]=BL_PROGRAM; memcpy(&req[1], &data[off], c);
        n = isotp_request(REQ_ID, req, 1+c, resp, sizeof resp, 1000);
        if (wait_pos(resp, n, BL_PROGRAM+0x40, 1000)) return -2;
        off += c;
    }
    return 0;
}

/* Stage B: ask the stub for both CRC-32s of the flash block (cmd 0x25 -> 0x65)
 * and compare them with CRCs computed over `data`. Returns 0 when both match,
 * -1 on a bad response, -2 on a CRC mismatch. */
int me17_stub_verify(uint32_t addr, const uint8_t *data, uint32_t len) {
    uint8_t req[7], resp[32];
    req[0]=BL_VERIFY; put32(&req[1], addr); req[5]=(len>>24); req[6]=(len>>16);
    isotp_request(REQ_ID, req, 7, resp, sizeof resp, 3000);
    req[0]=(len>>8)&0xFF; req[1]=len&0xFF;
    int n = isotp_request(REQ_ID, req, 2, resp, sizeof resp, 3000);
    if (wait_pos(resp, n, BL_VERIFY+0x40, 3000)) return -1;                               /* 0x65 + 2 CRCs */
    uint32_t s1 = (resp[1]<<24)|(resp[2]<<16)|(resp[3]<<8)|resp[4];
    uint32_t s2 = (resp[5]<<24)|(resp[6]<<16)|(resp[7]<<8)|resp[8];
    return (crc32_msb(data,len,CRC_POLY_CUSTOM)==s1 && crc32_msb(data,len,CRC_POLY_STD)==s2) ? 0 : -2;
}

/* Full flash: upload stub, then per overlapping sector erase/program(2048)/verify, then reset. */
int me17_write_image(const uint8_t *image, const uint32_t (*sectors)[2], int nsec,
                     const uint8_t *stub, uint32_t stub_len, uint32_t stub_ram_addr,
                     const uint8_t aes_key[16], uint32_t region_lo, uint32_t region_hi) {
    if (me17_upload_bootloader(stub, stub_len, stub_ram_addr, aes_key) != 0) return -1;
    uint8_t resp[16];
    for (int s = 0; s < nsec; ++s) {
        uint32_t s0 = sectors[s][0], s1 = sectors[s][1];
        if (s1 <= region_lo || s0 >= region_hi) continue;
        if (me17_stub_erase(s0) != 0) return -2;
        for (uint32_t a = s0; a < s1; a += PROG_BLOCK) {
            uint32_t len = (s1-a < PROG_BLOCK) ? (s1-a) : PROG_BLOCK;
            if (me17_stub_program(a, &image[a], len) != 0) return -3;
            if (me17_stub_verify (a, &image[a], len) != 0) return -0x1A4;   /* dual CRC mismatch */
        }
    }
    isotp_request(REQ_ID, (uint8_t[]){0x11,0x01}, 2, resp, sizeof resp, 200);  /* ECUReset */
    return 0;
}
