/* ============================================================================
 * Me17_SecAccess.cpp -- AES-128 SecurityAccess (0x27) for ME17 IKCO.
 *
 * RECOVERED algorithm (no stored secret). From the Negar Khodro "ECU Prog" host
 * (mup.exe, FUN_0048e130); see the companion repo ecuprog-re, file
 * virtual_device/PROTOCOL_DONGLE.md, and ME17_* macros in Me17_Config.h:
 *
 *     ECU -> 32-byte seed              (27 01 / 27 81)
 *     key  = AES-128-ECB-Encrypt( plaintext = 0xFF x16, aesKey = seed[0:16] )
 *     host -> 27 02 <key[0:5]>         (only the first ME17_KEY_SEND_LEN bytes)
 *
 * The seed itself is the AES key; the plaintext is a fixed 0xFF block. No
 * device-specific secret is stored or needed. (The old build used a fixed
 * placeholder key with the seed as plaintext -- that was never the real scheme.)
 * ==========================================================================*/

#include "Me17_SecAccess.h"
#include "Can_Isotp.h"
#include "Me17_Config.h"
#include "App_Log.h"
#include <Arduino.h>
#include <string.h>
#include "mbedtls/aes.h"

/* --------------------------------------------------------------------------
 * Me17_SecAccess_Set_Key -- LEGACY no-op (retained for the /api/aeskey endpoint
 * and ABI compatibility).
 *
 * The recovered algorithm derives everything from the ECU's own seed, so there
 * is no key to supply. A key entered in the web UI is accepted and ignored.
 * ------------------------------------------------------------------------ */
void Me17_SecAccess_Set_Key(const uint8_t key[16])
{
    (void)key;
    App_Log("SecAccess: note -- key entry is no longer needed (seed-derived algorithm)");
}

/* --------------------------------------------------------------------------
 * Me17_SecAccess_Key_Available -- always true now.
 *
 * The seed->key algorithm is self-contained (ME17_AES_KEY_SET == 1), so the
 * unlock can always be attempted. It still only means "ready to try", not
 * "will succeed" -- only a positive 0x67 proves the computed key is right.
 * ------------------------------------------------------------------------ */
bool Me17_SecAccess_Key_Available(void) { return (ME17_AES_KEY_SET != 0); }

/* --------------------------------------------------------------------------
 * Aes128_Encrypt -- AES-128 ECB encrypt of one 16-byte block.
 *
 * Params:
 *   key : 16-byte AES key (here: the first 16 seed bytes).
 *   in  : 16-byte plaintext block (here: the fixed 0xFF x16 block).
 *   out : 16-byte ciphertext block (the SecurityAccess response material).
 *
 * Uses the mbedTLS implementation built into ESP-IDF (standard AES tables).
 * One block, so no chaining mode / IV is involved.
 * ------------------------------------------------------------------------ */
static void Aes128_Encrypt(const uint8_t key[16], const uint8_t in[16], uint8_t out[16])
{
    mbedtls_aes_context ctx;
    mbedtls_aes_init(&ctx);
    mbedtls_aes_setkey_enc(&ctx, key, 128);
    mbedtls_aes_crypt_ecb(&ctx, MBEDTLS_AES_ENCRYPT, in, out);
    mbedtls_aes_free(&ctx);
}

/* --------------------------------------------------------------------------
 * Receive_Non_Pending -- receive one response, transparently skipping
 * "7F xx 78" (responsePending) frames.
 *
 * Params:
 *   resp, size : response buffer and its capacity.
 *   len        : receives the response length.
 *   timeoutMs  : wait applied to EACH receive attempt.
 *
 * Returns true once a non-pending response is in resp / len; false on a
 * receive timeout or after 16 pending frames in a row.
 * ------------------------------------------------------------------------ */
static bool Receive_Non_Pending(uint8_t *resp, uint16_t size, uint16_t *len, uint32_t timeoutMs)
{
    for (int i = 0; i < 16; i++) {
        if (!Can_Isotp_Receive(resp, size, len, timeoutMs)) return false;
        if (*len >= 3 && resp[0] == 0x7F && resp[2] == 0x78) continue;   /* pending */
        return true;
    }
    return false;
}

/* --------------------------------------------------------------------------
 * Me17_Security_Access -- unlock the ME17 with the seed-derived AES-128 key.
 *
 * Params:
 *   reqId            : CAN ID to send on (CAN_ID_REQUEST in both flows).
 *   requestSeedLevel : SEC_LEVEL_READ (0x81) or SEC_LEVEL_FLASH (0x01). The
 *                      key goes out with requestSeedLevel + 1 (0x82 / 0x02).
 *
 * Returns true when the ECU answers the key with a positive 0x67.
 *
 * Sequence:
 *   1. TX 27 <level>            RX 67 <level> <seed...>   (seed >= 16 bytes)
 *   2. aesKey = first ME17_AES_SEED_KEY_LEN (16) seed bytes.
 *      ct     = AES-128-ECB-encrypt(plaintext = ME17_AES_PLAINTEXT (0xFF x16),
 *                                   key        = aesKey).
 *   3. TX 27 <level+1> <ct[0:ME17_KEY_SEND_LEN]>    RX 67 <level+1>
 *
 * Notes:
 *   - No stored secret: the ECU's own seed is the key material.
 *   - Repeated wrong keys can trigger the ECU's attempt counter / time delay
 *     (NRC 0x36 / 0x37).
 *   - The first bytes of the computed ct are written to the live log as "KEY".
 * ------------------------------------------------------------------------ */
bool Me17_Security_Access(uint32_t reqId, uint8_t requestSeedLevel)
{
    static const uint8_t plaintext[16] = ME17_AES_PLAINTEXT;
    uint8_t resp[64];
    uint16_t rl = 0;

    /* Step 1: request the seed (27 <level>). */
    uint8_t req[2 + 16];
    req[0] = 0x27; req[1] = requestSeedLevel;
    App_Log("SecAccess: request seed (27 %02X)", requestSeedLevel);
    if (!Can_Isotp_Send_On(reqId, req, 2)) { App_Log("SecAccess: TX failed"); return false; }
    if (!Receive_Non_Pending(resp, sizeof(resp), &rl, UDS_SEC_TIMEOUT_MS)) {
        App_Log("SecAccess: no seed response"); return false;
    }
    App_Log_Hex("RX", resp, rl);
    if (rl < 3 || resp[0] != 0x67) { App_Log("SecAccess: bad seed response"); return false; }

    /* seed = resp[2 .. rl-1]. The algorithm uses the first 16 seed bytes AS the
     * AES key; if the ECU returned fewer, zero-pad (the unlock will then fail,
     * which flags a protocol mismatch rather than silently sending junk). */
    uint8_t aesKey[16] = {0};
    uint16_t seedLen = rl - 2;
    uint16_t copyLen = (seedLen < ME17_AES_SEED_KEY_LEN) ? seedLen : ME17_AES_SEED_KEY_LEN;
    if (copyLen > 16) copyLen = 16;
    memcpy(aesKey, &resp[2], copyLen);
    if (seedLen < ME17_AES_SEED_KEY_LEN) {
        App_Log("SecAccess: WARNING -- seed is %u bytes, expected >= %u",
                (unsigned)seedLen, (unsigned)ME17_AES_SEED_KEY_LEN);
    }

    /* Step 2: ct = AES-128(plaintext = 0xFF x16, key = seed[0:16]). */
    uint8_t ct[16];
    Aes128_Encrypt(aesKey, plaintext, ct);
    uint16_t keySend = (ME17_KEY_SEND_LEN > 16) ? 16 : ME17_KEY_SEND_LEN;
    App_Log_Hex("KEY", ct, keySend);

    /* Step 3: send the first keySend ciphertext bytes (27 <level+1> <ct...>). */
    req[0] = 0x27; req[1] = (uint8_t)(requestSeedLevel + 1);
    memcpy(&req[2], ct, keySend);
    App_Log("SecAccess: send key (27 %02X, %u bytes)", req[1], (unsigned)keySend);
    if (!Can_Isotp_Send_On(reqId, req, (uint16_t)(2 + keySend))) { App_Log("SecAccess: TX failed"); return false; }
    if (!Receive_Non_Pending(resp, sizeof(resp), &rl, UDS_SEC_TIMEOUT_MS)) {
        App_Log("SecAccess: no key response"); return false;
    }
    App_Log_Hex("RX", resp, rl);

    bool ok = (rl >= 1 && resp[0] == 0x67);
    App_Log("SecAccess: %s", ok ? "unlocked" : "rejected");
    return ok;
}
