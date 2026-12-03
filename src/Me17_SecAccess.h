/* ============================================================================
 * Me17_SecAccess.h -- ME17 IKCO SecurityAccess (0x27) via AES-128.
 *
 * RECOVERED algorithm (see Me17_Config.h and the companion ecuprog-re repo,
 * virtual_device/PROTOCOL_DONGLE.md). ME17 IKCO's stock SecurityAccess uses the
 * ECU's own seed as the AES key: key = AES-128(plaintext = 0xFF x16, key =
 * seed[0:16]), and only the first 5 ciphertext bytes are sent back. There is no
 * stored secret. (This is NOT the mahindra seed->key -- that is a different
 * vehicle family; see Seed_Key.*, kept for those.) The 0x27 request-seed /
 * send-key exchange uses mbedTLS AES-128 (built into ESP-IDF).
 * ==========================================================================*/

#ifndef ME17_SECACCESS_H
#define ME17_SECACCESS_H

#include <stdint.h>
#include <stdbool.h>

/* Perform SecurityAccess on `reqId` at `requestSeedLevel` (e.g. 0x81 for READ,
 * 0x01 for WRITE). Requests the seed, computes the AES-128 key, sends it, and
 * returns true if the ECU accepts the key (positive 0x67). The key is sent
 * with sub-function requestSeedLevel + 1. Blocking: up to UDS_SEC_TIMEOUT_MS
 * per receive attempt. */
bool Me17_Security_Access(uint32_t reqId, uint8_t requestSeedLevel);

/* LEGACY, retained for the /api/aeskey endpoint: the recovered algorithm needs
 * no key, so a key supplied here is accepted and ignored. */
void Me17_SecAccess_Set_Key(const uint8_t key[16]);

/* True when the unlock can be attempted. Always true now (ME17_AES_KEY_SET == 1,
 * the algorithm is self-contained). "Ready to try", not "will succeed". */
bool Me17_SecAccess_Key_Available(void);

#endif /* ME17_SECACCESS_H */
