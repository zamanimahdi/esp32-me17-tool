/* ============================================================================
 * Uds_Client.h -- UDS (ISO 14229) services over ISO-TP.
 *
 * Thin, self-contained GENERIC client for the common UDS flashing services.
 * Each call sends a request, waits for the response (handling the 0x7F / 0x78
 * "response pending" case), and returns a status. Raw bytes are logged via
 * App_Log so the browser live-log shows the exchange.
 *
 * NOTE: the ME17 IKCO read/write flow does NOT go through these wrappers; it
 * uses its own vendor sequences in Me17_Flash.* / Me17_SecAccess.*. Today
 * only Uds_Tester_Present is called by the firmware (idle keepalive). The
 * rest is a library for other ECU families.
 *
 * The generic parameters (address/length widths, data format, seed->key
 * level) are the "Generic UDS library defaults" in Me17_Config.h.
 * ==========================================================================*/

#ifndef UDS_CLIENT_H
#define UDS_CLIENT_H

#include <stdint.h>
#include <stdbool.h>

/* Status of a UDS exchange. */
typedef enum {
    UDS_OK       = 0,   /* positive response received                        */
    UDS_TIMEOUT  = 1,   /* no response within the timeout                    */
    UDS_NEG      = 2,   /* negative response (see Uds_Last_Nrc)              */
    UDS_BUS_ERR  = 3,   /* could not transmit / bus error                    */
    UDS_BAD_RESP = 4    /* response malformed or service id mismatch         */
} udsStatus_t;

/* Last negative-response code (NRC) from a UDS_NEG result. */
uint8_t Uds_Last_Nrc(void);

/* Low-level: send a full service request and get the response payload. On
 * UDS_OK, *respLen holds the response length and resp[0] is the response SID
 * (request SID + 0x40). Handles 0x78 (pending) by waiting longer. */
udsStatus_t Uds_Send_Receive(const uint8_t *req, uint16_t reqLen,
                             uint8_t *resp, uint16_t respSize, uint16_t *respLen);

/* 0x10 DiagnosticSessionControl. */
udsStatus_t Uds_Diagnostic_Session(uint8_t sessionType);

/* 0x3E TesterPresent (keepalive). Uses the suppress-positive-response bit so
 * the ECU stays quiet. */
udsStatus_t Uds_Tester_Present(void);

/* 0x27 SecurityAccess. Requests the seed at `requestSeedSub`, computes the key
 * with the ported Mahindra-family seed->key algorithm (level/endianness from
 * config), and sends it. Returns UDS_OK when the ECU accepts the key (or the
 * seed is all zero = already unlocked). Not for ME17 -- use
 * Me17_Security_Access there. */
udsStatus_t Uds_Security_Access(uint8_t requestSeedSub);

/* 0x23 ReadMemoryByAddress. Reads `size` bytes from `address` into out (which
 * must hold at least `size` bytes). */
udsStatus_t Uds_Read_Memory_By_Address(uint32_t address, uint32_t size,
                                       uint8_t *out);

/* 0x34 RequestDownload / 0x35 RequestUpload. On UDS_OK, *maxBlockLen holds the
 * maximum TransferData block length the ECU reports (including the service
 * byte + block sequence counter per ISO 14229). */
udsStatus_t Uds_Request_Download(uint32_t address, uint32_t size,
                                 uint32_t *maxBlockLen);

/* 0x35 RequestUpload (ECU -> tester); same parameters as RequestDownload. */
udsStatus_t Uds_Request_Upload(uint32_t address, uint32_t size,
                               uint32_t *maxBlockLen);

/* 0x36 TransferData. `blockSeq` is the 1-based block sequence counter. For a
 * download, `data`/`len` is the chunk to send. For an upload, pass data=nullptr
 * and the read bytes are returned in `out` (up to outSize), with *outLen set. */
udsStatus_t Uds_Transfer_Data(uint8_t blockSeq, const uint8_t *data, uint16_t len,
                              uint8_t *out, uint16_t outSize, uint16_t *outLen);

/* 0x37 RequestTransferExit. */
udsStatus_t Uds_Request_Transfer_Exit(void);

/* 0x31 RoutineControl. `routineType` 0x01=start, 0x02=stop, 0x03=requestResults.
 * Optional `data`/`len` are routine parameters; the response payload (after the
 * echoed type + routine id) is returned in out/outLen. */
udsStatus_t Uds_Routine_Control(uint8_t routineType, uint16_t routineId,
                                const uint8_t *data, uint16_t len,
                                uint8_t *out, uint16_t outSize, uint16_t *outLen);

/* 0x11 ECUReset. */
udsStatus_t Uds_Ecu_Reset(uint8_t resetType);

/* Human-readable text for a status, for logs and the UI. */
const char *Uds_Status_Text(udsStatus_t status);

/* ISO 14229 name of a negative-response code (generic text if unknown). */
const char *Uds_Nrc_Text(uint8_t nrc);

#endif /* UDS_CLIENT_H */
