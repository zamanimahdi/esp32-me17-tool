/* ============================================================================
 * Uds_Client.cpp -- UDS service implementations over ISO-TP.
 *
 * GENERIC ISO 14229 client. The ME17 IKCO read/write path does NOT use these
 * service wrappers -- it speaks its own vendor dialect directly in
 * Me17_Flash.cpp / Me17_SecAccess.cpp. From this file the firmware currently
 * calls only Uds_Tester_Present (idle keepalive in Web_Server_Loop). The rest
 * is kept as a complete, compilable library for other ECU families (e.g. the
 * Mahindra seed->key in Seed_Key.*).
 *
 * All requests go out on CAN_ID_REQUEST and replies are read from
 * CAN_ID_RESPONSE. Address/length field widths come from MEM_ADDRESS_BYTES /
 * MEM_LENGTH_BYTES in Me17_Config.h.
 *
 * Stack note: Uds_Read_Memory_By_Address and Uds_Transfer_Data keep 4 KB
 * ISO-TP buffers on the stack (8 KB in Uds_Transfer_Data). Call them only
 * from a task with a large enough stack.
 * ==========================================================================*/

#include "Uds_Client.h"
#include "Can_Isotp.h"
#include "Seed_Key.h"
#include "Me17_Config.h"
#include "App_Log.h"
#include <Arduino.h>
#include <string.h>

/* UDS constants. */
#define NRC_RESPONSE_PENDING    0x78   /* requestCorrectlyReceived-ResponsePending */
#define UDS_NEGATIVE_SID        0x7F

/* NRC of the most recent negative response (0 until one is received). */
static uint8_t lastNrc = 0;

/* --------------------------------------------------------------------------
 * Uds_Last_Nrc -- negative-response code of the last UDS_NEG result.
 *
 * Only meaningful right after a call returned UDS_NEG. It is not cleared by
 * later successful calls, and 0x78 (pending) is never stored here.
 * ------------------------------------------------------------------------ */
uint8_t Uds_Last_Nrc(void) { return lastNrc; }

/* --------------------------------------------------------------------------
 * Build_Addr_Length_Params -- append the addressAndLengthFormatIdentifier and
 * the address/size fields (big-endian) used by 0x23 / 0x34 / 0x35. Returns the
 * number of bytes written to `dst`.
 *
 * Params:
 *   dst     : output buffer; needs 1 + MEM_ADDRESS_BYTES + MEM_LENGTH_BYTES
 *             bytes (9 with the default 4 + 4 configuration).
 *   address : memory address, emitted most-significant byte first.
 *   size    : memory size, emitted most-significant byte first.
 *
 * Layout: [format byte][address ...][size ...], where the format byte is
 * (number of size bytes << 4) | (number of address bytes), e.g. 0x44.
 * ------------------------------------------------------------------------ */
static uint16_t Build_Addr_Length_Params(uint8_t *dst, uint32_t address, uint32_t size)
{
    uint16_t n = 0;
    /* high nibble = #size(length) bytes, low nibble = #address bytes */
    dst[n++] = (uint8_t)(((MEM_LENGTH_BYTES & 0x0F) << 4) | (MEM_ADDRESS_BYTES & 0x0F));
    for (int i = MEM_ADDRESS_BYTES - 1; i >= 0; i--)
        dst[n++] = (uint8_t)((address >> (i * 8)) & 0xFF);
    for (int i = MEM_LENGTH_BYTES - 1; i >= 0; i--)
        dst[n++] = (uint8_t)((size >> (i * 8)) & 0xFF);
    return n;
}

/* ==========================================================================
 * Low-level send/receive with 0x78 (pending) handling.
 * ========================================================================*/

/* --------------------------------------------------------------------------
 * Uds_Send_Receive -- send one UDS request and wait for its final response.
 *
 * Params:
 *   req, reqLen : complete request, service ID first (e.g. {0x10, 0x02}).
 *   resp        : buffer for the response, service ID first.
 *   respSize    : capacity of `resp`.
 *   respLen     : receives the response length on UDS_OK (may be nullptr).
 *
 * Returns:
 *   UDS_OK       positive response (resp[0] == req[0] + 0x40).
 *   UDS_NEG      negative response 7F <sid> <nrc>; nrc saved for Uds_Last_Nrc.
 *   UDS_TIMEOUT  nothing received in time, or more than 16 "pending" replies.
 *   UDS_BUS_ERR  the request could not be transmitted.
 *   UDS_BAD_RESP reply is neither negative nor the expected positive SID.
 *
 * The first wait uses UDS_P2_TIMEOUT_MS. After a 7F xx 78 (responsePending)
 * every further wait uses the longer UDS_P2_STAR_TIMEOUT_MS. Request and
 * every reply are hex-logged as "TX" / "RX" lines.
 * ------------------------------------------------------------------------ */
udsStatus_t Uds_Send_Receive(const uint8_t *req, uint16_t reqLen,
                             uint8_t *resp, uint16_t respSize, uint16_t *respLen)
{
    App_Log_Hex("TX", req, reqLen);
    if (!Can_Isotp_Send(req, reqLen)) {
        App_Log("UDS: transmit failed (CAN bus error)");
        return UDS_BUS_ERR;
    }

    uint32_t timeout = UDS_P2_TIMEOUT_MS;
    for (int attempt = 0; attempt < 16; attempt++) {
        uint16_t len = 0;
        if (!Can_Isotp_Receive(resp, respSize, &len, timeout)) {
            App_Log("UDS: no response (timeout)");
            return UDS_TIMEOUT;
        }
        App_Log_Hex("RX", resp, len);

        if (len >= 3 && resp[0] == UDS_NEGATIVE_SID) {
            uint8_t nrc = resp[2];
            if (nrc == NRC_RESPONSE_PENDING) {
                /* ECU is still working; wait with the extended timeout. */
                timeout = UDS_P2_STAR_TIMEOUT_MS;
                continue;
            }
            lastNrc = nrc;
            App_Log("UDS: negative response, service 0x%02X, NRC 0x%02X (%s)",
                    resp[1], nrc, Uds_Nrc_Text(nrc));
            return UDS_NEG;
        }

        /* Positive response: SID must be requestSID + 0x40. */
        if (len >= 1 && resp[0] == (uint8_t)(req[0] + 0x40)) {
            if (respLen) *respLen = len;
            return UDS_OK;
        }

        App_Log("UDS: malformed response (SID 0x%02X)", len ? resp[0] : 0);
        return UDS_BAD_RESP;
    }
    return UDS_TIMEOUT;   /* too many pending responses */
}

/* ==========================================================================
 * Individual services
 * ========================================================================*/

/* --------------------------------------------------------------------------
 * Uds_Diagnostic_Session -- service 0x10 DiagnosticSessionControl.
 *
 * Params:
 *   sessionType : 0x01 default, 0x02 programming, 0x03 extended, or an
 *                 ECU-specific value.
 *
 * Returns the Uds_Send_Receive status. The session timing parameters in the
 * positive response are ignored.
 * ------------------------------------------------------------------------ */
udsStatus_t Uds_Diagnostic_Session(uint8_t sessionType)
{
    uint8_t req[2] = { 0x10, sessionType };
    uint8_t resp[32]; uint16_t rl = 0;
    App_Log("UDS: DiagnosticSessionControl 0x%02X", sessionType);
    return Uds_Send_Receive(req, 2, resp, sizeof(resp), &rl);
}

/* --------------------------------------------------------------------------
 * Uds_Tester_Present -- service 0x3E TesterPresent keepalive (3E 80).
 *
 * Sub-function 0x80 sets suppressPosRspMsgIndicationBit, so the ECU stays
 * silent and no response is awaited or read.
 *
 * Returns UDS_OK when the frame was queued, UDS_BUS_ERR otherwise. UDS_OK
 * therefore does NOT prove that an ECU is listening.
 *
 * Called every TESTER_PRESENT_PERIOD_MS from Web_Server_Loop while connected
 * and idle. (Me17_Flash.cpp uses its own "3E 00" variant that reads the
 * reply back during long transfers.)
 * ------------------------------------------------------------------------ */
udsStatus_t Uds_Tester_Present(void)
{
    /* subfunction 0x80 = suppress positive response message */
    uint8_t req[2] = { 0x3E, 0x80 };
    /* We do not expect a reply (suppressed); just put it on the bus. */
    App_Log_Hex("TX", req, 2);
    return Can_Isotp_Send(req, 2) ? UDS_OK : UDS_BUS_ERR;
}

/* --------------------------------------------------------------------------
 * Uds_Security_Access -- service 0x27 with the Mahindra-family seed->key.
 *
 * NOT used for ME17 IKCO (that is AES-128, see Me17_Security_Access).
 *
 * Params:
 *   requestSeedSub : odd "request seed" sub-function (0x01, 0x03, ...). The
 *                    key is sent with requestSeedSub + 1.
 *
 * Sequence:
 *   1. 27 <sub>            -> 67 <sub> <seed...>
 *   2. An all-zero seed means the ECU is already unlocked -> UDS_OK, no key.
 *   3. key = Seed_Key_Compute_Bytes(seed), using SEEDKEY_LEVEL (1 -> 4-byte
 *      key, 3 -> 8-byte key) and SEEDKEY_WIRE_BIG_ENDIAN from Me17_Config.h.
 *   4. 27 <sub+1> <key...> -> 67 <sub+1>
 *
 * Returns UDS_OK when the ECU accepts the key; UDS_BAD_RESP if the seed
 * response is too short or the level configuration is invalid; otherwise the
 * status of the failing exchange (UDS_NEG with NRC 0x35 = invalidKey).
 * The computed key is logged as a "KEY" line.
 * ------------------------------------------------------------------------ */
udsStatus_t Uds_Security_Access(uint8_t requestSeedSub)
{
    uint8_t req[16];
    uint8_t resp[64];
    uint16_t rl = 0;
    udsStatus_t st;

    /* Step 1: request the seed. */
    req[0] = 0x27;
    req[1] = requestSeedSub;
    App_Log("UDS: SecurityAccess request seed (level sub 0x%02X)", requestSeedSub);
    st = Uds_Send_Receive(req, 2, resp, sizeof(resp), &rl);
    if (st != UDS_OK) return st;
    if (rl < 2 + 1) return UDS_BAD_RESP;      /* need SID + sub + >=1 seed byte */

    /* Seed bytes follow resp[0]=0x67, resp[1]=sub. */
    const uint8_t *seed = &resp[2];
    uint16_t seedLen = rl - 2;

    /* If the seed is all zero, the ECU is already unlocked. */
    bool allZero = true;
    for (uint16_t i = 0; i < seedLen; i++) if (seed[i]) { allZero = false; break; }
    if (allZero) {
        App_Log("UDS: seed is zero -> already unlocked");
        return UDS_OK;
    }

    /* Step 2: compute the key with the ported algorithm. */
    uint8_t key[8];
    uint32_t keyLen = Seed_Key_Compute_Bytes(seed, seedLen, key, sizeof(key),
                                             SEEDKEY_LEVEL, SEEDKEY_WIRE_BIG_ENDIAN);
    if (keyLen == 0) {
        App_Log("UDS: seed->key failed (bad level/length config)");
        return UDS_BAD_RESP;
    }
    App_Log_Hex("KEY", key, keyLen);

    /* Step 3: send the key. Send-key subfunction = request-seed subfunction + 1. */
    req[0] = 0x27;
    req[1] = (uint8_t)(requestSeedSub + 1);
    memcpy(&req[2], key, keyLen);
    App_Log("UDS: SecurityAccess send key (sub 0x%02X)", req[1]);
    return Uds_Send_Receive(req, (uint16_t)(2 + keyLen), resp, sizeof(resp), &rl);
}

/* --------------------------------------------------------------------------
 * Uds_Read_Memory_By_Address -- service 0x23.
 *
 * Params:
 *   address : first address to read.
 *   size    : number of bytes; must fit in one ISO-TP response, i.e. at most
 *             ISOTP_MAX_MESSAGE - 1 (4095) bytes.
 *   out     : destination, at least `size` bytes.
 *
 * Request : 23 <format> <address> <size>   (see Build_Addr_Length_Params)
 * Response: 63 <data...>
 *
 * Returns UDS_OK with `size` bytes copied to `out`; UDS_BAD_RESP if the ECU
 * returned fewer bytes than requested; otherwise the transport/UDS status.
 * Uses a 4 KB stack buffer.
 * ------------------------------------------------------------------------ */
udsStatus_t Uds_Read_Memory_By_Address(uint32_t address, uint32_t size, uint8_t *out)
{
    uint8_t req[16];
    uint16_t n = 0;
    req[n++] = 0x23;
    n += Build_Addr_Length_Params(&req[n], address, size);

    uint8_t resp[ISOTP_MAX_MESSAGE];
    uint16_t rl = 0;
    udsStatus_t st = Uds_Send_Receive(req, n, resp, sizeof(resp), &rl);
    if (st != UDS_OK) return st;
    if (rl < 1 + size) return UDS_BAD_RESP;
    memcpy(out, &resp[1], size);
    return UDS_OK;
}

/* --------------------------------------------------------------------------
 * Uds_Request_Download -- service 0x34: announce a tester -> ECU transfer.
 *
 * Params:
 *   address     : destination address in the ECU.
 *   size        : total number of bytes that will be transferred.
 *   maxBlockLen : receives the ECU's maxNumberOfBlockLength (may be nullptr);
 *                 set to 0 if the response carries none.
 *
 * Request : 34 <ME17_WRITE_DATA_FORMAT> <format> <address> <size>
 * Response: 74 <lengthFormat> <maxNumberOfBlockLength...>
 *
 * maxNumberOfBlockLength counts the whole 0x36 message (service byte + block
 * counter + data), so each Uds_Transfer_Data chunk may carry at most
 * maxBlockLen - 2 data bytes.
 * ------------------------------------------------------------------------ */
udsStatus_t Uds_Request_Download(uint32_t address, uint32_t size, uint32_t *maxBlockLen)
{
    uint8_t req[16];
    uint16_t n = 0;
    req[n++] = 0x34;
    req[n++] = ME17_WRITE_DATA_FORMAT;        /* dataFormatIdentifier */
    n += Build_Addr_Length_Params(&req[n], address, size);

    uint8_t resp[32];
    uint16_t rl = 0;
    App_Log("UDS: RequestDownload addr=0x%08X size=%u", (unsigned)address, (unsigned)size);
    udsStatus_t st = Uds_Send_Receive(req, n, resp, sizeof(resp), &rl);
    if (st != UDS_OK) return st;

    /* Response: 0x74, lengthFormatIdentifier, maxNumberOfBlockLength bytes. */
    if (rl >= 2) {
        uint8_t nBytes = (resp[1] >> 4) & 0x0F;
        uint32_t mbl = 0;
        for (uint8_t i = 0; i < nBytes && (2 + i) < rl; i++)
            mbl = (mbl << 8) | resp[2 + i];
        if (maxBlockLen) *maxBlockLen = mbl;
    } else if (maxBlockLen) {
        *maxBlockLen = 0;
    }
    return UDS_OK;
}

/* --------------------------------------------------------------------------
 * Uds_Request_Upload -- service 0x35: announce an ECU -> tester transfer.
 *
 * Mirror image of Uds_Request_Download (same parameters and response
 * parsing); the positive response SID is 0x75. This is the STANDARD form.
 * The ME17 read path instead uses the vendor variant "35 80 <addr24> 20",
 * which returns the data directly -- see Me17_Read_Dump.
 * ------------------------------------------------------------------------ */
udsStatus_t Uds_Request_Upload(uint32_t address, uint32_t size, uint32_t *maxBlockLen)
{
    uint8_t req[16];
    uint16_t n = 0;
    req[n++] = 0x35;
    req[n++] = ME17_WRITE_DATA_FORMAT;        /* dataFormatIdentifier */
    n += Build_Addr_Length_Params(&req[n], address, size);

    uint8_t resp[32];
    uint16_t rl = 0;
    App_Log("UDS: RequestUpload addr=0x%08X size=%u", (unsigned)address, (unsigned)size);
    udsStatus_t st = Uds_Send_Receive(req, n, resp, sizeof(resp), &rl);
    if (st != UDS_OK) return st;

    if (rl >= 2) {
        uint8_t nBytes = (resp[1] >> 4) & 0x0F;
        uint32_t mbl = 0;
        for (uint8_t i = 0; i < nBytes && (2 + i) < rl; i++)
            mbl = (mbl << 8) | resp[2 + i];
        if (maxBlockLen) *maxBlockLen = mbl;
    } else if (maxBlockLen) {
        *maxBlockLen = 0;
    }
    return UDS_OK;
}

/* --------------------------------------------------------------------------
 * Uds_Transfer_Data -- service 0x36: move one block of a download / upload.
 *
 * Params:
 *   blockSeq    : blockSequenceCounter; starts at 1 and wraps 0xFF -> 0x00.
 *   data, len   : download only -- the chunk to send (nullptr / 0 for upload).
 *                 len is limited to ISOTP_MAX_MESSAGE - 2 bytes.
 *   out, outSize: upload only -- buffer for the returned bytes (may be
 *                 nullptr for a download).
 *   outLen      : receives the number of bytes copied to `out`. Data that
 *                 does not fit in outSize is silently truncated.
 *
 * Request : 36 <blockSeq> [data...]
 * Response: 76 <blockSeq> [data...]
 *
 * Returns UDS_OK on a positive response. The echoed block counter is NOT
 * compared with the one sent. UDS_BAD_RESP if `len` does not fit.
 * Uses two 4 KB stack buffers (8 KB total).
 * ------------------------------------------------------------------------ */
udsStatus_t Uds_Transfer_Data(uint8_t blockSeq, const uint8_t *data, uint16_t len,
                              uint8_t *out, uint16_t outSize, uint16_t *outLen)
{
    uint8_t req[ISOTP_MAX_MESSAGE];
    uint16_t n = 0;
    req[n++] = 0x36;
    req[n++] = blockSeq;
    if (data && len) {
        if ((uint32_t)n + len > sizeof(req)) return UDS_BAD_RESP;
        memcpy(&req[n], data, len);
        n += len;
    }

    uint8_t resp[ISOTP_MAX_MESSAGE];
    uint16_t rl = 0;
    udsStatus_t st = Uds_Send_Receive(req, n, resp, sizeof(resp), &rl);
    if (st != UDS_OK) return st;

    /* Response: 0x76, blockSequenceCounter, [data for upload]. */
    if (out && outLen) {
        uint16_t dataLen = (rl >= 2) ? (uint16_t)(rl - 2) : 0;
        if (dataLen > outSize) dataLen = outSize;
        if (dataLen) memcpy(out, &resp[2], dataLen);
        *outLen = dataLen;
    }
    return UDS_OK;
}

/* --------------------------------------------------------------------------
 * Uds_Request_Transfer_Exit -- service 0x37: end a download / upload.
 *
 * Sent with no parameters after the last Uds_Transfer_Data block. Returns
 * the Uds_Send_Receive status (positive response SID 0x77).
 * ------------------------------------------------------------------------ */
udsStatus_t Uds_Request_Transfer_Exit(void)
{
    uint8_t req[1] = { 0x37 };
    uint8_t resp[16]; uint16_t rl = 0;
    App_Log("UDS: RequestTransferExit");
    return Uds_Send_Receive(req, 1, resp, sizeof(resp), &rl);
}

/* --------------------------------------------------------------------------
 * Uds_Routine_Control -- service 0x31: start / stop / query an ECU routine
 * (e.g. erase memory, check programming dependencies).
 *
 * Params:
 *   routineType : 0x01 start, 0x02 stop, 0x03 request results.
 *   routineId   : 16-bit routine identifier, sent big-endian.
 *   data, len   : optional routine parameters (at most 60 bytes).
 *   out, outSize: optional buffer for the routine result bytes.
 *   outLen      : receives the number of result bytes copied (truncated to
 *                 outSize).
 *
 * Request : 31 <type> <idHi> <idLo> [params...]
 * Response: 71 <type> <idHi> <idLo> [results...]
 *
 * Returns UDS_OK on a positive response; UDS_BAD_RESP if the parameters do
 * not fit the 64-byte request buffer. Responses longer than 128 bytes are
 * rejected by the transport.
 * ------------------------------------------------------------------------ */
udsStatus_t Uds_Routine_Control(uint8_t routineType, uint16_t routineId,
                                const uint8_t *data, uint16_t len,
                                uint8_t *out, uint16_t outSize, uint16_t *outLen)
{
    uint8_t req[64];
    uint16_t n = 0;
    req[n++] = 0x31;
    req[n++] = routineType;
    req[n++] = (uint8_t)((routineId >> 8) & 0xFF);
    req[n++] = (uint8_t)(routineId & 0xFF);
    if (data && len) {
        if ((uint32_t)n + len > sizeof(req)) return UDS_BAD_RESP;
        memcpy(&req[n], data, len);
        n += len;
    }

    uint8_t resp[128];
    uint16_t rl = 0;
    App_Log("UDS: RoutineControl type=0x%02X id=0x%04X", routineType, routineId);
    udsStatus_t st = Uds_Send_Receive(req, n, resp, sizeof(resp), &rl);
    if (st != UDS_OK) return st;

    /* Response: 0x71, type, routineId hi, lo, [results]. */
    if (out && outLen) {
        uint16_t dataLen = (rl >= 4) ? (uint16_t)(rl - 4) : 0;
        if (dataLen > outSize) dataLen = outSize;
        if (dataLen) memcpy(out, &resp[4], dataLen);
        *outLen = dataLen;
    }
    return UDS_OK;
}

/* --------------------------------------------------------------------------
 * Uds_Ecu_Reset -- service 0x11 ECUReset.
 *
 * Params:
 *   resetType : 0x01 hardReset, 0x02 keyOffOnReset, 0x03 softReset.
 *
 * Returns UDS_OK when the ECU acknowledges (0x51) before rebooting. Some
 * ECUs reset without answering, which shows up here as UDS_TIMEOUT.
 * ------------------------------------------------------------------------ */
udsStatus_t Uds_Ecu_Reset(uint8_t resetType)
{
    uint8_t req[2] = { 0x11, resetType };
    uint8_t resp[16]; uint16_t rl = 0;
    App_Log("UDS: ECUReset 0x%02X", resetType);
    return Uds_Send_Receive(req, 2, resp, sizeof(resp), &rl);
}

/* ==========================================================================
 * Text helpers
 * ========================================================================*/

/* --------------------------------------------------------------------------
 * Uds_Status_Text -- short English text for a udsStatus_t value.
 * Returns a pointer to a constant string (never nullptr, never freed).
 * ------------------------------------------------------------------------ */
const char *Uds_Status_Text(udsStatus_t status)
{
    switch (status) {
        case UDS_OK:       return "OK";
        case UDS_TIMEOUT:  return "timeout (no response)";
        case UDS_NEG:      return "negative response";
        case UDS_BUS_ERR:  return "CAN bus error";
        case UDS_BAD_RESP: return "malformed response";
        default:           return "unknown";
    }
}

/* --------------------------------------------------------------------------
 * Uds_Nrc_Text -- ISO 14229 name of a negative-response code.
 *
 * Covers the codes that matter for session / security / transfer work.
 * Unknown codes return a generic pointer to the standard's NRC table.
 * Returns a constant string (never nullptr).
 * ------------------------------------------------------------------------ */
const char *Uds_Nrc_Text(uint8_t nrc)
{
    switch (nrc) {
        case 0x10: return "generalReject";
        case 0x11: return "serviceNotSupported";
        case 0x12: return "subFunctionNotSupported";
        case 0x13: return "incorrectMessageLengthOrInvalidFormat";
        case 0x22: return "conditionsNotCorrect";
        case 0x24: return "requestSequenceError";
        case 0x31: return "requestOutOfRange";
        case 0x33: return "securityAccessDenied";
        case 0x35: return "invalidKey";
        case 0x36: return "exceedNumberOfAttempts";
        case 0x37: return "requiredTimeDelayNotExpired";
        case 0x70: return "uploadDownloadNotAccepted";
        case 0x71: return "transferDataSuspended";
        case 0x72: return "generalProgrammingFailure";
        case 0x73: return "wrongBlockSequenceCounter";
        case 0x78: return "responsePending";
        case 0x7E: return "subFunctionNotSupportedInActiveSession";
        case 0x7F: return "serviceNotSupportedInActiveSession";
        default:   return "see ISO 14229 NRC table";
    }
}
