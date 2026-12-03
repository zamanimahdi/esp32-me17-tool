/* ============================================================================
 * Can_Isotp.cpp -- TWAI + ISO-TP implementation.
 *
 * ISO-TP (ISO 15765-2) frame types on classic 8-byte CAN frames:
 *   SF  (single frame)      PCI = 0x0L         where L = length (1..7)
 *   FF  (first frame)       PCI = 0x1L LL      12-bit total length
 *   CF  (consecutive frame) PCI = 0x2N         N = sequence number (0..15)
 *   FC  (flow control)      PCI = 0x30 BS STmin (0x30 = ContinueToSend)
 *
 * The diagnostic CAN IDs, extended-ID flag and padding come from the protocol
 * spec (CAN_ID_REQUEST / CAN_ID_RESPONSE / CAN_ID_EXTENDED in Me17_Config.h).
 * Classic CAN frames are padded to 8 bytes with ISOTP_PADDING_BYTE, which many
 * ECUs require.
 * ==========================================================================*/

#include "Can_Isotp.h"
#include "Me17_Config.h"
#include "driver/twai.h"
#include <Arduino.h>
#include <string.h>

/* Flow-control values WE advertise when receiving a multi-frame response:
 *   block size 0  = ECU may send all consecutive frames without pausing
 *   STmin 0       = no minimum separation time required */
#define ISOTP_RX_BLOCK_SIZE 0
#define ISOTP_RX_ST_MIN     0

/* True while the TWAI driver is installed and running. */
static bool canStarted = false;

/* The request CAN ID the current Send uses. Defaults to CAN_ID_REQUEST; the
 * multi-frame helper reads it so first/consecutive frames share one ID. It is
 * also the ID used for the flow-control frame sent by Can_Isotp_Receive, i.e.
 * the ID of the most recent Can_Isotp_Send_On call. */
static uint32_t txRequestId = CAN_ID_REQUEST;

/* --------------------------------------------------------------------------
 * Build_Tx_Frame -- fill a twai_message_t with the request ID and 8 padded
 * data bytes. Centralises the ID / extended-ID choice.
 *
 * Params:
 *   msg  : frame to fill (fully overwritten).
 *   data : PCI + payload bytes for this frame.
 *   len  : number of valid bytes in `data` (1..8). Bytes len..7 are filled
 *          with ISOTP_PADDING_BYTE and the DLC is always 8.
 *
 * The CAN ID comes from the file-level txRequestId, 11-bit or 29-bit
 * according to CAN_ID_EXTENDED.
 * ------------------------------------------------------------------------ */
static void Build_Tx_Frame(twai_message_t *msg, const uint8_t *data, uint8_t len)
{
    memset(msg, 0, sizeof(*msg));
    msg->identifier = txRequestId;
    msg->extd = (CAN_ID_EXTENDED != 0) ? 1 : 0;
    msg->data_length_code = 8;                 /* always send padded 8 bytes  */
    for (int i = 0; i < 8; i++)
        msg->data[i] = (i < len) ? data[i] : ISOTP_PADDING_BYTE;
}

/* --------------------------------------------------------------------------
 * Transmit_Raw -- queue one raw CAN frame, waiting up to timeoutMs.
 *
 * Params:
 *   msg       : frame to send (built by Build_Tx_Frame).
 *   timeoutMs : how long to wait for space in the driver TX queue.
 *
 * Returns true when the frame was accepted by the TWAI driver. NOTE: this
 * means "queued", not "acknowledged on the bus" -- with no ECU / transceiver
 * attached the first frames still return true until the queue fills or the
 * controller goes bus-off.
 * ------------------------------------------------------------------------ */
static bool Transmit_Raw(const twai_message_t *msg, uint32_t timeoutMs)
{
    return twai_transmit(msg, pdMS_TO_TICKS(timeoutMs)) == ESP_OK;
}

/* --------------------------------------------------------------------------
 * Receive_Raw_Matching -- pull frames until one arrives whose ID matches the
 * expected ECU response ID, or until the deadline passes. Frames with other
 * IDs are discarded. Returns true and fills *out on a match.
 *
 * Params:
 *   out       : receives the matching frame.
 *   timeoutMs : total time budget for the whole wait (not per frame).
 *
 * The ID filter is done here in software (the hardware filter accepts all),
 * and only CAN_ID_RESPONSE is accepted regardless of which request ID was
 * used. The deadline maths uses signed differences of millis(), so it stays
 * correct across the 49-day millis() roll-over.
 * ------------------------------------------------------------------------ */
static bool Receive_Raw_Matching(twai_message_t *out, uint32_t timeoutMs)
{
    uint32_t deadline = millis() + timeoutMs;
    for (;;) {
        int32_t remaining = (int32_t)(deadline - millis());
        if (remaining < 0) remaining = 0;
        twai_message_t msg;
        if (twai_receive(&msg, pdMS_TO_TICKS((uint32_t)remaining)) == ESP_OK) {
            if (msg.identifier == CAN_ID_RESPONSE) {
                *out = msg;
                return true;
            }
            /* not our response ID -- ignore and keep waiting */
        }
        if ((int32_t)(deadline - millis()) <= 0) return false;
    }
}

/* ==========================================================================
 * Public API
 * ========================================================================*/

/* --------------------------------------------------------------------------
 * Can_Isotp_Begin -- install and start the TWAI (CAN) driver.
 *
 * Params:
 *   bitrateKbps : 125, 250, 500 or 1000. Any other value silently falls back
 *                 to 500 kbit/s.
 *
 * Returns true when the driver is installed and started.
 *
 * Uses CAN_TX_GPIO / CAN_RX_GPIO in normal (acknowledging) mode with a
 * 32-frame RX queue and a 16-frame TX queue, and an accept-all hardware
 * filter. If the driver is already running it is stopped first, so calling
 * this again is the supported way to change the bitrate.
 * ------------------------------------------------------------------------ */
bool Can_Isotp_Begin(uint32_t bitrateKbps)
{
    if (canStarted) Can_Isotp_End();

    twai_general_config_t gCfg = TWAI_GENERAL_CONFIG_DEFAULT(
        (gpio_num_t)CAN_TX_GPIO, (gpio_num_t)CAN_RX_GPIO, TWAI_MODE_NORMAL);
    gCfg.rx_queue_len = 32;
    gCfg.tx_queue_len = 16;

    twai_timing_config_t tCfg;
    switch (bitrateKbps) {
        case 125:  tCfg = TWAI_TIMING_CONFIG_125KBITS();  break;
        case 250:  tCfg = TWAI_TIMING_CONFIG_250KBITS();  break;
        case 1000: tCfg = TWAI_TIMING_CONFIG_1MBITS();    break;
        case 500:
        default:   tCfg = TWAI_TIMING_CONFIG_500KBITS();  break;
    }

    /* Accept everything; we filter by ID in software (Receive_Raw_Matching). */
    twai_filter_config_t fCfg = TWAI_FILTER_CONFIG_ACCEPT_ALL();

    if (twai_driver_install(&gCfg, &tCfg, &fCfg) != ESP_OK) return false;
    if (twai_start() != ESP_OK) { twai_driver_uninstall(); return false; }

    canStarted = true;
    return true;
}

/* --------------------------------------------------------------------------
 * Can_Isotp_End -- stop and uninstall the TWAI driver.
 *
 * Safe to call when the driver is not running (does nothing). Frames still
 * waiting in the RX/TX queues are discarded.
 * ------------------------------------------------------------------------ */
void Can_Isotp_End(void)
{
    if (!canStarted) return;
    twai_stop();
    twai_driver_uninstall();
    canStarted = false;
}

/* --------------------------------------------------------------------------
 * Can_Isotp_Is_Started -- true while the TWAI driver is installed + running.
 * Says nothing about whether an ECU is actually answering on the bus.
 * ------------------------------------------------------------------------ */
bool Can_Isotp_Is_Started(void) { return canStarted; }

/* --------------------------------------------------------------------------
 * Can_Isotp_Send -- send a full ISO-TP message on the default request ID.
 *
 * Thin wrapper: Can_Isotp_Send_On(CAN_ID_REQUEST, data, len). See that
 * function for parameters, limits and return value.
 * ------------------------------------------------------------------------ */
bool Can_Isotp_Send(const uint8_t *data, uint16_t len)
{
    return Can_Isotp_Send_On(CAN_ID_REQUEST, data, len);
}

/* --------------------------------------------------------------------------
 * Can_Isotp_Send_On -- send one complete ISO-TP message on a chosen CAN ID.
 *
 * Params:
 *   reqId : CAN ID to transmit on (CAN_ID_REQUEST 0x7E0, or CAN_ID_VENDOR
 *           0x101 for the write Stage-A handshake). It is remembered in
 *           txRequestId and reused for later flow-control frames.
 *   data  : the service bytes to send, e.g. {0x27, 0x81}.
 *   len   : 1..ISOTP_MAX_MESSAGE bytes.
 *
 * Returns true when every frame was queued; false if the driver is not
 * started, len is out of range, a transmit timed out, or the ECU's flow
 * control was missing / not a flow-control frame / signalled overflow.
 *
 * Framing:
 *   len <= 7 : one Single Frame.
 *   len >  7 : First Frame (6 payload bytes), wait for the ECU's Flow
 *              Control, then Consecutive Frames of up to 7 bytes each. The
 *              ECU's STmin (frame gap) and block size are honoured.
 *
 * Known simplifications:
 *   - Flow status 1 ("wait") is treated like "continue"; no extra FC is
 *     awaited.
 *   - On a mid-message flow control only the frame type is checked, not the
 *     flow status.
 *   - This only transmits. Call Can_Isotp_Receive afterwards for the reply.
 * ------------------------------------------------------------------------ */
bool Can_Isotp_Send_On(uint32_t reqId, const uint8_t *data, uint16_t len)
{
    if (!canStarted || len == 0 || len > ISOTP_MAX_MESSAGE) return false;
    txRequestId = reqId;        /* Build_Tx_Frame uses this for every frame */

    /* ---- Single frame: payload fits in 7 bytes ------------------------- */
    if (len <= 7) {
        uint8_t frame[8];
        frame[0] = (uint8_t)(0x00 | (len & 0x0F));     /* SF, length in low nibble */
        memcpy(&frame[1], data, len);
        twai_message_t msg;
        Build_Tx_Frame(&msg, frame, (uint8_t)(len + 1));
        return Transmit_Raw(&msg, UDS_P2_TIMEOUT_MS);
    }

    /* ---- Multi-frame: first frame then consecutive frames -------------- */
    uint8_t ff[8];
    ff[0] = (uint8_t)(0x10 | ((len >> 8) & 0x0F));     /* FF, high nibble of len */
    ff[1] = (uint8_t)(len & 0xFF);
    memcpy(&ff[2], data, 6);                            /* first 6 payload bytes */
    {
        twai_message_t msg;
        Build_Tx_Frame(&msg, ff, 8);
        if (!Transmit_Raw(&msg, UDS_P2_TIMEOUT_MS)) return false;
    }

    /* Wait for the ECU's flow control frame (0x30 = continue). */
    uint8_t blockSize = 0, stMin = 0;
    {
        twai_message_t fc;
        if (!Receive_Raw_Matching(&fc, ISOTP_FC_TIMEOUT_MS)) return false;
        uint8_t pci = fc.data[0] & 0xF0;
        uint8_t fs  = fc.data[0] & 0x0F;
        if (pci != 0x30) return false;                  /* not a flow control  */
        if (fs == 0x02) return false;                   /* overflow/abort      */
        /* fs == 0x01 (wait) could loop here; kept simple: treat as continue */
        blockSize = fc.data[1];
        stMin     = fc.data[2];
    }

    /* Send consecutive frames. */
    uint16_t offset = 6;
    uint8_t seq = 1;
    uint8_t framesSinceFc = 0;
    while (offset < len) {
        uint8_t cf[8];
        cf[0] = (uint8_t)(0x20 | (seq & 0x0F));         /* CF, sequence number  */
        uint8_t n = (uint8_t)((len - offset) > 7 ? 7 : (len - offset));
        memcpy(&cf[1], &data[offset], n);
        twai_message_t msg;
        Build_Tx_Frame(&msg, cf, (uint8_t)(n + 1));
        if (!Transmit_Raw(&msg, UDS_P2_TIMEOUT_MS)) return false;

        offset += n;
        seq = (uint8_t)((seq + 1) & 0x0F);

        /* Honour STmin separation (ms values 0..127; 0xF1..0xF9 = 100..900us). */
        if (stMin <= 127 && stMin > 0) delay(stMin);
        else if (stMin >= 0xF1 && stMin <= 0xF9) delayMicroseconds((stMin - 0xF0) * 100);

        /* Honour the ECU's block size: after `blockSize` CFs, wait for the
         * next flow control frame (blockSize == 0 means no pausing). */
        if (blockSize != 0 && offset < len) {
            if (++framesSinceFc >= blockSize) {
                framesSinceFc = 0;
                twai_message_t fc;
                if (!Receive_Raw_Matching(&fc, ISOTP_FC_TIMEOUT_MS)) return false;
                if ((fc.data[0] & 0xF0) != 0x30) return false;
                blockSize = fc.data[1];
                stMin     = fc.data[2];
            }
        }
    }
    return true;
}

/* --------------------------------------------------------------------------
 * Can_Isotp_Receive -- receive and reassemble a full ISO-TP message.
 *
 * Params:
 *   buf       : destination for the reassembled payload (PCI bytes removed).
 *   bufSize   : capacity of `buf`; a longer message is rejected, not cut.
 *   outLen    : receives the payload length on success.
 *   timeoutMs : wait for the FIRST frame. Each following consecutive frame
 *               has its own ISOTP_CF_TIMEOUT_MS budget.
 *
 * Returns true with a complete message in buf and its length in outLen;
 * returns false on
 * timeout, driver not started, null arguments, message larger than bufSize
 * (or ISOTP_MAX_MESSAGE), a wrong / out-of-sequence consecutive frame, or an
 * unexpected frame type.
 *
 * Only frames with CAN_ID_RESPONSE are considered. After a First Frame this
 * sends our Flow Control (continue, block size 0, STmin 0) on txRequestId,
 * i.e. the ID of the last Can_Isotp_Send_On call.
 * ------------------------------------------------------------------------ */
bool Can_Isotp_Receive(uint8_t *buf, uint16_t bufSize, uint16_t *outLen,
                       uint32_t timeoutMs)
{
    if (!canStarted || !buf || !outLen) return false;

    twai_message_t first;
    if (!Receive_Raw_Matching(&first, timeoutMs)) return false;

    uint8_t pci = first.data[0] & 0xF0;

    /* ---- Single frame -------------------------------------------------- */
    if (pci == 0x00) {
        uint8_t len = first.data[0] & 0x0F;
        if (len > bufSize) return false;
        memcpy(buf, &first.data[1], len);
        *outLen = len;
        return true;
    }

    /* ---- First frame of a multi-frame response ------------------------- */
    if (pci == 0x10) {
        uint16_t total = (uint16_t)(((first.data[0] & 0x0F) << 8) | first.data[1]);
        if (total > bufSize || total > ISOTP_MAX_MESSAGE) return false;

        uint16_t got = 6;
        memcpy(buf, &first.data[2], 6);

        /* Send our flow control: continue, our block size + STmin. */
        {
            uint8_t fc[3] = { 0x30, ISOTP_RX_BLOCK_SIZE, ISOTP_RX_ST_MIN };
            twai_message_t msg;
            Build_Tx_Frame(&msg, fc, 3);
            if (!Transmit_Raw(&msg, UDS_P2_TIMEOUT_MS)) return false;
        }

        uint8_t expectSeq = 1;
        while (got < total) {
            twai_message_t cf;
            if (!Receive_Raw_Matching(&cf, ISOTP_CF_TIMEOUT_MS)) return false;
            if ((cf.data[0] & 0xF0) != 0x20) return false;       /* not a CF    */
            if ((cf.data[0] & 0x0F) != expectSeq) return false;  /* lost frame  */
            expectSeq = (uint8_t)((expectSeq + 1) & 0x0F);

            uint16_t n = (uint16_t)((total - got) > 7 ? 7 : (total - got));
            memcpy(&buf[got], &cf.data[1], n);
            got += n;
        }
        *outLen = total;
        return true;
    }

    return false;   /* unexpected PCI (e.g. a stray flow control) */
}
