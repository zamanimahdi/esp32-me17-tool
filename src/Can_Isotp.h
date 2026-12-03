/* ============================================================================
 * Can_Isotp.h -- CAN transport (ESP32 TWAI) + ISO-TP (ISO 15765-2) framing.
 *
 * Provides a simple request/response byte-message interface on top of the
 * ESP32 TWAI controller: send a UDS message of up to a few thousand bytes, and
 * receive the full reassembled response. Single-frame, first-frame +
 * consecutive-frame, and flow-control handling are all implemented here, so the
 * UDS layer above only deals in complete messages.
 *
 * Requires an external CAN transceiver wired to CAN_TX_GPIO / CAN_RX_GPIO
 * (see Me17_Config.h and the README wiring section).
 * ==========================================================================*/

#ifndef CAN_ISOTP_H
#define CAN_ISOTP_H

#include <stdint.h>
#include <stdbool.h>

/* Largest ISO-TP message we ever send or receive. A full dump is NOT sent as
 * one ISO-TP message -- it is chunked by the flash layer -- so a few KB is
 * plenty for any single UDS service request/response. */
#define ISOTP_MAX_MESSAGE   4096

/* Start the TWAI driver at the given bitrate (125 / 250 / 500 / 1000 kbit/s;
 * anything else falls back to 500). Returns true on success. Safe to call
 * Begin again to change bitrate (it stops first). */
bool Can_Isotp_Begin(uint32_t bitrateKbps);

/* Stop and uninstall the TWAI driver. No-op if it is not running. */
void Can_Isotp_End(void);

/* True while the TWAI driver is running (says nothing about an ECU being
 * present on the bus). */
bool Can_Isotp_Is_Started(void);

/* Send one ISO-TP message (the full UDS service bytes, e.g. {0x10, 0x02}) using
 * the default request CAN ID (CAN_ID_REQUEST). Handles SF vs FF/CF and waits
 * for the ECU's flow control. Returns true if the whole message went on the bus. */
bool Can_Isotp_Send(const uint8_t *data, uint16_t len);

/* Same, but on an explicit request CAN ID -- needed for the write Stage-A
 * vendor handshake, which uses CAN_ID_VENDOR (0x101) before switching to
 * CAN_ID_REQUEST. The response is always read from CAN_ID_RESPONSE. */
bool Can_Isotp_Send_On(uint32_t reqId, const uint8_t *data, uint16_t len);

/* Receive one complete ISO-TP message into `buf`. On success writes the length
 * to *outLen and returns true. Reassembles multi-frame responses and sends the
 * flow-control frame the ECU needs. Times out after timeoutMs. */
bool Can_Isotp_Receive(uint8_t *buf, uint16_t bufSize, uint16_t *outLen,
                       uint32_t timeoutMs);

#endif /* CAN_ISOTP_H */
