/* ============================================================================
 * App_Log.h -- tiny printf-style logging facility shared by all modules.
 *
 * Every log line goes to the serial console AND to an optional "sink" callback.
 * The web server registers a sink that forwards each line to the live-log panel
 * over WebSocket, so the UDS exchange and status show up in the browser.
 * ==========================================================================*/

#ifndef APP_LOG_H
#define APP_LOG_H

#include <stdint.h>

/* Signature of a log sink. Receives one complete, newline-free line. */
typedef void (*AppLogSink)(const char *line);

/* Register (or clear, with nullptr) the sink that receives every log line.
 * Only one sink is supported; a new one replaces the old one. */
void App_Log_Set_Sink(AppLogSink sink);

/* Log a formatted line, printf style (no trailing newline needed). Lines are
 * truncated to 255 characters. Callable from any task. */
void App_Log(const char *fmt, ...);

/* Log a hex dump of a small buffer with a label, e.g. "TX" / "RX". Useful for
 * showing raw UDS/CAN bytes in the live log. Output: "TX [6]: 35 80 ...";
 * only the first 32 bytes are printed. */
void App_Log_Hex(const char *label, const uint8_t *data, uint32_t len);

#endif /* APP_LOG_H */
