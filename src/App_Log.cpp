/* ============================================================================
 * App_Log.cpp -- logging facility implementation.
 * ==========================================================================*/

#include "App_Log.h"
#include <Arduino.h>
#include <stdio.h>
#include <stdarg.h>

/* The single registered sink (nullptr = serial console only). */
static AppLogSink logSink = nullptr;

/* --------------------------------------------------------------------------
 * App_Log_Set_Sink -- register the callback that receives every log line.
 *
 * Params:
 *   sink : function called with each finished line, or nullptr to detach.
 *
 * Only ONE sink is supported; a new call replaces the previous one. The web
 * server installs Ws_Log_Sink here so lines reach the browser live log.
 * ------------------------------------------------------------------------ */
void App_Log_Set_Sink(AppLogSink sink) { logSink = sink; }

/* --------------------------------------------------------------------------
 * App_Log -- format one log line (printf style) and emit it.
 *
 * Params:
 *   fmt, ... : printf-style format string and arguments. Do not add a
 *              trailing newline; one is appended for the serial console.
 *
 * The line goes to Serial and, if a sink is registered, to the sink.
 * Limits: the formatted line is truncated to 255 characters (stack buffer).
 * Threading: called from several tasks (loop, AsyncTCP, read/write worker);
 * there is no lock, so lines from different tasks may interleave on Serial.
 * The sink runs in the caller's task -- keep it short and non-blocking.
 * ------------------------------------------------------------------------ */
void App_Log(const char *fmt, ...)
{
    char line[256];
    va_list args;
    va_start(args, fmt);
    vsnprintf(line, sizeof(line), fmt, args);
    va_end(args);

    Serial.println(line);
    if (logSink) logSink(line);
}

/* --------------------------------------------------------------------------
 * App_Log_Hex -- log a labelled hex dump of a small buffer.
 *
 * Params:
 *   label : short prefix, e.g. "TX", "RX" or "KEY". The web UI colours the
 *           line by this prefix (see addLog in data/app.js).
 *   data  : bytes to print (must be valid for `len` bytes).
 *   len   : real buffer length; it is always printed in the "[len]" field.
 *
 * Output format:  "TX [6]: 35 80 02 00 00 20"
 * At most the first 32 bytes are shown; longer buffers end with " ...".
 * Emitted to Serial and to the sink exactly like App_Log.
 * ------------------------------------------------------------------------ */
void App_Log_Hex(const char *label, const uint8_t *data, uint32_t len)
{
    /* Keep the line bounded; show at most the first 32 bytes. */
    char line[128];
    int pos = snprintf(line, sizeof(line), "%s [%u]:", label, (unsigned)len);
    uint32_t show = (len > 32) ? 32 : len;
    for (uint32_t i = 0; i < show && pos < (int)sizeof(line) - 4; i++)
        pos += snprintf(line + pos, sizeof(line) - pos, " %02X", data[i]);
    if (len > show && pos < (int)sizeof(line) - 4)
        snprintf(line + pos, sizeof(line) - pos, " ...");

    Serial.println(line);
    if (logSink) logSink(line);
}
