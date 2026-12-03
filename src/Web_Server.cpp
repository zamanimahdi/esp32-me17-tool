/* ============================================================================
 * Web_Server.cpp -- Wi-Fi, REST API, upload/download, WebSocket live log.
 *
 * Long operations (reading and writing the ECU) must not block the async HTTP
 * task, so they run in a dedicated FreeRTOS worker task; progress and log lines
 * are pushed to the browser over a WebSocket. Only one job runs at a time.
 *
 * REST API (all replies are JSON unless noted):
 *   GET  /api/status                      full state snapshot
 *   POST /api/connect?bitrate=500         start CAN
 *   POST /api/disconnect                  stop CAN
 *   POST /api/read                        start the read job (async)
 *   POST /api/write                       start the write job (async, gated)
 *   POST /api/tune?op=dtc|o2|misfire[&code=0x0036]   patch the RAM dump
 *   POST /api/checksum                    explanatory no-op
 *   GET  /api/download                    dump as me17_dump.bin (binary)
 *   POST /api/upload      (multipart)     load a dump file into RAM
 *   POST /api/aeskey   (hex=<32 hex chars> in the body)  set the AES-128 key
 *   POST /api/sectors?list=a-b,c-d        set the flash sector table
 *   POST /api/stub?deob=1 (multipart)     load the FWSBECUSEC10 stub
 *
 * WebSocket /ws pushes JSON events, selected by field "t":
 *   {"t":"log","m":"..."}                         one log line
 *   {"t":"status", ...}                           same fields as /api/status
 *   {"t":"progress","phase":"read","done":N,"total":M}
 *   {"t":"done","job":"read"|"write","ok":bool,"status":"..."}
 *
 * Tasks: route handlers run in the AsyncTCP task and must return quickly;
 * Web_Server_Loop runs in the Arduino loop task; Read_Task / Write_Task are
 * one-shot worker tasks.
 *
 * Security: HTTP Basic Auth on every REST route and the static UI is
 * optional, controlled by WEB_AUTH_ENABLE / WEB_AUTH_USER / WEB_AUTH_PASS in
 * Me17_Config.h. When it is 0 (default) there is no login and the Wi-Fi
 * password is the only protection. The read-only /ws live-log stream is
 * always left unauthenticated (browsers do not send Basic-Auth on WebSocket
 * handshakes). The flash route additionally requires confirm=yes, and the
 * AES key is taken from the POST body rather than the URL.
 * ==========================================================================*/

#include "Web_Server.h"
#include "Me17_Config.h"
#include "Me17_Flash.h"
#include "Me17_SecAccess.h"
#include "Me17_Tune.h"
#include "Uds_Client.h"
#include "App_Log.h"

#include <Arduino.h>
#include <WiFi.h>
#include <LittleFS.h>
#include <AsyncTCP.h>
#include <ESPAsyncWebServer.h>

static AsyncWebServer webServer(WEB_SERVER_PORT);
static AsyncWebSocket webSocket("/ws");

static uint32_t currentBitrate = CAN_BITRATE_KBPS;   /* last bitrate chosen in the UI */
static volatile bool jobRunning = false;       /* a read/write task is active */
static uint32_t lastTesterPresent = 0;         /* millis() of the last idle keepalive */
static uint32_t lastProgressSent = 0;          /* millis() of the last progress event */

/* --------------------------------------------------------------------------
 * WebSocket helpers -- push JSON events to every connected browser.
 * ------------------------------------------------------------------------ */

/* --------------------------------------------------------------------------
 * Json_Escape -- copy a string so it can sit inside a JSON string literal.
 *
 * Params:
 *   src     : zero-terminated input text.
 *   dst     : output buffer; always zero-terminated.
 *   dstSize : capacity of `dst`; output is truncated to fit.
 *
 * '"' and '\' get a backslash in front. Newlines and all other control
 * characters (< 0x20) are replaced by a space. Bytes >= 0x80 pass through
 * unchanged.
 * ------------------------------------------------------------------------ */
static void Json_Escape(const char *src, char *dst, size_t dstSize)
{
    size_t j = 0;
    for (size_t i = 0; src[i] && j + 2 < dstSize; i++) {
        char c = src[i];
        if (c == '"' || c == '\\') { dst[j++] = '\\'; dst[j++] = c; }
        else if (c == '\n')        { dst[j++] = ' '; }
        else if ((uint8_t)c < 0x20){ dst[j++] = ' '; }
        else                        { dst[j++] = c; }
    }
    dst[j] = 0;
}

/* --------------------------------------------------------------------------
 * Ws_Log_Sink -- App_Log sink: forward one log line to every browser as a
 * {"t":"log","m":"<line>"} WebSocket event.
 *
 * Params:
 *   line : one finished log line (no newline).
 *
 * Skipped when no WebSocket client is connected. Runs in whichever task
 * called App_Log (loop, AsyncTCP or a worker task).
 * ------------------------------------------------------------------------ */
static void Ws_Log_Sink(const char *line)
{
    if (webSocket.count() == 0) return;
    char esc[320];
    Json_Escape(line, esc, sizeof(esc));
    char msg[380];
    snprintf(msg, sizeof(msg), "{\"t\":\"log\",\"m\":\"%s\"}", esc);
    webSocket.textAll(msg);
}

/* --------------------------------------------------------------------------
 * Ws_Send_Status -- broadcast the current state as a {"t":"status"} event.
 *
 * Fields: connected, busy, hasDump, bitrate, protocolConfirmed, aesKeySet,
 * stubLoaded, sectors, status. The browser uses it to refresh the status
 * pills and to enable / disable buttons (applyStatus in data/app.js).
 *
 * Called after anything that changes state. Skipped when no client is
 * connected. The status text is inserted without JSON escaping.
 * ------------------------------------------------------------------------ */
static void Ws_Send_Status(void)
{
    if (webSocket.count() == 0) return;
    char msg[320];
    snprintf(msg, sizeof(msg),
             "{\"t\":\"status\",\"connected\":%s,\"busy\":%s,\"hasDump\":%s,"
             "\"bitrate\":%u,\"protocolConfirmed\":%s,\"aesKeySet\":%s,"
             "\"stubLoaded\":%s,\"sectors\":%d,\"status\":\"%s\"}",
             Me17_Is_Connected() ? "true" : "false",
             jobRunning ? "true" : "false",
             Me17_Flash_Has_Dump() ? "true" : "false",
             (unsigned)currentBitrate,
             ME17_PROTOCOL_CONFIRMED ? "true" : "false",
             Me17_SecAccess_Key_Available() ? "true" : "false",
             Me17_Stub_Loaded() ? "true" : "false",
             Me17_Sector_Count(),
             Me17_Last_Status());
    webSocket.textAll(msg);
}

/* --------------------------------------------------------------------------
 * Ws_Progress -- Me17ProgressCb implementation: push a {"t":"progress"}
 * event to the browser.
 *
 * Params:
 *   done, total : progress counters in bytes.
 *   phase       : "read", "erase", "write" or "verify"; picks the progress
 *                 bar in the UI.
 *
 * Throttled to one event per 150 ms, because the read loop calls this about
 * 49000 times. The final call (done >= total) is always sent so the bar
 * reaches 100 %.
 * ------------------------------------------------------------------------ */
static void Ws_Progress(uint32_t done, uint32_t total, const char *phase)
{
    uint32_t now = millis();
    bool finished = (done >= total);
    if (!finished && (now - lastProgressSent) < 150) return;   /* throttle ~7 Hz */
    lastProgressSent = now;
    if (webSocket.count() == 0) return;
    char msg[160];
    snprintf(msg, sizeof(msg),
             "{\"t\":\"progress\",\"phase\":\"%s\",\"done\":%u,\"total\":%u}",
             phase, (unsigned)done, (unsigned)total);
    webSocket.textAll(msg);
}

/* --------------------------------------------------------------------------
 * Ws_Send_Done -- broadcast a one-shot {"t":"done"} event when a job ends.
 *
 * Params:
 *   job : "read" or "write".
 *   ok  : result of the job.
 *
 * The event also carries Me17_Last_Status() (JSON-escaped) so the browser
 * can show why a job failed.
 * ------------------------------------------------------------------------ */
static void Ws_Send_Done(const char *job, bool ok)
{
    char msg[200];
    char esc[128];
    Json_Escape(Me17_Last_Status(), esc, sizeof(esc));
    snprintf(msg, sizeof(msg), "{\"t\":\"done\",\"job\":\"%s\",\"ok\":%s,\"status\":\"%s\"}",
             job, ok ? "true" : "false", esc);
    webSocket.textAll(msg);
}

/* ==========================================================================
 * Background worker tasks (read / write)
 * ========================================================================*/

/* --------------------------------------------------------------------------
 * Read_Task -- FreeRTOS task body for the ECU read job.
 *
 * Params:
 *   arg : unused.
 *
 * Runs Me17_Read_Dump with live progress, announces the result ("done" +
 * "status" events), clears jobRunning and then deletes itself. Created by
 * Start_Job from Handle_Read.
 * ------------------------------------------------------------------------ */
static void Read_Task(void *arg)
{
    bool ok = Me17_Read_Dump(Ws_Progress);
    Ws_Send_Done("read", ok);
    Ws_Send_Status();
    jobRunning = false;
    vTaskDelete(nullptr);
}

/* --------------------------------------------------------------------------
 * Write_Task -- FreeRTOS task body for the ECU write (flash) job.
 *
 * Same shape as Read_Task, but runs Me17_Write_Dump. All write interlocks
 * are re-checked inside Me17_Write_Dump itself.
 * ------------------------------------------------------------------------ */
static void Write_Task(void *arg)
{
    bool ok = Me17_Write_Dump(Ws_Progress);
    Ws_Send_Done("write", ok);
    Ws_Send_Status();
    jobRunning = false;
    vTaskDelete(nullptr);
}

/* --------------------------------------------------------------------------
 * Start_Job -- launch a read / write worker task if none is running.
 *
 * Params:
 *   fn   : task function (Read_Task or Write_Task).
 *   name : FreeRTOS task name, for debugging.
 *
 * Returns true when the task was created. Returns false when a job is
 * already running, or when task creation failed (jobRunning is rolled back).
 *
 * jobRunning is set BEFORE the task starts, so the "busy" state is already
 * visible in the status event sent here. The task gets an 8 KB stack,
 * priority 5, pinned to core 1.
 * ------------------------------------------------------------------------ */
static bool Start_Job(TaskFunction_t fn, const char *name)
{
    if (jobRunning) return false;
    jobRunning = true;
    Ws_Send_Status();
    /* Large stack: UDS buffers are a few KB on-stack. Pin to core 1. */
    if (xTaskCreatePinnedToCore(fn, name, 8192, nullptr, 5, nullptr, 1) != pdPASS) {
        jobRunning = false;
        return false;
    }
    return true;
}

/* ==========================================================================
 * REST helpers
 * ========================================================================*/

/* --------------------------------------------------------------------------
 * Send_Json -- answer a request with a JSON body.
 *
 * Params:
 *   req  : the request being answered.
 *   code : HTTP status code (200, 400, 403, 404, 409, 502 ...).
 *   json : complete JSON text; copied by the server before this returns.
 *
 * Adds "Cache-Control: no-store" so browsers never show stale state.
 * ------------------------------------------------------------------------ */
static void Send_Json(AsyncWebServerRequest *req, int code, const char *json)
{
    AsyncWebServerResponse *resp = req->beginResponse(code, "application/json", json);
    resp->addHeader("Cache-Control", "no-store");
    req->send(resp);
}

/* Send_Ok -- reply 200 {"ok":true}. */
static void Send_Ok(AsyncWebServerRequest *req) { Send_Json(req, 200, "{\"ok\":true}"); }

/* --------------------------------------------------------------------------
 * Send_Err -- reply with an error: {"ok":false,"error":"<why>"}.
 *
 * Params:
 *   req  : the request being answered.
 *   code : HTTP status code. Used here: 400 bad request / missing
 *          precondition, 403 write interlock, 404 unknown URL, 409 a job is
 *          running, 502 CAN start failed.
 *   why  : short reason; JSON-escaped and truncated to fit.
 * ------------------------------------------------------------------------ */
static void Send_Err(AsyncWebServerRequest *req, int code, const char *why)
{
    char msg[160]; char esc[120];
    Json_Escape(why, esc, sizeof(esc));
    snprintf(msg, sizeof(msg), "{\"ok\":false,\"error\":\"%s\"}", esc);
    Send_Json(req, code, msg);
}

/* ==========================================================================
 * Route handlers
 * ========================================================================*/

/* --------------------------------------------------------------------------
 * Handle_Status -- GET /api/status.
 *
 * Returns the full state snapshot: connected, busy, hasDump, bitrate,
 * protocolConfirmed, aesKeySet, stubLoaded, sectors, dumpSize, status.
 * Same fields as the WebSocket status event, plus dumpSize. The browser
 * polls this every 5 s as a fallback for the WebSocket.
 * ------------------------------------------------------------------------ */
static void Handle_Status(AsyncWebServerRequest *req)
{
    char msg[360];
    snprintf(msg, sizeof(msg),
             "{\"connected\":%s,\"busy\":%s,\"hasDump\":%s,\"bitrate\":%u,"
             "\"protocolConfirmed\":%s,\"aesKeySet\":%s,\"stubLoaded\":%s,"
             "\"sectors\":%d,\"dumpSize\":%u,\"status\":\"%s\"}",
             Me17_Is_Connected() ? "true" : "false",
             jobRunning ? "true" : "false",
             Me17_Flash_Has_Dump() ? "true" : "false",
             (unsigned)currentBitrate,
             ME17_PROTOCOL_CONFIRMED ? "true" : "false",
             Me17_SecAccess_Key_Available() ? "true" : "false",
             Me17_Stub_Loaded() ? "true" : "false",
             Me17_Sector_Count(),
             (unsigned)Me17_Flash_Size(),
             Me17_Last_Status());
    Send_Json(req, 200, msg);
}

/* --------------------------------------------------------------------------
 * Handle_Connect -- POST /api/connect?bitrate=<125|250|500|1000>.
 *
 * Starts the CAN driver through Me17_Connect. An absent or unsupported
 * bitrate keeps the previously selected one (500 kbit/s after boot).
 *
 * Replies: 200 ok | 409 busy (a job is running) | 502 CAN start failed.
 * A 200 here means the CAN driver is up, not that an ECU answered.
 * ------------------------------------------------------------------------ */
static void Handle_Connect(AsyncWebServerRequest *req)
{
    if (jobRunning) { Send_Err(req, 409, "busy"); return; }
    if (req->hasParam("bitrate")) {
        long b = req->getParam("bitrate")->value().toInt();
        if (b == 125 || b == 250 || b == 500 || b == 1000) currentBitrate = (uint32_t)b;
    }
    if (Me17_Connect(currentBitrate)) { Ws_Send_Status(); Send_Ok(req); }
    else { Ws_Send_Status(); Send_Err(req, 502, Me17_Last_Status()); }
}

/* --------------------------------------------------------------------------
 * Handle_Disconnect -- POST /api/disconnect.
 *
 * Stops the CAN driver. Refused with 409 while a read / write job runs, so
 * a flash in progress cannot be cut off from the UI. The loaded dump stays
 * in RAM.
 * ------------------------------------------------------------------------ */
static void Handle_Disconnect(AsyncWebServerRequest *req)
{
    if (jobRunning) { Send_Err(req, 409, "busy"); return; }
    Me17_Disconnect();
    Ws_Send_Status();
    Send_Ok(req);
}

/* --------------------------------------------------------------------------
 * Handle_Read -- POST /api/read.
 *
 * Starts the background read job and returns immediately. Progress and the
 * final result arrive over the WebSocket ("progress" / "done" events).
 *
 * Replies: 200 job started | 400 not connected | 409 busy.
 * ------------------------------------------------------------------------ */
static void Handle_Read(AsyncWebServerRequest *req)
{
    if (!Me17_Is_Connected()) { Send_Err(req, 400, "not connected"); return; }
    if (!Start_Job(Read_Task, "me17_read")) { Send_Err(req, 409, "busy"); return; }
    Send_Ok(req);
}

/* --------------------------------------------------------------------------
 * Handle_Write -- POST /api/write. Starts the background flash job.
 *
 * Replies: 200 job started | 403 firmware built with
 * ME17_PROTOCOL_CONFIRMED = 0 | 400 not connected / no dump | 409 busy.
 *
 * This is only the first gate. The AES key, stub and sector-table checks
 * happen inside Me17_Write_Dump; if one of them fails the job still
 * "starts" (200) and then ends at once with a failed "done" event.
 * As a server-side guard (in addition to the browser confirm() in
 * data/app.js), the request must carry confirm=yes, so a bare POST to this
 * URL cannot flash the ECU without an explicit acknowledgement.
 * ------------------------------------------------------------------------ */
static void Handle_Write(AsyncWebServerRequest *req)
{
    if (!ME17_PROTOCOL_CONFIRMED) {
        Send_Err(req, 403, "write blocked: protocol constants unconfirmed (see README)");
        return;
    }
    if (!Me17_Is_Connected()) { Send_Err(req, 400, "not connected"); return; }
    if (!Me17_Flash_Has_Dump()) { Send_Err(req, 400, "no dump loaded"); return; }
    /* Explicit confirmation required (body or query): confirm=yes. */
    const AsyncWebParameter *cfm = req->getParam("confirm", true);
    if (!cfm) cfm = req->getParam("confirm");
    if (!cfm || cfm->value() != "yes") {
        Send_Err(req, 403, "confirmation required (confirm=yes)");
        return;
    }
    if (!Start_Job(Write_Task, "me17_write")) { Send_Err(req, 409, "busy"); return; }
    Send_Ok(req);
}

/* --------------------------------------------------------------------------
 * Handle_Tune -- POST /api/tune?op=<dtc|o2|misfire>[&code=<n>].
 *
 * Applies one tune transform to the in-RAM dump. Fast, so it runs inline in
 * the HTTP task. Nothing is sent to the ECU.
 *
 *   op=dtc     : remove one DTC; `code` is decimal or 0x-hex (e.g. 0x0036).
 *                Only the low 16 bits are used; a missing or unparsable
 *                code becomes 0 and is rejected as "bad argument".
 *   op=o2      : disable the 9 built-in O2 / lambda DTCs.
 *   op=misfire : apply the misfire threshold swap.
 *
 * Replies: 200 {"ok":bool,"result":<tuneResult_t>,"message":"..."} -- ok is
 * true for TUNE_OK and TUNE_ALREADY_DONE. Note that a tune that did not
 * apply still answers HTTP 200 with ok=false.
 * 400 unknown op / no dump loaded | 409 busy.
 * ------------------------------------------------------------------------ */
static void Handle_Tune(AsyncWebServerRequest *req)
{
    if (jobRunning) { Send_Err(req, 409, "busy"); return; }
    if (!Me17_Flash_Has_Dump()) { Send_Err(req, 400, "no dump loaded"); return; }

    String op = req->hasParam("op") ? req->getParam("op")->value() : String("");
    uint8_t *buf = Me17_Flash_Buffer();
    uint32_t len = Me17_Flash_Size();
    tuneResult_t r;

    if (op == "dtc") {
        long code = 0;
        if (req->hasParam("code")) {
            String cs = req->getParam("code")->value();
            code = (long)strtol(cs.c_str(), nullptr, 0);   /* accepts 0x.. or decimal */
        }
        App_Log("Tune: DTC remove 0x%04lX", code);
        r = Tune_Apply_Dtc_Remove(buf, len, (uint16_t)code);
    } else if (op == "o2") {
        App_Log("Tune: O2 off");
        r = Tune_Apply_O2_Off(buf, len);
    } else if (op == "misfire") {
        App_Log("Tune: misfire fix");
        r = Tune_Apply_Misfire_Fix(buf, len);
    } else {
        Send_Err(req, 400, "unknown tune op (use dtc|o2|misfire)");
        return;
    }

    App_Log("Tune result: %s", Tune_Result_Text(r));
    char msg[200];
    snprintf(msg, sizeof(msg), "{\"ok\":%s,\"result\":%d,\"message\":\"%s\"}",
             (r == TUNE_OK || r == TUNE_ALREADY_DONE) ? "true" : "false",
             (int)r, Tune_Result_Text(r));
    Send_Json(req, 200, msg);
}

/* --------------------------------------------------------------------------
 * Handle_Checksum -- POST /api/checksum.
 *
 * Kept so the UI "Fix checksum" button has an honest answer: nothing is
 * changed in the dump (see Me17_Fix_Checksum); the reply only explains why.
 *
 * Replies: 200 {"ok":true,"message":"..."} | 400 no dump loaded.
 * ------------------------------------------------------------------------ */
static void Handle_Checksum(AsyncWebServerRequest *req)
{
    if (!Me17_Flash_Has_Dump()) { Send_Err(req, 400, "no dump loaded"); return; }
    /* ME17 flashing injects no calibration checksum; this reports that (no-op). */
    bool ok = Me17_Fix_Checksum();
    char msg[200];
    snprintf(msg, sizeof(msg),
             "{\"ok\":%s,\"message\":\"ME17 injects no calibration checksum; dual CRC-32 is verified during write\"}",
             ok ? "true" : "false");
    Send_Json(req, 200, msg);
}

/* --------------------------------------------------------------------------
 * Handle_Download -- GET /api/download.
 *
 * Sends the whole dump buffer (always ME17_FLASH_SIZE bytes) as the file
 * "me17_dump.bin". The data is streamed straight from PSRAM by the chunk
 * callback, so no second copy of the image is needed.
 *
 * The same endpoint serves the original and the tuned dump: it returns
 * whatever is in RAM right now. Download BEFORE tuning to keep a backup.
 *
 * Replies: 200 binary stream | 400 no dump loaded.
 * ------------------------------------------------------------------------ */
static void Handle_Download(AsyncWebServerRequest *req)
{
    if (!Me17_Flash_Has_Dump()) { Send_Err(req, 400, "no dump loaded"); return; }
    uint8_t *buf = Me17_Flash_Buffer();
    uint32_t total = Me17_Flash_Size();

    AsyncWebServerResponse *resp = req->beginResponse(
        "application/octet-stream", total,
        [buf, total](uint8_t *out, size_t maxLen, size_t index) -> size_t {
            if (index >= total) return 0;
            size_t n = total - index;
            if (n > maxLen) n = maxLen;
            memcpy(out, buf + index, n);
            return n;
        });
    resp->addHeader("Content-Disposition", "attachment; filename=\"me17_dump.bin\"");
    req->send(resp);
}

/* --------------------------------------------------------------------------
 * Handle_Upload_Chunk -- body handler of POST /api/upload (multipart file).
 *
 * Called once per received chunk and copies it straight into the dump
 * buffer.
 *
 * Params:
 *   req      : the request (unused).
 *   filename : client-side file name (log only).
 *   index    : offset of this chunk within the file.
 *   data,len : chunk bytes.
 *   final    : true on the last chunk.
 *
 * Behaviour:
 *   - First chunk: hasDump is cleared, so a half-received file is never
 *     treated as valid.
 *   - Chunks that would run past ME17_FLASH_SIZE are dropped (file too big).
 *   - Last chunk: the upload counts as a dump when at least IKCO_MF_SCAN_END
 *     (0x30000) bytes arrived, i.e. enough for the tune scan windows.
 *   - A file shorter than the buffer leaves the old bytes after its end
 *     untouched (0xFF after boot, or remains of an earlier dump). Download
 *     and write always use the full buffer.
 *   - Rejected while a read / write job is running: the chunks are dropped
 *     and Handle_Upload_Done replies 409, so a dump already in RAM (possibly
 *     being flashed) is never overwritten mid-job.
 * ------------------------------------------------------------------------ */
static bool uploadRejected = false;            /* upload arrived while a job was running */

static void Handle_Upload_Chunk(AsyncWebServerRequest *req, const String &filename,
                                size_t index, uint8_t *data, size_t len, bool final)
{
    uint8_t *buf = Me17_Flash_Buffer();
    uint32_t cap = Me17_Flash_Size();

    if (index == 0) {
        uploadRejected = jobRunning;
        if (uploadRejected) {
            App_Log("Upload: refused -- a read/write job is running");
        } else {
            App_Log("Upload: receiving %s", filename.c_str());
            Me17_Flash_Set_Has_Dump(false);
        }
    }
    if (uploadRejected) return;                 /* drop the body; do not touch the buffer */
    if (index + len <= cap) {
        memcpy(buf + index, data, len);
    } /* bytes beyond ME17_FLASH_SIZE are ignored */

    if (final) {
        uint32_t wrote = index + len;
        App_Log("Upload: %u bytes received", (unsigned)wrote);
        /* Accept as a valid dump if it is at least large enough for the tune
         * windows; a full 1.5 MB dump is ideal. */
        Me17_Flash_Set_Has_Dump(wrote >= IKCO_MF_SCAN_END);
        Ws_Send_Status();
    }
}

/* --------------------------------------------------------------------------
 * Handle_Upload_Done -- final handler of POST /api/upload.
 *
 * Runs after the last chunk was processed. Replies 409 when the upload was
 * refused because a job was running; otherwise 200 with
 * {"ok":<hasDump>,"hasDump":<hasDump>}, both false when the file was too
 * short to be accepted.
 * ------------------------------------------------------------------------ */
static void Handle_Upload_Done(AsyncWebServerRequest *req)
{
    if (uploadRejected) { Send_Err(req, 409, "busy (a read/write job is running)"); return; }
    char msg[128];
    snprintf(msg, sizeof(msg), "{\"ok\":%s,\"hasDump\":%s}",
             Me17_Flash_Has_Dump() ? "true" : "false",
             Me17_Flash_Has_Dump() ? "true" : "false");
    Send_Json(req, 200, msg);
}

/* ==========================================================================
 * Bench-setup endpoints: supply the runtime values the WRITE path needs
 * (AES key, FWSBECUSEC10 stub, sector table) without recompiling.
 * ========================================================================*/

/* --------------------------------------------------------------------------
 * Parse_Hex -- parse up to `want` bytes from a hex string.
 *
 * Params:
 *   s    : text such as "00112233..." or "00 11 22" or "00:11:22".
 *   out  : receives the parsed bytes.
 *   want : maximum number of bytes to produce.
 *
 * Returns the number of complete bytes written. Parsing stops after `want`
 * bytes; extra input is ignored. A trailing single hex digit is dropped.
 *
 * Spaces, ':' and ',' and any other non-hex character are skipped. A "0x" /
 * "0X" prefix IS supported: when 'x'/'X' follows a lone '0' that '0' is
 * discarded as the prefix marker rather than kept as a nibble, so
 * "0x1234" parses as 12 34.
 * ------------------------------------------------------------------------ */
static int Parse_Hex(const char *s, uint8_t *out, int want)
{
    int n = 0, hi = -1;
    for (const char *p = s; *p && n < want; p++) {
        char c = *p;
        if (c == ' ' || c == ':' || c == ',') continue;
        /* "0x"/"0X" prefix: drop a just-read lone '0' (hi == 0) or a pending
         * empty nibble (hi == -1), so the prefix does not shift the bytes. */
        if ((c == 'x' || c == 'X') && (hi == -1 || hi == 0)) { hi = -1; continue; }
        int v;
        if (c >= '0' && c <= '9') v = c - '0';
        else if (c >= 'a' && c <= 'f') v = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') v = c - 'A' + 10;
        else continue;
        if (hi < 0) hi = v;
        else { out[n++] = (uint8_t)((hi << 4) | v); hi = -1; }
    }
    return n;
}

/* --------------------------------------------------------------------------
 * Handle_Aes_Key -- POST /api/aeskey (hex=<32 hex chars>).
 *
 * Sets the runtime AES-128 key used by Me17_Security_Access.
 *
 * The `hex` value is read from the POST body first, so the key stays out of
 * the URL (and out of server/proxy logs); a query parameter is still
 * accepted for compatibility. A "0x" prefix is allowed.
 *
 * Replies: 200 ok | 400 missing parameter, or fewer than 16 bytes parsed.
 * Input longer than 16 bytes is accepted and cut to the first 16. The key is
 * held in RAM only (it must be entered again after every reboot).
 * ------------------------------------------------------------------------ */
static void Handle_Aes_Key(AsyncWebServerRequest *req)
{
    const AsyncWebParameter *hp = req->getParam("hex", true);   /* POST body first */
    if (!hp) hp = req->getParam("hex");                   /* query fallback  */
    if (!hp) { Send_Err(req, 400, "missing hex param"); return; }
    uint8_t key[16];
    int n = Parse_Hex(hp->value().c_str(), key, 16);
    if (n != 16) { Send_Err(req, 400, "need exactly 16 bytes (32 hex chars)"); return; }
    Me17_SecAccess_Set_Key(key);
    Ws_Send_Status();
    Send_Ok(req);
}

/* --------------------------------------------------------------------------
 * Handle_Sectors -- POST /api/sectors?list=<start-end,start-end,...>.
 *
 * Replaces the flash sector table. Example:
 *   list=0x20000-0x30000,0x30000-0x40000
 * Each number is parsed with strtoul base 0 (0x-hex, decimal, or octal with
 * a leading 0). `end` is exclusive.
 *
 * The old table is cleared FIRST, so a list with no valid pair leaves the
 * table empty (and WRITE blocked). Pairs without '-', with end <= start, or
 * beyond the 64-entry limit are skipped silently.
 *
 * Replies: 200 {"ok":true,"sectors":<count accepted>} | 400 missing list.
 * Compare the returned count with the number of pairs you sent.
 * ------------------------------------------------------------------------ */
static void Handle_Sectors(AsyncWebServerRequest *req)
{
    if (!req->hasParam("list")) { Send_Err(req, 400, "missing list param"); return; }
    String list = req->getParam("list")->value();
    Me17_Clear_Sectors();
    int added = 0, i = 0, len = list.length();
    while (i < len) {
        int comma = list.indexOf(',', i);
        if (comma < 0) comma = len;
        String pair = list.substring(i, comma);
        int dash = pair.indexOf('-');
        if (dash > 0) {
            uint32_t s = (uint32_t)strtoul(pair.substring(0, dash).c_str(), nullptr, 0);
            uint32_t e = (uint32_t)strtoul(pair.substring(dash + 1).c_str(), nullptr, 0);
            if (Me17_Add_Sector(s, e)) added++;
        }
        i = comma + 1;
    }
    App_Log("Sectors: %d loaded", added);
    Ws_Send_Status();
    char msg[64]; snprintf(msg, sizeof(msg), "{\"ok\":true,\"sectors\":%d}", added);
    Send_Json(req, 200, msg);
}

/* POST /api/stub?deob=1 (file upload) -- accumulate the FWSBECUSEC10 stub. */
static uint8_t *stubTemp = nullptr;        /* staging buffer, allocated on first use, kept */
static uint32_t stubTempCap = 0;           /* capacity of stubTemp (0 if allocation failed) */
static uint32_t stubTempLen = 0;           /* bytes received for the current upload */
static bool     stubOverflow = false;      /* upload exceeded the staging buffer */
#define STUB_TEMP_MAX  0x40000u            /* 256 KB is far more than any stub */

/* --------------------------------------------------------------------------
 * Handle_Stub_Chunk -- body handler of POST /api/stub?deob=<0|1> (multipart).
 *
 * Collects the uploaded stub in a staging buffer and, on the last chunk,
 * hands it to Me17_Set_Stub (which keeps its own copy).
 *
 * Params: same as Handle_Upload_Chunk.
 *   deob (query): anything except "0" turns XOR-0xFF de-obfuscation on; a
 *                 missing parameter means off.
 *
 * Notes:
 *   - The staging buffer (STUB_TEMP_MAX, PSRAM first, then heap) is
 *     allocated once and never freed, so it is reused by later uploads.
 *   - A file that exceeds STUB_TEMP_MAX is NOT loaded: stubOverflow is set,
 *     the stub is left unchanged and Handle_Stub_Done replies 413. The
 *     earlier (truncated-without-error) behaviour is gone.
 *   - An empty upload leaves the previously loaded stub in place.
 * ------------------------------------------------------------------------ */
static void Handle_Stub_Chunk(AsyncWebServerRequest *req, const String &filename,
                              size_t index, uint8_t *data, size_t len, bool final)
{
    if (index == 0) {
        if (!stubTemp) {
            stubTemp = (uint8_t *)heap_caps_malloc(STUB_TEMP_MAX, MALLOC_CAP_SPIRAM);
            if (!stubTemp) stubTemp = (uint8_t *)malloc(STUB_TEMP_MAX);
            stubTempCap = stubTemp ? STUB_TEMP_MAX : 0;
        }
        stubTempLen = 0;
        stubOverflow = false;
        App_Log("Stub upload: %s", filename.c_str());
    }
    if (stubTemp && index + len <= stubTempCap) {
        memcpy(stubTemp + index, data, len);
        stubTempLen = index + len;
    } else if (index + len > stubTempCap) {
        stubOverflow = true;                 /* too big: do not store a truncated stub */
    }
    if (final && stubTemp && !stubOverflow) {
        bool deob = req->hasParam("deob") && req->getParam("deob")->value() != "0";
        Me17_Set_Stub(stubTemp, stubTempLen, deob);
    }
}

/* --------------------------------------------------------------------------
 * Handle_Stub_Done -- final handler of POST /api/stub.
 *
 * Replies 413 when the upload exceeded the 256 KB staging buffer (the stub
 * is then left unchanged). Otherwise 200 with
 * {"ok":<stub loaded>,"stubLen":<bytes>}; "ok" reports whether ANY stub is
 * loaded now -- after an empty upload it can still be true because of an
 * earlier one, so compare stubLen with the file size.
 * ------------------------------------------------------------------------ */
static void Handle_Stub_Done(AsyncWebServerRequest *req)
{
    if (stubOverflow) {
        Send_Err(req, 413, "stub too large (exceeds 256 KB staging buffer)");
        return;
    }
    Ws_Send_Status();
    char msg[96];
    snprintf(msg, sizeof(msg), "{\"ok\":%s,\"stubLen\":%u}",
             Me17_Stub_Loaded() ? "true" : "false", (unsigned)Me17_Stub_Len());
    Send_Json(req, 200, msg);
}

/* --------------------------------------------------------------------------
 * Handle_Ws_Event -- WebSocket event callback for /ws.
 *
 * Params: the standard ESPAsyncWebServer callback arguments; only `client`
 * and `type` are used.
 *
 * The socket is one-way (device -> browser). On WS_EVT_CONNECT the current
 * status is broadcast so a freshly opened page is in sync at once. Messages
 * from the browser, disconnects and errors are ignored; all commands use
 * the REST API instead.
 * ------------------------------------------------------------------------ */
static void Handle_Ws_Event(AsyncWebSocket *server, AsyncWebSocketClient *client,
                            AwsEventType type, void *arg, uint8_t *data, size_t len)
{
    if (type == WS_EVT_CONNECT) {
        App_Log("WebSocket client %u connected", client->id());
        Ws_Send_Status();
    }
}

/* ==========================================================================
 * Wi-Fi + setup
 * ========================================================================*/

/* --------------------------------------------------------------------------
 * Wifi_Begin -- bring up Wi-Fi in the mode chosen at compile time.
 *
 * WIFI_USE_AP = 1 (default): start an access point (WIFI_AP_SSID /
 *   WIFI_AP_PASS / WIFI_AP_CHANNEL). The device is then reachable at
 *   192.168.4.1.
 * WIFI_USE_AP = 0: join WIFI_STA_SSID as a station and wait up to 15 s.
 *   The obtained IP is logged to the serial console. If joining fails, boot
 *   continues without network -- there is no retry and no fallback to AP.
 * ------------------------------------------------------------------------ */
static void Wifi_Begin(void)
{
#if WIFI_USE_AP
    WiFi.mode(WIFI_AP);
    WiFi.softAP(WIFI_AP_SSID, WIFI_AP_PASS, WIFI_AP_CHANNEL);
    App_Log("Wi-Fi AP '%s' up at %s", WIFI_AP_SSID, WiFi.softAPIP().toString().c_str());
#else
    WiFi.mode(WIFI_STA);
    WiFi.begin(WIFI_STA_SSID, WIFI_STA_PASS);
    App_Log("Wi-Fi: joining '%s' ...", WIFI_STA_SSID);
    uint32_t t0 = millis();
    while (WiFi.status() != WL_CONNECTED && millis() - t0 < 15000) delay(250);
    if (WiFi.status() == WL_CONNECTED)
        App_Log("Wi-Fi connected, IP %s", WiFi.localIP().toString().c_str());
    else
        App_Log("Wi-Fi: failed to join '%s'", WIFI_STA_SSID);
#endif
}

/* --------------------------------------------------------------------------
 * Web_Server_Begin -- start Wi-Fi, the file system and the HTTP server.
 * Call once from setup().
 *
 * Steps:
 *   1. Wifi_Begin().
 *   2. Mount LittleFS (formatted automatically if mounting fails). Without
 *      the uploaded data/ image the API still works but the UI is missing.
 *   3. Install Ws_Log_Sink, so from here on log lines reach the browser.
 *   4. Register the WebSocket (/ws), the REST routes, the static files from
 *      LittleFS (index.html as default document) and a JSON 404 handler.
 *   5. When WEB_AUTH_ENABLE is set, require HTTP Basic Auth on every route
 *      and the static UI (but not /ws).
 *   6. Start listening on WEB_SERVER_PORT.
 * ------------------------------------------------------------------------ */

/* Require HTTP Basic Auth on one handler when WEB_AUTH_ENABLE is set.
 * No-op otherwise, so the default build stays open. */
static inline void Apply_Auth(AsyncWebHandler &h)
{
    if (WEB_AUTH_ENABLE) h.setAuthentication(WEB_AUTH_USER, WEB_AUTH_PASS);
}

void Web_Server_Begin(void)
{
    Wifi_Begin();

    if (!LittleFS.begin(true)) {
        App_Log("ERROR: LittleFS mount failed (did you run 'pio run -t uploadfs'?)");
    }

    App_Log_Set_Sink(Ws_Log_Sink);

    /* /ws is intentionally left unauthenticated: it is a read-only live-log
     * stream, and browsers do not send Basic-Auth on WebSocket handshakes. */
    webSocket.onEvent(Handle_Ws_Event);
    webServer.addHandler(&webSocket);

    /* REST API. Each registration returns its handler so Apply_Auth can gate
     * it when WEB_AUTH_ENABLE is set. */
    Apply_Auth(webServer.on("/api/status",     HTTP_GET,  Handle_Status));
    Apply_Auth(webServer.on("/api/connect",    HTTP_POST, Handle_Connect));
    Apply_Auth(webServer.on("/api/disconnect", HTTP_POST, Handle_Disconnect));
    Apply_Auth(webServer.on("/api/read",       HTTP_POST, Handle_Read));
    Apply_Auth(webServer.on("/api/write",      HTTP_POST, Handle_Write));
    Apply_Auth(webServer.on("/api/tune",       HTTP_POST, Handle_Tune));
    Apply_Auth(webServer.on("/api/checksum",   HTTP_POST, Handle_Checksum));
    Apply_Auth(webServer.on("/api/download",   HTTP_GET,  Handle_Download));
    Apply_Auth(webServer.on("/api/upload",     HTTP_POST, Handle_Upload_Done, Handle_Upload_Chunk));
    /* Bench setup (runtime values for the WRITE path). */
    Apply_Auth(webServer.on("/api/aeskey",     HTTP_POST, Handle_Aes_Key));
    Apply_Auth(webServer.on("/api/sectors",    HTTP_POST, Handle_Sectors));
    Apply_Auth(webServer.on("/api/stub",       HTTP_POST, Handle_Stub_Done, Handle_Stub_Chunk));

    /* Static web UI from LittleFS, index.html as default. */
    Apply_Auth(webServer.serveStatic("/", LittleFS, "/").setDefaultFile("index.html"));

    webServer.onNotFound([](AsyncWebServerRequest *req) {
        Send_Err(req, 404, "not found");
    });

    webServer.begin();
    App_Log("HTTP server listening on port %d", WEB_SERVER_PORT);
}

/* --------------------------------------------------------------------------
 * Web_Server_Loop -- periodic housekeeping; call from loop().
 *
 *   - Frees the resources of WebSocket clients that have disconnected.
 *   - While connected and no job is running, sends a silent TesterPresent
 *     (3E 80) every TESTER_PRESENT_PERIOD_MS so the ECU session stays alive
 *     while the user is working in the UI. During a job the worker task owns
 *     the CAN bus, so the keepalive is paused.
 * ------------------------------------------------------------------------ */
void Web_Server_Loop(void)
{
    webSocket.cleanupClients();

    /* TesterPresent keepalive while connected and no job is running (a job
     * keeps the bus busy with its own traffic). */
    if (Me17_Is_Connected() && !jobRunning) {
        uint32_t now = millis();
        if (now - lastTesterPresent >= TESTER_PRESENT_PERIOD_MS) {
            lastTesterPresent = now;
            Uds_Tester_Present();
        }
    }
}
