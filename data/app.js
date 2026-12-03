/* ME17 ECU Tool -- browser logic. Talks to the ESP32 REST API + WebSocket.
 *
 * How the page talks to the device (see src/Web_Server.cpp):
 *   - Commands  : HTTP POST /api/... (connect, read, write, tune, ...).
 *   - Live data : WebSocket /ws, one-way device -> browser. Every message is
 *                 JSON with a type field "t": log | status | progress | done.
 *   - Fallback  : GET /api/status every 5 s while idle.
 *
 * The page keeps no truth of its own: `state` below is only a mirror of the
 * last status the device sent, used to enable / disable buttons. The real
 * safety checks (write interlocks) are enforced in the firmware.
 */
"use strict";

/**
 * Shorthand for document.getElementById.
 * @param {string} id - element id from index.html
 * @returns {HTMLElement|null} the element, or null if the id does not exist
 */
const $ = (id) => document.getElementById(id);

/**
 * Mirror of the device state, refreshed by applyStatus().
 *   connected         - CAN driver is running (not proof an ECU answers)
 *   busy              - a read / write job is running on the device
 *   hasDump           - a dump is loaded in the device RAM
 *   protocolConfirmed - firmware built with ME17_PROTOCOL_CONFIRMED = 1
 */
const state = {
  connected: false,
  busy: false,
  hasDump: false,
  protocolConfirmed: false,
};

/* ---- WebSocket live log + events ---------------------------------------- */
/** The current WebSocket (replaced on every reconnect). */
let ws;

/**
 * Open the WebSocket to ws://<device>/ws and route incoming events:
 *   log -> addLog, status -> applyStatus, progress -> onProgress,
 *   done -> onDone. Messages that are not valid JSON are ignored.
 * If the socket closes (device reboot, Wi-Fi drop) it reconnects by itself
 * after 1.5 s, forever.
 */
function wsConnect() {
  ws = new WebSocket(`ws://${location.host}/ws`);
  ws.onmessage = (ev) => {
    let m;
    try { m = JSON.parse(ev.data); } catch (e) { return; }
    if (m.t === "log") addLog(m.m);
    else if (m.t === "status") applyStatus(m);
    else if (m.t === "progress") onProgress(m);
    else if (m.t === "done") onDone(m);
  };
  ws.onclose = () => { addLog("[ws] disconnected, retrying..."); setTimeout(wsConnect, 1500); };
  ws.onopen = () => addLog("[ws] connected");
}

/* ---- Logging ------------------------------------------------------------ */

/**
 * Append one line to the "Live log" panel.
 * Colour by content: lines starting with TX / RX / KEY get their own class;
 * lines containing error / fail / refused / blocked / negative are shown as
 * errors. The text is inserted with textContent (never as HTML), so device
 * or file-name text cannot inject markup.
 * Keeps at most 1000 lines and follows the end while "auto-scroll" is ticked.
 * @param {string} line - one log line, without a trailing newline
 */
function addLog(line) {
  const el = $("log");
  const span = document.createElement("span");
  if (line.startsWith("TX")) span.className = "tx";
  else if (line.startsWith("RX")) span.className = "rx";
  else if (line.startsWith("KEY")) span.className = "key";
  else if (/error|fail|refused|blocked|negative/i.test(line)) span.className = "err";
  span.textContent = line + "\n";
  el.appendChild(span);
  if ($("autoscroll").checked) el.scrollTop = el.scrollHeight;
  while (el.childNodes.length > 1000) el.removeChild(el.firstChild);
}

/* ---- Status ------------------------------------------------------------- */

/**
 * Take a status object from the device and update the whole page: the
 * `state` mirror, the four header pills, the bitrate selector, the three
 * bench-setup indicators and the enabled state of every button.
 * Used for both the WebSocket "status" event and the /api/status reply.
 * @param {object} s - {connected, busy, hasDump, protocolConfirmed, bitrate,
 *   status, aesKeySet, stubLoaded, sectors}; missing fields count as false
 */
function applyStatus(s) {
  state.connected = !!s.connected;
  state.busy = !!s.busy;
  state.hasDump = !!s.hasDump;
  state.protocolConfirmed = !!s.protocolConfirmed;

  setPill("pillConn", state.connected ? "connected" : "disconnected", state.connected ? "on" : "off");
  setPill("pillDump", state.hasDump ? "dump loaded" : "no dump", state.hasDump ? "on" : "off");
  setPill("pillProto", state.protocolConfirmed ? "protocol: confirmed" : "protocol: UNCONFIRMED",
          state.protocolConfirmed ? "on" : "warn");
  setPill("pillState", s.status || (state.busy ? "busy" : "idle"), state.busy ? "warn" : "");
  if (s.bitrate) $("bitrate").value = String(s.bitrate);

  // Bench-setup indicators
  if ("aesKeySet" in s) setInd("indAes", s.aesKeySet, s.aesKeySet ? "key set" : "not set");
  if ("stubLoaded" in s) setInd("indStub", s.stubLoaded, s.stubLoaded ? "loaded" : "not loaded");
  if ("sectors" in s) setInd("indSectors", s.sectors > 0, String(s.sectors || 0));

  refreshButtons();
}
/**
 * Update one bench-setup indicator (AES key / stub / sectors).
 * Does nothing if the element is missing.
 * @param {string} id - indicator element id
 * @param {boolean} on - true = green ("present"), false = red ("missing")
 * @param {string} text - label to show
 */
function setInd(id, on, text) {
  const el = $(id); if (!el) return;
  el.textContent = text; el.className = "ind" + (on ? " on" : "");
}

/**
 * Update one status pill in the header.
 * @param {string} id - pill element id
 * @param {string} text - label to show
 * @param {string} cls - extra CSS class: "on" (green), "off" (red),
 *   "warn" (amber) or "" (neutral)
 */
function setPill(id, text, cls) {
  const el = $(id); el.textContent = text;
  el.className = "pill" + (cls ? " " + cls : "");
}

/**
 * Enable / disable every action button from `state`:
 *   - everything is disabled while a job is running (busy);
 *   - Read needs a connection; Download / Tune / Checksum need a dump;
 *   - Flash needs connection + dump + protocolConfirmed.
 * This is convenience only. The firmware repeats every check, and for
 * writing it additionally requires the AES key, the stub and the sectors.
 */
function refreshButtons() {
  const b = state.busy;
  $("btnConnect").disabled = b || state.connected;
  $("btnDisconnect").disabled = b || !state.connected;
  $("btnRead").disabled = b || !state.connected;
  $("btnDownload").disabled = b || !state.hasDump;
  $("btnDownloadTuned").disabled = b || !state.hasDump;
  $("btnO2").disabled = b || !state.hasDump;
  $("btnMisfire").disabled = b || !state.hasDump;
  $("btnDtc").disabled = b || !state.hasDump;
  $("btnChecksum").disabled = b || !state.hasDump;
  $("btnWrite").disabled = b || !state.connected || !state.hasDump || !state.protocolConfirmed;
}

/* ---- Progress ----------------------------------------------------------- */

/**
 * Handle a "progress" event: move the matching progress bar.
 * Phases write / erase / verify drive the write bar; anything else (read)
 * drives the read bar.
 * @param {{phase: string, done: number, total: number}} m - byte counters
 */
function onProgress(m) {
  const pct = m.total ? Math.round((m.done / m.total) * 100) : 0;
  const isWrite = (m.phase === "write" || m.phase === "erase" || m.phase === "verify");
  const bar = isWrite ? $("writeBar") : $("readBar");
  const lbl = isWrite ? $("writePct") : $("readPct");
  bar.style.width = pct + "%";
  lbl.textContent = `${m.phase} ${pct}%`;
}
/**
 * Handle a "done" event: write the final result of a read / write job to
 * the log. Buttons are re-enabled by the status event that follows it.
 * @param {{job: string, ok: boolean, status: string}} m
 */
function onDone(m) {
  addLog(`[${m.job}] ${m.ok ? "OK" : "FAILED"} - ${m.status}`);
}

/* ---- REST helpers ------------------------------------------------------- */

/**
 * Send a POST with no body (parameters travel in the query string) and
 * return the parsed JSON reply. HTTP errors do not throw: they are written
 * to the log and the reply object (possibly {}) is still returned, so
 * callers check fields such as j.ok or j.error.
 * A network failure (device unreachable) does reject the promise.
 * @param {string} url - e.g. "/api/tune?op=o2"
 * @returns {Promise<object>} parsed JSON, or {} if the body is not JSON
 */
async function post(url) {
  const r = await fetch(url, { method: "POST" });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) addLog(`[http] ${url} -> ${j.error || r.status}`);
  return j;
}
/**
 * Fetch GET /api/status and apply it. Called at page load, after actions
 * that change state, and every 5 s while idle (in case a WebSocket event
 * was missed).
 * @returns {Promise<void>}
 */
async function refreshStatus() {
  const r = await fetch("/api/status");
  applyStatus(await r.json());
}

/* ---- Button wiring ------------------------------------------------------ */

/**
 * Attach all click / change handlers. Called once at page load.
 *   Connect / Disconnect -> /api/connect?bitrate=..., /api/disconnect
 *   Read                 -> /api/read (progress arrives over the WebSocket)
 *   Flash                -> browser confirm() first, then /api/write?confirm=yes
 *   O2 / Misfire / DTC   -> /api/tune?op=...
 *   Fix checksum         -> /api/checksum (informational, changes nothing)
 *   Download buttons     -> both download the current RAM dump
 *   Bench setup          -> /api/aeskey, /api/sectors, /api/stub
 * The AES key field is stripped to hex digits and must be exactly 32
 * characters (16 bytes) before it is sent; do not type a "0x" prefix. The key
 * is sent in the POST body (not the query string) so it stays out of URLs.
 */
function wire() {
  $("btnConnect").onclick = () => post(`/api/connect?bitrate=${$("bitrate").value}`);
  $("btnDisconnect").onclick = () => post(`/api/disconnect`);
  $("btnRead").onclick = () => { $("readBar").style.width = "0"; post(`/api/read`); };
  $("btnWrite").onclick = () => {
    if (!confirm("FLASH THE ECU?\nThis erases and reprograms it. A wrong image can brick the ECU.\nContinue?")) return;
    $("writeBar").style.width = "0"; post(`/api/write?confirm=yes`);
  };
  $("btnO2").onclick = () => post(`/api/tune?op=o2`).then(logTune);
  $("btnMisfire").onclick = () => post(`/api/tune?op=misfire`).then(logTune);
  $("btnDtc").onclick = () => post(`/api/tune?op=dtc&code=${encodeURIComponent($("dtcCode").value)}`).then(logTune);
  $("btnChecksum").onclick = () => post(`/api/checksum`);
  $("btnDownload").onclick = () => download();
  $("btnDownloadTuned").onclick = () => download();
  $("btnClearLog").onclick = () => { $("log").textContent = ""; };
  $("fileUpload").onchange = (e) => upload(e.target.files[0]);

  // Bench setup
  $("btnAesKey").onclick = async () => {
    const hex = $("aesKey").value.replace(/[^0-9a-fA-F]/g, "");
    if (hex.length !== 32) { addLog("[aeskey] need 32 hex chars (16 bytes)"); return; }
    const r = await fetch("/api/aeskey", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: "hex=" + hex,
    });
    const j = await r.json().catch(() => ({}));
    addLog(`[aeskey] ${j.ok ? "set" : (j.error || "failed")}`);
    refreshStatus();
  };
  $("btnSectors").onclick = async () => {
    const list = $("sectors").value.trim();
    if (!list) { addLog("[sectors] enter e.g. 0x20000-0x30000"); return; }
    const j = await post(`/api/sectors?list=${encodeURIComponent(list)}`);
    addLog(`[sectors] ${j.sectors != null ? j.sectors + " loaded" : (j.error || "failed")}`);
    refreshStatus();
  };
  $("stubUpload").onchange = (e) => uploadStub(e.target.files[0]);
}
/**
 * Upload the FWSBECUSEC10 bootloader stub (multipart POST /api/stub).
 * The "de-obfuscate" checkbox is sent as ?deob=1|0 and tells the device to
 * XOR every byte with 0xFF. Logs the length the device reports -- compare
 * it with the file size shown one line above.
 * @param {File|undefined} file - file chosen in the stub input; no-op if none
 * @returns {Promise<void>}
 */
async function uploadStub(file) {
  if (!file) return;
  const deob = $("stubDeob").checked ? 1 : 0;
  addLog(`[stub] ${file.name} (${file.size} bytes), deob=${deob}`);
  const fd = new FormData();
  fd.append("file", file, file.name);
  const r = await fetch(`/api/stub?deob=${deob}`, { method: "POST", body: fd });
  const j = await r.json().catch(() => ({}));
  addLog(`[stub] ${j.ok ? "loaded " + j.stubLen + " bytes" : "failed"}`);
  refreshStatus();
}
/**
 * Show the result message of a tune request in the log and refresh status.
 * @param {{ok?: boolean, result?: number, message?: string}} j - reply of
 *   /api/tune
 */
function logTune(j) {
  if (j && j.message) addLog(`[tune] ${j.message}`);
  refreshStatus();
}

/* ---- Download / upload the dump ---------------------------------------- */

/**
 * Save the dump currently held in the device RAM as "me17_dump.bin" by
 * clicking a temporary link to /api/download. Used by both download
 * buttons: before tuning it yields the original, after tuning the modified
 * image -- so download your backup BEFORE applying any tune.
 */
function download() {
  const a = document.createElement("a");
  a.href = "/api/download";
  a.download = "me17_dump.bin";
  document.body.appendChild(a); a.click(); a.remove();
}
/**
 * Upload a dump file from the computer into the device RAM (multipart POST
 * /api/upload), replacing whatever dump was loaded. The device accepts it
 * as a dump only if it is at least 0x30000 bytes; the result is logged as
 * hasDump=true|false.
 * @param {File|undefined} file - file chosen in the upload input; no-op if none
 * @returns {Promise<void>}
 */
async function upload(file) {
  if (!file) return;
  addLog(`[upload] ${file.name} (${file.size} bytes)`);
  const fd = new FormData();
  fd.append("file", file, file.name);
  const r = await fetch("/api/upload", { method: "POST", body: fd });
  const j = await r.json().catch(() => ({}));
  addLog(`[upload] done, hasDump=${j.hasDump}`);
  refreshStatus();
}

/* ---- Boot --------------------------------------------------------------- */

/* Page start-up: wire the buttons, open the WebSocket, load the first
 * status, then poll the status every 5 s (skipped while a job is running,
 * because progress then arrives over the WebSocket). */
window.addEventListener("load", () => {
  wire();
  wsConnect();
  refreshStatus();
  setInterval(() => { if (!state.busy) refreshStatus(); }, 5000);
});
