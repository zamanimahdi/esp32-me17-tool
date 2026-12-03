/* ============================================================================
 * Web_Server.h -- Wi-Fi + async HTTP API + upload/download + WebSocket log.
 *
 * Brings up the device as a Wi-Fi access point (or station), serves the web UI
 * from LittleFS, exposes the connect/read/tune/write workflow as a small REST
 * API, streams the dump to/from the browser, and pushes the live UDS log and
 * progress over a WebSocket.
 * ==========================================================================*/

#ifndef WEB_SERVER_H
#define WEB_SERVER_H

/* Bring up Wi-Fi, LittleFS and the HTTP/WebSocket server, register the REST
 * routes and install the WebSocket log sink. Call once at boot, after
 * Me17_Flash_Begin. The endpoint list is at the top of Web_Server.cpp. */
void Web_Server_Begin(void);

/* Call from loop(): services TesterPresent keepalive (every
 * TESTER_PRESENT_PERIOD_MS while connected and idle) and WebSocket cleanup. */
void Web_Server_Loop(void);

#endif /* WEB_SERVER_H */
