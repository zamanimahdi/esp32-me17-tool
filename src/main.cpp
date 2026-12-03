/* ============================================================================
 * main.cpp -- ESP32 Bosch ME17 IKCO ECU read / tune / flash tool.
 *
 * Boot sequence:
 *   1. Serial + banner.
 *   2. Allocate the 1.5 MB dump buffer in PSRAM (Me17_Flash_Begin).
 *   3. Bring up Wi-Fi (AP by default), LittleFS and the web server.
 *
 * Everything after boot is driven from the browser UI over the REST API and
 * WebSocket. The main loop just services keepalive + WebSocket housekeeping.
 *
 * Module map:
 *   App_Log      logging to serial + WebSocket live log
 *   Seed_Key     UDS SecurityAccess seed->key (port of seedkey.py)
 *   Me17_Tune    the three IKCO tune transforms (port of ikco_me17.c)
 *   Can_Isotp    TWAI + ISO-TP transport
 *   Uds_Client   UDS services over ISO-TP
 *   Me17_Flash   read/write workflow + memory map + checksum (owns the buffer)
 *   Web_Server   Wi-Fi + HTTP API + upload/download + WebSocket
 * ==========================================================================*/

#include <Arduino.h>
#include "Me17_Config.h"
#include "App_Log.h"
#include "Me17_Flash.h"
#include "Web_Server.h"

/* --------------------------------------------------------------------------
 * setup -- Arduino entry point; runs once after reset.
 *
 * Order matters:
 *   1. Serial first, so every later App_Log line is visible on the console.
 *   2. Me17_Flash_Begin allocates the 1.5 MB dump buffer in PSRAM. A failure
 *      is logged but is NOT fatal: the web UI must still come up so the user
 *      can see the error (read/tune/write then report "no buffer"/"no dump").
 *   3. Web_Server_Begin starts Wi-Fi, mounts LittleFS, registers the REST API
 *      and installs the WebSocket log sink. Lines logged before this point
 *      reach the serial console only (no sink is registered yet).
 *
 * The CAN driver is NOT started here; it starts on demand when the user
 * presses Connect in the UI (Me17_Connect).
 * ------------------------------------------------------------------------ */
void setup()
{
    Serial.begin(115200);
    delay(200);

    App_Log("============================================");
    App_Log(" ESP32 Bosch ME17 IKCO ECU tool");
    App_Log(" read / tune / flash over CAN-UDS");
    App_Log("============================================");

    if (!ME17_PROTOCOL_CONFIRMED) {
        App_Log("NOTE: protocol constants are UNCONFIRMED placeholders.");
        App_Log("      Reading is allowed; WRITING is blocked until the ME17");
        App_Log("      protocol spec is wired in (see README).");
    }

    /* Allocate the dump buffer in PSRAM. On failure the tool still serves the
     * UI (so the error is visible) but cannot hold a dump. */
    if (!Me17_Flash_Begin()) {
        App_Log("WARNING: running without a dump buffer (PSRAM missing?).");
    }

    Web_Server_Begin();

    App_Log("Ready. Browse to the device IP shown above.");
}

/* --------------------------------------------------------------------------
 * loop -- Arduino main loop (runs forever in the Arduino "loopTask").
 *
 * Does no protocol work itself. HTTP requests are handled in the AsyncTCP
 * task and long read/write jobs run in their own FreeRTOS worker task (see
 * Web_Server.cpp), so this only performs periodic housekeeping:
 *   - Web_Server_Loop(): WebSocket client cleanup + TesterPresent keepalive.
 *   - delay(5): yields the CPU so the Wi-Fi / TCP tasks are never starved.
 * ------------------------------------------------------------------------ */
void loop()
{
    Web_Server_Loop();
    delay(5);
}
