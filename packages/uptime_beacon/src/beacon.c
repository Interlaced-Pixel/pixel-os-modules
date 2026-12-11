/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <pixel_module_abi.h>
#include <stdio.h>
#include <string.h>

static const PixelHostApi *g_api = NULL;
static volatile bool g_stopping = false;
static volatile bool g_alive = false;
static volatile bool g_enabled = true;
static uint32_t g_beats = 0;

static void write_beat(void) {
    char buf[128];
    int n = snprintf(buf, sizeof(buf), "beats=%u\nuptime=%u\nhost=%s\n",
                     (unsigned)++g_beats, (unsigned)g_api->uptime_sec(), g_api->hostname());
    if (n > 0) g_api->vfs_write("/tmp/beacon.state", 0, (const uint8_t *)buf, (unsigned)n, true, false);
}

static void beacon_task(void *arg) {
    (void)arg;
    g_alive = true;
    while (!g_stopping) {
        if (g_enabled) write_beat();
        for (int i = 0; i < 50 && !g_stopping; ++i) g_api->msleep(100);
    }
    g_alive = false;
}

static int cmd_beacon(void *user, const char *args, char *out, unsigned cap) {
    (void)user;
    while (*args == ' ') ++args;
    if (strcmp(args, "beat") == 0) {
        write_beat();
        snprintf(out, cap, "beacon: beat #%u written to /tmp/beacon.state", (unsigned)g_beats);
        return 0;
    }
    snprintf(out, cap, "beacon: enabled=%s beats=%u uptime=%us",
             g_enabled ? "yes" : "no", (unsigned)g_beats, (unsigned)g_api->uptime_sec());
    return 0;
}

static const char *svc_state(void *user) {
    (void)user;
    return g_enabled ? "running" : "stopped";
}

static int svc_ctrl(void *user, const char *action, char *out, unsigned cap) {
    (void)user;
    if (strcmp(action, "start") == 0) g_enabled = true;
    else if (strcmp(action, "stop") == 0) g_enabled = false;
    else if (strcmp(action, "restart") == 0) { g_enabled = true; write_beat(); }
    snprintf(out, cap, "beacon %s", g_enabled ? "running" : "stopped");
    return 0;
}

static int widget_beacon(void *user, char *out_json, unsigned cap) {
    (void)user;
    snprintf(out_json, cap, "{\"enabled\":%s,\"beats\":%u,\"uptimeSec\":%u}",
             g_enabled ? "true" : "false", (unsigned)g_beats, (unsigned)g_api->uptime_sec());
    return 0;
}

static const PixelModuleDesc kDesc = {
    PIXEL_MODULE_ABI_VERSION, "uptime_beacon", "1.0.0", "telemetry",
    "Periodic uptime heartbeat beacon writing /tmp/beacon.state", ""
};

const PixelModuleDesc *pixel_module_describe(void) { return &kDesc; }

int pixel_module_init(const PixelHostApi *api, PixelModuleHandle mod, const char *mod_dir) {
    (void)mod_dir;
    g_api = api;
    g_stopping = false;
    g_enabled = true;
    api->register_command(mod, "beacon", "Show or trigger uptime heartbeat beacon", cmd_beacon, NULL);
    api->register_service(mod, "beacon", "Periodic uptime heartbeat", svc_state, svc_ctrl, NULL);
    api->register_widget(mod, "uptime_beacon", "Uptime Beacon", widget_beacon, NULL);
    api->task_spawn(beacon_task, NULL, 8192, "mod-beacon");
    return 0;
}

void pixel_module_deinit(PixelModuleHandle mod) {
    (void)mod;
    g_stopping = true;
    for (int i = 0; i < 20 && g_alive; ++i) g_api->msleep(25);
}
