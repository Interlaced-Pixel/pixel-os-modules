/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <pixel_module_abi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const PixelHostApi *g_api = NULL;
static char g_mod_dir[96] = "/opt/modules/uptime_beacon";
static volatile bool g_stopping = false;
static volatile bool g_alive = false;
static volatile bool g_enabled = true;
static volatile unsigned g_interval_sec = 5;
static uint32_t g_beats = 0;

static void load_cfg(void) {
    char p[128]; uint8_t b[128]; memset(b, 0, sizeof(b)); bool ok = false;
    snprintf(p, sizeof(p), "%s/config.conf", g_mod_dir);
    int n = g_api->vfs_read(p, 0, b, sizeof(b) - 1, &ok);
    if (ok && n > 0) {
        const char *q = strstr((const char *)b, "interval_sec=");
        if (q) {
            unsigned v = (unsigned)atoi(q + 13);
            if (v >= 1 && v <= 3600) g_interval_sec = v;
        }
    }
}

static void save_cfg(void) {
    char p[128], b[64];
    snprintf(p, sizeof(p), "%s/config.conf", g_mod_dir);
    int n = snprintf(b, sizeof(b), "interval_sec=%u\n", (unsigned)g_interval_sec);
    if (n > 0) g_api->vfs_write(p, 0, (const uint8_t *)b, (unsigned)n, true, false);
}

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
        unsigned ticks = g_interval_sec * 10u;
        for (unsigned i = 0; i < ticks && !g_stopping; ++i) g_api->msleep(100);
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

static int http_beacon(void *user, const char *method, const char *subpath, const char *query,
                       const char *body, unsigned body_len, char *out, unsigned *out_len, const char **content_type) {
    (void)user; (void)query; (void)body_len;
    *content_type = "application/json";
    if (subpath && strcmp(subpath, "/ui") == 0) {
        if (method && strcmp(method, "POST") == 0 && body) {
            if (strstr(body, "action=start")) g_enabled = true;
            else if (strstr(body, "action=stop")) g_enabled = false;
            else if (strstr(body, "action=beat")) write_beat();
            if (const char *q = strstr(body, "interval_sec=")) {
                unsigned v = (unsigned)atoi(q + 13);
                if (v >= 1 && v <= 3600) { g_interval_sec = v; save_cfg(); }
            }
            int n = snprintf(out, *out_len, "{\"apiVersion\":1,\"ok\":true,\"result\":\"Beacon updated\"}");
            *out_len = n > 0 ? (unsigned)n : 0u;
            return 200;
        }
        int n = snprintf(out, *out_len,
            "{\"apiVersion\":1,\"id\":\"uptime_beacon\",\"title\":\"Uptime Beacon\",\"category\":\"telemetry\","
            "\"subtitle\":\"Periodic uptime heartbeat (/tmp/beacon.state)\","
            "\"tabs\":[{\"id\":\"overview\",\"label\":\"Overview\","
            "\"actions\":["
            "{\"id\":\"beat\",\"label\":\"Trigger Beat\",\"style\":\"pri\"},"
            "{\"id\":\"%s\",\"label\":\"%s\",\"style\":\"%s\"}"
            "],\"stats\":["
            "{\"label\":\"State\",\"value\":\"%s\",\"tone\":\"%s\"},"
            "{\"label\":\"Heartbeats\",\"value\":\"%u\"},"
            "{\"label\":\"Interval\",\"value\":\"%u s\"},"
            "{\"label\":\"Uptime\",\"value\":\"%u s\"}"
            "],\"fields\":[{\"key\":\"interval_sec\",\"label\":\"Interval (seconds)\",\"type\":\"text\",\"value\":\"%u\"}]}]}",
            g_enabled ? "stop" : "start", g_enabled ? "Stop" : "Start", g_enabled ? "dng" : "pri",
            g_enabled ? "running" : "stopped", g_enabled ? "ok" : "warn",
            (unsigned)g_beats, (unsigned)g_interval_sec, (unsigned)g_api->uptime_sec(), (unsigned)g_interval_sec);
        *out_len = n > 0 ? (unsigned)n : 0u;
        return 200;
    }
    int n = snprintf(out, *out_len, "{\"apiVersion\":1,\"enabled\":%s,\"beats\":%u,\"intervalSec\":%u}",
                     g_enabled ? "true" : "false", (unsigned)g_beats, (unsigned)g_interval_sec);
    *out_len = n > 0 ? (unsigned)n : 0u;
    return 200;
}

int pixel_module_init(const PixelHostApi *api, PixelModuleHandle mod, const char *mod_dir) {
    g_api = api;
    snprintf(g_mod_dir, sizeof(g_mod_dir), "%s", mod_dir ? mod_dir : "/opt/modules/uptime_beacon");
    load_cfg();
    g_stopping = false;
    g_enabled = true;
    api->register_command(mod, "beacon", "Show or trigger uptime heartbeat beacon", cmd_beacon, NULL);
    api->register_service(mod, "beacon", "Periodic uptime heartbeat", svc_state, svc_ctrl, NULL);
    api->register_http_route(mod, "/api/v1/ext/beacon", http_beacon, NULL);
    api->register_widget(mod, "uptime_beacon", "Uptime Beacon", widget_beacon, NULL);
    api->task_spawn(beacon_task, NULL, 8192, "mod-beacon");
    return 0;
}

void pixel_module_deinit(PixelModuleHandle mod) {
    (void)mod;
    g_stopping = true;
    for (int i = 0; i < 20 && g_alive; ++i) g_api->msleep(25);
}
