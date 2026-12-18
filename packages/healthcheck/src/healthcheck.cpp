/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <pixel_module_abi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

static const PixelHostApi *g_api = nullptr;
static char g_mod_dir[96] = "/opt/modules/healthcheck";
static unsigned g_warn_temp_c = 80;

static void load_cfg() {
    char p[128]; uint8_t b[128]{}; bool ok = false;
    snprintf(p, sizeof(p), "%s/config.conf", g_mod_dir);
    int n = g_api->vfs_read(p, 0, b, sizeof(b) - 1, &ok);
    if (ok && n > 0) {
        const char *q = strstr((const char *)b, "warn_temp_c=");
        if (q) {
            unsigned v = (unsigned)atoi(q + 12);
            if (v >= 40 && v <= 95) g_warn_temp_c = v;
        }
    }
}

static void save_cfg() {
    char p[128], b[64];
    snprintf(p, sizeof(p), "%s/config.conf", g_mod_dir);
    int n = snprintf(b, sizeof(b), "warn_temp_c=%u\n", g_warn_temp_c);
    if (n > 0) g_api->vfs_write(p, 0, (const uint8_t *)b, (unsigned)n, true, false);
}

static int cmd_health(void *, const char *, char *out, unsigned cap) {
    PixelHostTelemetry t{};
    if (g_api->read_telemetry(&t) != 0) {
        snprintf(out, cap, "health: telemetry unavailable");
        return 0;
    }
    unsigned free_kb = (unsigned)(t.heap_free_bytes / 1024u);
    unsigned total_kb = (unsigned)(t.ram_total_bytes / 1024u);
    unsigned temp_c = t.has_temp ? (unsigned)(t.temp_milli_c / 1000u) : 0u;
    const char *status = (free_kb > 4096 && (!t.has_temp || temp_c < g_warn_temp_c)) ? "healthy" : "warn";
    snprintf(out, cap, "health: %s temp=%uC cpu=%uMHz heap=%uKB ram=%uKB uptime=%us",
             status, temp_c, (unsigned)(t.arm_clock_hz / 1000000u), free_kb, total_kb,
             g_api->uptime_sec());
    return 0;
}

static int http_health(void *, const char *method, const char *subpath, const char *, const char *body, unsigned,
                       char *out, unsigned *out_len, const char **content_type) {
    *content_type = "application/json";
    if (subpath && strcmp(subpath, "/ui") == 0) {
        if (method && strcmp(method, "POST") == 0) {
            if (body) {
                if (const char *q = strstr(body, "warn_temp_c=")) {
                    unsigned v = (unsigned)atoi(q + 12);
                    if (v >= 40 && v <= 95) { g_warn_temp_c = v; save_cfg(); }
                }
            }
            int n = snprintf(out, *out_len, "{\"apiVersion\":1,\"ok\":true,\"result\":\"Health config updated\"}");
            *out_len = n > 0 ? (unsigned)n : 0u;
            return 200;
        }
        PixelHostTelemetry t{};
        (void)g_api->read_telemetry(&t);
        unsigned free_mb = (unsigned)(t.heap_free_bytes / (1024u * 1024u));
        unsigned total_mb = (unsigned)(t.ram_total_bytes / (1024u * 1024u));
        unsigned temp_c = t.has_temp ? (unsigned)(t.temp_milli_c / 1000u) : 0u;
        bool healthy = (free_mb > 4 && (!t.has_temp || temp_c < g_warn_temp_c));
        int n = snprintf(out, *out_len,
            "{\"apiVersion\":1,\"id\":\"healthcheck\",\"title\":\"System Health\",\"category\":\"system\","
            "\"subtitle\":\"Thermal, clock & memory health monitor\","
            "\"tabs\":[{\"id\":\"overview\",\"label\":\"Overview\","
            "\"actions\":[{\"id\":\"refresh\",\"label\":\"Run Check\",\"style\":\"pri\"}],"
            "\"stats\":["
            "{\"label\":\"Overall Status\",\"value\":\"%s\",\"tone\":\"%s\"},"
            "{\"label\":\"SoC Temperature\",\"value\":\"%u C\",\"detail\":\"Warn >= %u C\",\"tone\":\"%s\"},"
            "{\"label\":\"ARM Clock\",\"value\":\"%u MHz\",\"detail\":\"Core %u MHz\"},"
            "{\"label\":\"Free Heap\",\"value\":\"%u MB\",\"detail\":\"of %u MB RAM\"},"
            "{\"label\":\"Uptime\",\"value\":\"%u s\"}"
            "],\"fields\":[{\"key\":\"warn_temp_c\",\"label\":\"Warning Temperature (C)\",\"type\":\"text\",\"value\":\"%u\"}]}]}",
            healthy ? "healthy" : "warn", healthy ? "ok" : "warn",
            temp_c, g_warn_temp_c, (!t.has_temp || temp_c < g_warn_temp_c) ? "ok" : "warn",
            (unsigned)(t.arm_clock_hz / 1000000u), (unsigned)(t.core_clock_hz / 1000000u),
            free_mb, total_mb, g_api->uptime_sec(), g_warn_temp_c);
        *out_len = n > 0 ? (unsigned)n : 0u;
        return 200;
    }
    PixelHostTelemetry t{};
    (void)g_api->read_telemetry(&t);
    unsigned free_kb = (unsigned)(t.heap_free_bytes / 1024u);
    unsigned total_kb = (unsigned)(t.ram_total_bytes / 1024u);
    unsigned temp_c = t.has_temp ? (unsigned)(t.temp_milli_c / 1000u) : 0u;
    const char *status = (free_kb > 4096 && (!t.has_temp || temp_c < g_warn_temp_c)) ? "healthy" : "warn";
    int n = snprintf(out, *out_len,
             "{\"apiVersion\":1,\"status\":\"%s\",\"cpuTempC\":%u,\"cpuMhz\":%u,"
             "\"heapFreeKb\":%u,\"ramTotalKb\":%u,\"uptimeSec\":%u}",
             status, temp_c, (unsigned)(t.arm_clock_hz / 1000000u), free_kb, total_kb,
             g_api->uptime_sec());
    *out_len = n > 0 ? (unsigned)n : 0u;
    return 200;
}

static int widget_health(void *, char *out_json, unsigned cap) {
    PixelHostTelemetry t{};
    (void)g_api->read_telemetry(&t);
    unsigned free_kb = (unsigned)(t.heap_free_bytes / 1024u);
    unsigned temp_c = t.has_temp ? (unsigned)(t.temp_milli_c / 1000u) : 0u;
    const char *status = (free_kb > 4096 && (!t.has_temp || temp_c < 80u)) ? "healthy" : "warn";
    snprintf(out_json, cap,
             "{\"status\":\"%s\",\"tempC\":%u,\"heapFreeKb\":%u,\"uptimeSec\":%u}",
             status, temp_c, free_kb, g_api->uptime_sec());
    return 0;
}

static const PixelModuleDesc kDesc = {
    PIXEL_MODULE_ABI_VERSION, "healthcheck", "1.0.0", "system",
    "CPU temperature, heap & system health monitor", ""
};

} // namespace

extern "C" {
__attribute__((visibility("default")))
const PixelModuleDesc *pixel_module_describe(void) { return &kDesc; }

__attribute__((visibility("default")))
int pixel_module_init(const PixelHostApi *api, PixelModuleHandle mod, const char *mod_dir) {
    g_api = api;
    snprintf(g_mod_dir, sizeof(g_mod_dir), "%s", mod_dir ? mod_dir : "/opt/modules/healthcheck");
    load_cfg();
    api->register_command(mod, "health", "Show system health, temperature & memory", cmd_health, nullptr);
    api->register_http_route(mod, "/api/v1/ext/health", http_health, nullptr);
    api->register_widget(mod, "healthcheck", "System Health", widget_health, nullptr);
    api->log("INFO", "healthcheck", "healthcheck C++ module initialized");
    return 0;
}

__attribute__((visibility("default")))
void pixel_module_deinit(PixelModuleHandle) {}
}
