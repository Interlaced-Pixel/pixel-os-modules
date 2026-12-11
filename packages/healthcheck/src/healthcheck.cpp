/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <pixel_module_abi.h>
#include <stdio.h>

namespace {

static const PixelHostApi *g_api = nullptr;

static int cmd_health(void *, const char *, char *out, unsigned cap) {
    PixelHostTelemetry t{};
    if (g_api->read_telemetry(&t) != 0) {
        snprintf(out, cap, "health: telemetry unavailable");
        return 0;
    }
    unsigned free_kb = (unsigned)(t.heap_free_bytes / 1024u);
    unsigned total_kb = (unsigned)(t.ram_total_bytes / 1024u);
    unsigned temp_c = t.has_temp ? (unsigned)(t.temp_milli_c / 1000u) : 0u;
    const char *status = (free_kb > 4096 && (!t.has_temp || temp_c < 80u)) ? "healthy" : "warn";
    snprintf(out, cap, "health: %s temp=%uC cpu=%uMHz heap=%uKB ram=%uKB uptime=%us",
             status, temp_c, (unsigned)(t.arm_clock_hz / 1000000u), free_kb, total_kb,
             g_api->uptime_sec());
    return 0;
}

static int http_health(void *, const char *, const char *, const char *, const char *, unsigned,
                       char *out, unsigned *out_len, const char **content_type) {
    PixelHostTelemetry t{};
    (void)g_api->read_telemetry(&t);
    unsigned free_kb = (unsigned)(t.heap_free_bytes / 1024u);
    unsigned total_kb = (unsigned)(t.ram_total_bytes / 1024u);
    unsigned temp_c = t.has_temp ? (unsigned)(t.temp_milli_c / 1000u) : 0u;
    const char *status = (free_kb > 4096 && (!t.has_temp || temp_c < 80u)) ? "healthy" : "warn";
    *content_type = "application/json";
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
int pixel_module_init(const PixelHostApi *api, PixelModuleHandle mod, const char *) {
    g_api = api;
    api->register_command(mod, "health", "Show system health, temperature & memory", cmd_health, nullptr);
    api->register_http_route(mod, "/api/v1/ext/health", http_health, nullptr);
    api->register_widget(mod, "healthcheck", "System Health", widget_health, nullptr);
    api->log("INFO", "healthcheck", "healthcheck C++ module initialized");
    return 0;
}

__attribute__((visibility("default")))
void pixel_module_deinit(PixelModuleHandle) {}
}
