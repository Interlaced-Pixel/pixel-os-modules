/* SPDX-License-Identifier: GPL-3.0-or-later */
/* EL0 user-mode Healthcheck service module for Pixel-OS */
#include "user_runtime.h"

static char g_resp_buf[PIXEL_USER_HTTP_MAX_RESP];

static void handle_http(const struct PixelUserHttpRequest *req) {
    struct PixelUserTelemetry t;
    pxu_memset(&t, 0, sizeof(t));
    const int telemetry_ready = pxu_telemetry_read(&t) == 0;
    uint64_t clock_ms = pxu_clock_ms();
    uint64_t free_kb = t.heap_free_bytes / 1024u;
    uint64_t total_kb = t.ram_total_bytes / 1024u;
    const int temp_valid = (t.flags & 1u) != 0;
    const int hot = temp_valid && t.temperature_millic >= 75000u;
    const char *status = !telemetry_ready ? "unavailable" :
        (free_kb > 4096u && !hot && !t.throttled_flags ? "healthy" : "warn");

    uint32_t used = 0;
    pxu_append(g_resp_buf, sizeof(g_resp_buf), &used, "{\"apiVersion\":1,\"isolated\":true,\"el\":0,\"status\":\"");
    pxu_append(g_resp_buf, sizeof(g_resp_buf), &used, status);
    pxu_append(g_resp_buf, sizeof(g_resp_buf), &used, "\",\"cpuMhz\":");
    pxu_append_u64(g_resp_buf, sizeof(g_resp_buf), &used, t.arm_clock_mhz);
    pxu_append(g_resp_buf, sizeof(g_resp_buf), &used, ",\"heapFreeKb\":");
    pxu_append_u64(g_resp_buf, sizeof(g_resp_buf), &used, free_kb);
    pxu_append(g_resp_buf, sizeof(g_resp_buf), &used, ",\"ramTotalKb\":");
    pxu_append_u64(g_resp_buf, sizeof(g_resp_buf), &used, total_kb);
    pxu_append(g_resp_buf, sizeof(g_resp_buf), &used, ",\"uptimeSec\":");
    pxu_append_u64(g_resp_buf, sizeof(g_resp_buf), &used, t.uptime_seconds);
    pxu_append(g_resp_buf, sizeof(g_resp_buf), &used, ",\"clockMs\":");
    pxu_append_u64(g_resp_buf, sizeof(g_resp_buf), &used, clock_ms);
    pxu_append(g_resp_buf, sizeof(g_resp_buf), &used, ",\"temperatureMilliC\":");
    pxu_append_u64(g_resp_buf, sizeof(g_resp_buf), &used, t.temperature_millic);
    pxu_append(g_resp_buf, sizeof(g_resp_buf), &used, temp_valid ? ",\"temperatureValid\":true" : ",\"temperatureValid\":false");
    pxu_append(g_resp_buf, sizeof(g_resp_buf), &used, ",\"throttledFlags\":");
    pxu_append_u64(g_resp_buf, sizeof(g_resp_buf), &used, t.throttled_flags);
    pxu_append(g_resp_buf, sizeof(g_resp_buf), &used, "}");

    struct PixelUserHttpResponse resp;
    pxu_memset(&resp, 0, sizeof(resp));
    resp.struct_size = sizeof(resp);
    resp.request_id = req->request_id;
    resp.status_code = telemetry_ready ? 200 : 503;
    resp.body_len = used;
    resp.body_va = (uint64_t)(uintptr_t)g_resp_buf;
    pxu_strcopy(resp.content_type, sizeof(resp.content_type), "application/json");
    (void)pxu_http_respond(&resp);
}

int pixel_user_main(void) {
    const char *hello = "healthcheck EL0 service ready";
    (void)pxu_log(hello, (uint32_t)pxu_strlen(hello));
    const char *prefix = "/api/v1/ext/health";
    (void)pxu_http_register(prefix, (uint32_t)pxu_strlen(prefix));

    struct PixelUserHttpRequest req;
    for (;;) {
        if (pxu_http_poll(&req) == 0) {
            handle_http(&req);
        }
        pxu_yield();
    }
    return 0;
}
