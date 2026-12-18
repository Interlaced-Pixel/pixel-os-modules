/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "user_runtime.h"

static char body[PIXEL_USER_HTTP_MAX_RESP];
static uint32_t beats;
static uint32_t last_beat;
static uint32_t interval_sec = 120;
static int storage_ok = 1;
static int parse_interval(const char *body, uint32_t body_len, uint32_t *value) {
    static const char key[] = "interval_sec=";
    const uint32_t key_len = (uint32_t)(sizeof(key) - 1);
    if (!body || !value || body_len < key_len ||
        pxu_strncmp(body, key, key_len) != 0) return 0;

    uint32_t parsed = 0;
    uint32_t i = key_len;
    if (i == body_len || body[i] < '0' || body[i] > '9') return 0;
    for (; i < body_len && body[i] >= '0' && body[i] <= '9'; ++i) {
        uint32_t digit = (uint32_t)(body[i] - '0');
        if (parsed > (3600u - digit) / 10u) return 0;
        parsed = parsed * 10u + digit;
    }
    if (i != body_len || parsed < 1u || parsed > 3600u) return 0;
    *value = parsed;
    return 1;
}

static int beat(void) {
    struct PixelUserTelemetry t;
    pxu_memset(&t, 0, sizeof(t));
    (void)pxu_telemetry_read(&t);
    char state[96] = {0};
    uint32_t used = 0;
    pxu_append(state, sizeof(state), &used, "beats="); pxu_append_u64(state, sizeof(state), &used, (uint64_t)beats + 1u);
    pxu_append(state, sizeof(state), &used, "\nuptime="); pxu_append_u64(state, sizeof(state), &used, t.uptime_seconds);
    pxu_append(state, sizeof(state), &used, "\n");
    struct PixelUserVfsIoReq io;
    pxu_memset(&io, 0, sizeof(io));
    io.length = used; io.flags = 1;
    io.buffer_va = (uint64_t)(uintptr_t)state;
    pxu_strcopy(io.path, sizeof(io.path), "/tmp/beacon.state");
    if (pxu_vfs_write(&io) != (int64_t)used) {
        storage_ok = 0;
        return 0;
    }
    storage_ok = 1;
    ++beats;
    last_beat = t.uptime_seconds;
    return 1;
}
static void respond(const struct PixelUserHttpRequest *req) {
    int status = 200;
    if (!pxu_strcmp(req->method, "POST")) {
        if (req->body_len == 11 && pxu_strncmp(req->body, "action=beat", 11) == 0) {
            if (!beat()) status = 503;
        }
        else {
            uint32_t value = 0;
            if (parse_interval(req->body, req->body_len, &value)) interval_sec = value;
        }
    }
    struct PixelUserTelemetry t;
    pxu_memset(&t, 0, sizeof(t));
    (void)pxu_telemetry_read(&t);
    uint32_t used = 0;
    pxu_append(body, sizeof(body), &used, "{\"apiVersion\":1,\"isolated\":true,\"enabled\":true,\"beats\":"); pxu_append_u64(body, sizeof(body), &used, beats);
    pxu_append(body, sizeof(body), &used, ",\"intervalSec\":"); pxu_append_u64(body, sizeof(body), &used, interval_sec);
    pxu_append(body, sizeof(body), &used, ",\"uptimeSec\":"); pxu_append_u64(body, sizeof(body), &used, t.uptime_seconds);
    pxu_append(body, sizeof(body), &used, ",\"lastBeat\":"); pxu_append_u64(body, sizeof(body), &used, last_beat);
    pxu_append(body, sizeof(body), &used, storage_ok ? ",\"storageOk\":true}" : ",\"storageOk\":false}");
    struct PixelUserHttpResponse r;
    pxu_memset(&r, 0, sizeof(r));
    r.struct_size = sizeof(r);
    r.request_id = req->request_id; r.status_code = status;
    r.body_len = used; r.body_va = (uint64_t)(uintptr_t)body;
    pxu_strcopy(r.content_type, sizeof(r.content_type), "application/json");
    (void)pxu_http_respond(&r);
}
int pixel_user_main(void) {
    static const char prefix[] = "/api/v1/ext/beacon";
    (void)pxu_http_register(prefix, sizeof(prefix) - 1);
    uint64_t next = 0;
    struct PixelUserHttpRequest req;
    for (;;) {
        if (pxu_http_poll(&req) == 0) respond(&req);
        uint64_t now = pxu_clock_ms();
        if (!next || now >= next) { next = now + (beat() ? (uint64_t)interval_sec * 1000u : 5000u); }
        pxu_yield();
    }
}
