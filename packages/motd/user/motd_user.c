/* SPDX-License-Identifier: GPL-3.0-or-later */
/* EL0 user-mode MOTD service module for Pixel-OS */
#include "user_runtime.h"

static char g_motd[256] = "Welcome to Pixel OS (EL0 isolated)!";
static char g_resp_buf[PIXEL_USER_HTTP_MAX_RESP];

static void load_motd(void) {
    struct PixelUserVfsIoReq req;
    pxu_memset(&req, 0, sizeof(req));
    pxu_strcopy(req.path, sizeof(req.path), "/opt/modules/motd/message.txt");
    req.offset = 0;
    req.length = sizeof(g_motd) - 1;
    req.buffer_va = (uint64_t)(uintptr_t)g_motd;
    int64_t n = pxu_vfs_read(&req);
    if (n > 0 && n < (int64_t)sizeof(g_motd)) {
        g_motd[n] = 0;
        while (n > 0 && (g_motd[n - 1] == '\n' || g_motd[n - 1] == '\r')) {
            g_motd[--n] = 0;
        }
    }
}

static int save_motd(const char *msg, uint32_t len) {
    if (!msg || !len || len >= sizeof(g_motd)) return 400;
    struct PixelUserVfsIoReq req;
    pxu_memset(&req, 0, sizeof(req));
    pxu_strcopy(req.path, sizeof(req.path), "/opt/modules/motd/message.txt");
    req.offset = 0;
    req.length = len;
    req.flags = 1; /* truncate */
    req.buffer_va = (uint64_t)(uintptr_t)msg;
    if (pxu_vfs_write(&req) != (int64_t)len) return 503;
    pxu_memcpy(g_motd, msg, len);
    g_motd[len] = 0;
    return 200;
}

static void handle_http(const struct PixelUserHttpRequest *req) {
    uint32_t used = 0;
    int status = 200;
    if (pxu_strcmp(req->method, "POST") == 0)
        status = save_motd(req->body, req->body_len);
    pxu_append(g_resp_buf, sizeof(g_resp_buf), &used,
               status == 200 ? "{\"apiVersion\":1,\"ok\":true,\"isolated\":true,\"el\":0,\"motd\":\"" :
               status == 400 ? "{\"apiVersion\":1,\"ok\":false,\"error\":\"invalid_message\",\"motd\":\"" :
                               "{\"apiVersion\":1,\"ok\":false,\"error\":\"storage_unavailable\",\"motd\":\"");
    for (uint32_t i = 0; g_motd[i] && used + 2 < sizeof(g_resp_buf); ++i) {
        char c = g_motd[i];
        if (c == '"' || c == '\\') g_resp_buf[used++] = '\\';
        if ((unsigned char)c >= 32 && (unsigned char)c < 127) g_resp_buf[used++] = c;
    }
    pxu_append(g_resp_buf, sizeof(g_resp_buf), &used, "\"}");

    struct PixelUserHttpResponse resp;
    pxu_memset(&resp, 0, sizeof(resp));
    resp.struct_size = sizeof(resp);
    resp.request_id = req->request_id;
    resp.status_code = status;
    resp.body_len = used;
    resp.body_va = (uint64_t)(uintptr_t)g_resp_buf;
    pxu_strcopy(resp.content_type, sizeof(resp.content_type), "application/json");
    (void)pxu_http_respond(&resp);
}

int pixel_user_main(void) {
    load_motd();
    const char *hello = "motd EL0 service ready";
    (void)pxu_log(hello, (uint32_t)pxu_strlen(hello));
    (void)pxu_ipc_send(g_motd, (uint32_t)pxu_strlen(g_motd));
    const char *prefix = "/api/v1/ext/motd";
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
