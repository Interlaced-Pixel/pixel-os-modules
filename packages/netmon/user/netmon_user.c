/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "user_runtime.h"

static char body[PIXEL_USER_HTTP_MAX_RESP];
static void respond(const struct PixelUserHttpRequest *req) {
    struct PixelUserNetworkInfo n;
    pxu_memset(&n, 0, sizeof(n));
    const int network_ready = pxu_network_info_read(&n) == 0;
    uint32_t used = 0;
    pxu_append(body, sizeof(body), &used, "{\"apiVersion\":1,\"isolated\":true,\"iface\":\"");
    for (unsigned i = 0; i < sizeof(n.iface) && n.iface[i]; ++i) {
        const char *p = &n.iface[i];
        if ((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') ||
            (*p >= '0' && *p <= '9') || *p == '-' || *p == '_' || *p == '.') {
            char ch[2] = {*p, 0}; pxu_append(body, sizeof(body), &used, ch);
        }
    }
    pxu_append(body, sizeof(body), &used, n.running ? "\",\"up\":true,\"ip\":\"" : "\",\"up\":false,\"ip\":\"");
    pxu_append_u64(body, sizeof(body), &used, n.ip[0]); pxu_append(body, sizeof(body), &used, "."); pxu_append_u64(body, sizeof(body), &used, n.ip[1]);
    pxu_append(body, sizeof(body), &used, "."); pxu_append_u64(body, sizeof(body), &used, n.ip[2]); pxu_append(body, sizeof(body), &used, "."); pxu_append_u64(body, sizeof(body), &used, n.ip[3]);
    pxu_append(body, sizeof(body), &used, "\",\"gateway\":\"");
    pxu_append_u64(body, sizeof(body), &used, n.gateway[0]); pxu_append(body, sizeof(body), &used, "."); pxu_append_u64(body, sizeof(body), &used, n.gateway[1]);
    pxu_append(body, sizeof(body), &used, "."); pxu_append_u64(body, sizeof(body), &used, n.gateway[2]); pxu_append(body, sizeof(body), &used, "."); pxu_append_u64(body, sizeof(body), &used, n.gateway[3]);
    pxu_append(body, sizeof(body), &used, "\",\"dns\":\"");
    pxu_append_u64(body, sizeof(body), &used, n.dns[0]); pxu_append(body, sizeof(body), &used, "."); pxu_append_u64(body, sizeof(body), &used, n.dns[1]);
    pxu_append(body, sizeof(body), &used, "."); pxu_append_u64(body, sizeof(body), &used, n.dns[2]); pxu_append(body, sizeof(body), &used, "."); pxu_append_u64(body, sizeof(body), &used, n.dns[3]);
    pxu_append(body, sizeof(body), &used, "\",\"linkMbps\":"); pxu_append_u64(body, sizeof(body), &used, n.link_mbps);
    pxu_append(body, sizeof(body), &used, "}");
    struct PixelUserHttpResponse r;
    pxu_memset(&r, 0, sizeof(r));
    r.struct_size = sizeof(r);
    r.request_id = req->request_id; r.status_code = network_ready ? 200 : 503;
    r.body_len = used; r.body_va = (uint64_t)(uintptr_t)body;
    pxu_strcopy(r.content_type, sizeof(r.content_type), "application/json");
    (void)pxu_http_respond(&r);
}
int pixel_user_main(void) {
    static const char prefix[] = "/api/v1/ext/netmon";
    (void)pxu_http_register(prefix, sizeof(prefix) - 1);
    struct PixelUserHttpRequest req;
    for (;;) { if (pxu_http_poll(&req) == 0) respond(&req); pxu_yield(); }
}
