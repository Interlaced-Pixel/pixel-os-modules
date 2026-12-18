/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "user_runtime.h"

static char body[PIXEL_USER_HTTP_MAX_RESP];
static void respond(const struct PixelUserHttpRequest *req) {
    struct PixelUserSecurityAudit audit;
    pxu_memset(&audit, 0, sizeof(audit));
    const int audit_ready = pxu_security_audit_read(&audit) == 0;
    const int keys = (audit.present_flags & 1u) != 0;
    const int shadow = (audit.present_flags & 2u) != 0;
    const int pub = (audit.present_flags & 4u) != 0;
    unsigned score = (keys ? 40u : 0u) + (shadow ? 30u : 0u) + (pub ? 30u : 0u);
    uint32_t used = 0;
    pxu_append(body, sizeof(body), &used, audit_ready ? "{\"apiVersion\":1,\"isolated\":true,\"score\":" :
               "{\"apiVersion\":1,\"isolated\":true,\"error\":\"audit_unavailable\",\"score\":");
    pxu_append_u64(body, sizeof(body), &used, score);
    pxu_append(body, sizeof(body), &used, ",\"sshKeys\":"); pxu_append(body, sizeof(body), &used, keys ? "true" : "false");
    pxu_append(body, sizeof(body), &used, ",\"shadow\":"); pxu_append(body, sizeof(body), &used, shadow ? "true" : "false");
    pxu_append(body, sizeof(body), &used, ",\"updatePubkey\":"); pxu_append(body, sizeof(body), &used, pub ? "true" : "false");
    pxu_append(body, sizeof(body), &used, ",\"optModules\":"); pxu_append_u64(body, sizeof(body), &used, audit.module_count);
    pxu_append(body, sizeof(body), &used, "}");
    struct PixelUserHttpResponse r;
    pxu_memset(&r, 0, sizeof(r));
    r.struct_size = sizeof(r);
    r.request_id = req->request_id; r.status_code = audit_ready ? 200 : 503;
    r.body_len = used; r.body_va = (uint64_t)(uintptr_t)body;
    pxu_strcopy(r.content_type, sizeof(r.content_type), "application/json");
    (void)pxu_http_respond(&r);
}

int pixel_user_main(void) {
    static const char prefix[] = "/api/v1/ext/audit";
    if (pxu_http_register(prefix, sizeof(prefix) - 1) < 0) return 1;
    struct PixelUserHttpRequest req;
    for (;;) { if (pxu_http_poll(&req) == 0) respond(&req); pxu_yield(); }
}
