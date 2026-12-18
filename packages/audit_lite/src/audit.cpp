/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <pixel_module_abi.h>
#include <stdio.h>
#include <string.h>

namespace {

static const PixelHostApi *g_api = nullptr;

static int run_audit(bool &has_keys, bool &has_shadow, bool &has_pub, unsigned &mod_count, char key_hash[17]) {
    PixelHostStat st{};
    has_keys = g_api->vfs_stat("/boot/authorized_keys", &st) && st.size > 0;
    has_shadow = g_api->vfs_stat("/etc/shadow", &st) && st.size > 0;
    has_pub = g_api->vfs_stat("/boot/update.pub", &st) && st.size > 0;
    PixelHostDirEntry ents[16]{};
    int n = g_api->vfs_list("/opt/modules", 0, ents, 16, nullptr);
    mod_count = n > 0 ? (unsigned)n : 0u;
    if (key_hash) {
        strcpy(key_hash, "none");
        uint8_t buf[512]{}; bool ok = false;
        int rd = g_api->vfs_read("/boot/authorized_keys", 0, buf, sizeof(buf), &ok);
        if (ok && rd > 0 && g_api->work_wait) {
            struct HashJob { const uint8_t *d; unsigned len; uint8_t out[32]; };
            HashJob job{buf, (unsigned)rd, {}};
            auto fn = [](void *p) {
                auto *j = static_cast<HashJob *>(p);
                g_api->sha256(j->d, j->len, j->out);
            };
            g_api->work_wait(fn, &job, 2);
            static const char hx[] = "0123456789abcdef";
            for (int i = 0; i < 8; ++i) {
                key_hash[i * 2] = hx[job.out[i] >> 4];
                key_hash[i * 2 + 1] = hx[job.out[i] & 0xf];
            }
            key_hash[16] = 0;
        }
    }
    int score = (has_keys ? 40 : 0) + (has_shadow ? 30 : 0) + (has_pub ? 30 : 0);
    return score;
}

static int cmd_audit(void *, const char *, char *out, unsigned cap) {
    bool k = false, s = false, p = false;
    unsigned mc = 0; char kh[17]{};
    int score = run_audit(k, s, p, mc, kh);
    snprintf(out, cap,
             "audit: score=%d/100 ssh_keys=%s (%s) shadow=%s update_pubkey=%s opt_modules=%u",
             score, k ? "ok" : "missing", kh, s ? "ok" : "missing", p ? "ok" : "missing", mc);
    return 0;
}

static int http_audit(void *, const char *method, const char *subpath, const char *, const char *, unsigned,
                      char *out, unsigned *out_len, const char **content_type) {
    bool k = false, s = false, p = false;
    unsigned mc = 0; char kh[17]{};
    int score = run_audit(k, s, p, mc, kh);
    *content_type = "application/json";
    if (subpath && strcmp(subpath, "/ui") == 0) {
        if (method && strcmp(method, "POST") == 0) {
            int n = snprintf(out, *out_len, "{\"apiVersion\":1,\"ok\":true,\"result\":\"Audit score %d/100\"}", score);
            *out_len = n > 0 ? (unsigned)n : 0u;
            return 200;
        }
        int n = snprintf(out, *out_len,
            "{\"apiVersion\":1,\"id\":\"audit_lite\",\"title\":\"Security Audit\",\"category\":\"security\","
            "\"subtitle\":\"VFS, SSH key & OTA verification audit\","
            "\"tabs\":[{\"id\":\"overview\",\"label\":\"Overview\","
            "\"actions\":[{\"id\":\"run\",\"label\":\"Run Audit\",\"style\":\"pri\"}],"
            "\"stats\":["
            "{\"label\":\"Security Score\",\"value\":\"%d/100\",\"tone\":\"%s\"},"
            "{\"label\":\"SSH Keys\",\"value\":\"%s\",\"detail\":\"SHA %s\",\"tone\":\"%s\"},"
            "{\"label\":\"Shadow Auth\",\"value\":\"%s\",\"tone\":\"%s\"},"
            "{\"label\":\"OTA Pubkey\",\"value\":\"%s\",\"detail\":\"Modules: %u\"}"
            "],\"fields\":[]}]}",
            score, score >= 70 ? "ok" : "warn",
            k ? "Present" : "Missing", kh, k ? "ok" : "err",
            s ? "Present" : "Missing", s ? "ok" : "warn",
            p ? "Pinned" : "Unsigned OK", mc);
        *out_len = n > 0 ? (unsigned)n : 0u;
        return 200;
    }
    int n = snprintf(out, *out_len,
             "{\"apiVersion\":1,\"score\":%d,\"sshKeys\":%s,\"shadow\":%s,\"updatePubkey\":%s,\"optModules\":%u}",
             score, k ? "true" : "false", s ? "true" : "false", p ? "true" : "false", mc);
    *out_len = n > 0 ? (unsigned)n : 0u;
    return 200;
}

static int widget_audit(void *, char *out_json, unsigned cap) {
    bool k = false, s = false, p = false;
    unsigned mc = 0;
    int score = run_audit(k, s, p, mc, nullptr);
    snprintf(out_json, cap, "{\"score\":%d,\"sshKeys\":%s,\"updatePubkey\":%s}",
             score, k ? "true" : "false", p ? "true" : "false");
    return 0;
}

static const PixelModuleDesc kDesc = {
    PIXEL_MODULE_ABI_VERSION, "audit_lite", "1.0.0", "security",
    "Lightweight VFS, SSH key & module security auditor", ""
};

} // namespace

extern "C" {
__attribute__((visibility("default")))
const PixelModuleDesc *pixel_module_describe(void) { return &kDesc; }

__attribute__((visibility("default")))
int pixel_module_init(const PixelHostApi *api, PixelModuleHandle mod, const char *) {
    g_api = api;
    api->register_command(mod, "audit", "Run security audit of SSH keys, shadow & OTA pubkey", cmd_audit, nullptr);
    api->register_http_route(mod, "/api/v1/ext/audit", http_audit, nullptr);
    api->register_widget(mod, "audit_lite", "Security Audit", widget_audit, nullptr);
    api->log("INFO", "audit_lite", "audit_lite C++ module initialized");
    return 0;
}

__attribute__((visibility("default")))
void pixel_module_deinit(PixelModuleHandle) {}
}
