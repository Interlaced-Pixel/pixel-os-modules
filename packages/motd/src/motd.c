/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <pixel_module_abi.h>
#include <stdio.h>
#include <string.h>

static const PixelHostApi *g_api = NULL;
static char g_mod_dir[96];

static int hex_value(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static void json_escape(const char *src, char *dst, unsigned cap) {
    unsigned n = 0;
    if (!cap) return;
    while (*src && n + 1 < cap) {
        unsigned char c = (unsigned char)*src++;
        if (c == '"' || c == '\\') {
            if (n + 2 >= cap) break;
            dst[n++] = '\\'; dst[n++] = (char)c;
        } else if (c < 0x20) {
            if (n + 6 >= cap) break;
            static const char hex[] = "0123456789abcdef";
            dst[n++] = '\\'; dst[n++] = 'u'; dst[n++] = '0'; dst[n++] = '0';
            dst[n++] = hex[c >> 4]; dst[n++] = hex[c & 15];
        } else {
            dst[n++] = (char)c;
        }
    }
    dst[n] = 0;
}

static unsigned json_result_length(int n, unsigned cap) {
    return n <= 0 ? 0u : ((unsigned)n < cap ? (unsigned)n : cap ? cap - 1u : 0u);
}

static void read_banner(char *out, unsigned cap) {
    char path[128];
    snprintf(path, sizeof(path), "%s/config.conf", g_mod_dir);
    uint8_t buf[256];
    memset(buf, 0, sizeof(buf));
    bool ok = false;
    int n = g_api->vfs_read(path, 0, buf, sizeof(buf) - 1, &ok);
    if (ok && n > 0) {
        buf[n] = 0;
        const char *p = strstr((const char *)buf, "banner=");
        if (p) {
            snprintf(out, cap, "%s", p + 7);
            char *nl = strchr(out, '\n');
            if (nl) *nl = 0;
            return;
        }
    }
    snprintf(out, cap, "Welcome to Pixel OS (%s)", g_api->hostname());
}

static int cmd_motd(void *user, const char *args, char *out, unsigned cap) {
    (void)user;
    while (*args == ' ') ++args;
    if (*args) {
        char path[128], cfg[256];
        snprintf(path, sizeof(path), "%s/config.conf", g_mod_dir);
        int n = snprintf(cfg, sizeof(cfg), "banner=%s\n", args);
        if (n > 0) g_api->vfs_write(path, 0, (const uint8_t *)cfg, (unsigned)n, true, false);
        snprintf(out, cap, "MOTD updated: %s", args);
        return 0;
    }
    read_banner(out, cap);
    return 0;
}

static int widget_motd(void *user, char *out_json, unsigned cap) {
    (void)user;
    char msg[160];
    read_banner(msg, sizeof(msg));
    snprintf(out_json, cap, "{\"banner\":\"%s\",\"host\":\"%s\"}", msg, g_api->hostname());
    return 0;
}

static const PixelModuleDesc kDesc = {
    PIXEL_MODULE_ABI_VERSION, "motd", "1.0.0", "system",
    "Dynamic Message-of-the-Day banner module", ""
};

const PixelModuleDesc *pixel_module_describe(void) { return &kDesc; }

static int http_motd(void *user, const char *method, const char *subpath, const char *query,
                     const char *body, unsigned body_len, char *out, unsigned *out_len, const char **content_type) {
    (void)user; (void)query; (void)body_len;
    *content_type = "application/json";
    if (subpath && strcmp(subpath, "/ui") == 0) {
        if (method && strcmp(method, "POST") == 0 && body) {
            const char *p = strstr(body, "banner=");
            if (p) {
                p += 7;
                char decoded[160];
                unsigned di = 0;
                bool valid = true;
                while (*p && *p != '&' && di + 1 < sizeof(decoded)) {
                    if (*p == '+') { decoded[di++] = ' '; ++p; }
                    else if (*p == '%' && p[1] && p[2]) {
                        int hi = hex_value(p[1]), lo = hex_value(p[2]);
                        if (hi < 0 || lo < 0 || ((hi << 4) | lo) < 0x20 || ((hi << 4) | lo) == 0x7f) {
                            valid = false;
                            break;
                        }
                        decoded[di++] = (char)((hi << 4) | lo);
                        p += 3;
                    } else {
                        unsigned char c = (unsigned char)*p++;
                        if (c < 0x20 || c == 0x7f) { valid = false; break; }
                        decoded[di++] = (char)c;
                    }
                }
                decoded[di] = 0;
                if (valid) {
                    char path[128], cfg[256];
                    snprintf(path, sizeof(path), "%s/config.conf", g_mod_dir);
                    int wn = snprintf(cfg, sizeof(cfg), "banner=%s\n", decoded);
                    if (wn > 0 && (unsigned)wn < sizeof(cfg))
                        g_api->vfs_write(path, 0, (const uint8_t *)cfg, (unsigned)wn, true, false);
                }
            }
            int n = snprintf(out, *out_len, "{\"apiVersion\":1,\"ok\":true,\"result\":\"MOTD banner saved\"}");
            *out_len = json_result_length(n, *out_len);
            return 200;
        }
        char msg[160];
        read_banner(msg, sizeof(msg));
        char escaped_msg[320], escaped_host[80];
        json_escape(msg, escaped_msg, sizeof(escaped_msg));
        json_escape(g_api->hostname(), escaped_host, sizeof(escaped_host));
        int n = snprintf(out, *out_len,
            "{\"apiVersion\":1,\"id\":\"motd\",\"title\":\"MOTD Banner\",\"category\":\"system\","
            "\"subtitle\":\"Dynamic Message-of-the-Day banner\","
            "\"tabs\":[{\"id\":\"overview\",\"label\":\"Overview\",\"actions\":[],"
            "\"stats\":["
            "{\"label\":\"Active Banner\",\"value\":\"%s\",\"tone\":\"ok\"},"
            "{\"label\":\"Hostname\",\"value\":\"%s\"}"
            "],\"fields\":[{\"key\":\"banner\",\"label\":\"Banner Text\",\"type\":\"text\",\"value\":\"%s\"}]}]}",
            escaped_msg, escaped_host, escaped_msg);
        *out_len = json_result_length(n, *out_len);
        return 200;
    }
    char msg[160];
    read_banner(msg, sizeof(msg));
    char escaped_msg[320], escaped_host[80];
    json_escape(msg, escaped_msg, sizeof(escaped_msg));
    json_escape(g_api->hostname(), escaped_host, sizeof(escaped_host));
    int n = snprintf(out, *out_len, "{\"apiVersion\":1,\"banner\":\"%s\",\"host\":\"%s\"}", escaped_msg, escaped_host);
    *out_len = json_result_length(n, *out_len);
    return 200;
}

int pixel_module_init(const PixelHostApi *api, PixelModuleHandle mod, const char *mod_dir) {
    g_api = api;
    snprintf(g_mod_dir, sizeof(g_mod_dir), "%s", mod_dir ? mod_dir : "/opt/modules/motd");
    api->register_command(mod, "motd", "Show or set Message-of-the-Day banner", cmd_motd, NULL);
    api->register_http_route(mod, "/api/v1/ext/motd", http_motd, NULL);
    api->register_widget(mod, "motd", "MOTD Banner", widget_motd, NULL);
    return 0;
}

void pixel_module_deinit(PixelModuleHandle mod) { (void)mod; }
