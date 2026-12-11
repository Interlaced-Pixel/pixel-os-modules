/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <pixel_module_abi.h>
#include <stdio.h>
#include <string.h>

static const PixelHostApi *g_api = NULL;
static char g_mod_dir[96];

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

int pixel_module_init(const PixelHostApi *api, PixelModuleHandle mod, const char *mod_dir) {
    g_api = api;
    snprintf(g_mod_dir, sizeof(g_mod_dir), "%s", mod_dir ? mod_dir : "/opt/modules/motd");
    api->register_command(mod, "motd", "Show or set Message-of-the-Day banner", cmd_motd, NULL);
    api->register_widget(mod, "motd", "MOTD Banner", widget_motd, NULL);
    return 0;
}

void pixel_module_deinit(PixelModuleHandle mod) { (void)mod; }
