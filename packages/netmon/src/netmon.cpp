/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <pixel_module_abi.h>
#include <stdio.h>
#include <string.h>

namespace {

static const PixelHostApi *g_api = nullptr;

static int cmd_netmon(void *, const char *, char *out, unsigned cap) {
    PixelHostNetInfo ni{};
    if (!g_api->net_info(&ni)) {
        snprintf(out, cap, "netmon: network subsystem unavailable");
        return 0;
    }
    snprintf(out, cap,
             "netmon: iface=%s up=%s ip=%u.%u.%u.%u gw=%u.%u.%u.%u dns=%u.%u.%u.%u mac=%02x:%02x:%02x:%02x:%02x:%02x",
             ni.iface, ni.running ? "yes" : "no",
             ni.ip[0], ni.ip[1], ni.ip[2], ni.ip[3],
             ni.gateway[0], ni.gateway[1], ni.gateway[2], ni.gateway[3],
             ni.dns[0], ni.dns[1], ni.dns[2], ni.dns[3],
             ni.mac[0], ni.mac[1], ni.mac[2], ni.mac[3], ni.mac[4], ni.mac[5]);
    return 0;
}

static int http_netmon(void *, const char *method, const char *subpath, const char *, const char *, unsigned,
                       char *out, unsigned *out_len, const char **content_type) {
    PixelHostNetInfo ni{};
    PixelHostTelemetry t{};
    (void)g_api->net_info(&ni);
    (void)g_api->read_telemetry(&t);
    *content_type = "application/json";
    if (subpath && strcmp(subpath, "/ui") == 0) {
        if (method && strcmp(method, "POST") == 0) {
            int n = snprintf(out, *out_len, "{\"apiVersion\":1,\"ok\":true,\"result\":\"Network telemetry refreshed\"}");
            *out_len = n > 0 ? (unsigned)n : 0u;
            return 200;
        }
        int n = snprintf(out, *out_len,
            "{\"apiVersion\":1,\"id\":\"netmon\",\"title\":\"Network Monitor\",\"category\":\"network\","
            "\"subtitle\":\"Live interface, link & traffic telemetry\","
            "\"tabs\":[{\"id\":\"overview\",\"label\":\"Overview\","
            "\"actions\":[{\"id\":\"refresh\",\"label\":\"Refresh\",\"style\":\"pri\"}],"
            "\"stats\":["
            "{\"label\":\"Interface\",\"value\":\"%s\",\"detail\":\"%s\",\"tone\":\"%s\"},"
            "{\"label\":\"IPv4 Address\",\"value\":\"%u.%u.%u.%u\",\"detail\":\"GW %u.%u.%u.%u\"},"
            "{\"label\":\"Link Speed\",\"value\":\"%u Mbps\",\"detail\":\"DNS %u.%u.%u.%u\"},"
            "{\"label\":\"MAC Address\",\"value\":\"%02x:%02x:%02x:%02x:%02x:%02x\"},"
            "{\"label\":\"Traffic\",\"value\":\"RX %llu KB\",\"detail\":\"TX %llu KB\"}"
            "],\"fields\":[]}]}",
            ni.iface[0] ? ni.iface : "none", ni.running ? "Link Up" : "Link Down", ni.running ? "ok" : "warn",
            ni.ip[0], ni.ip[1], ni.ip[2], ni.ip[3],
            ni.gateway[0], ni.gateway[1], ni.gateway[2], ni.gateway[3],
            (unsigned)ni.link_mbps, ni.dns[0], ni.dns[1], ni.dns[2], ni.dns[3],
            ni.mac[0], ni.mac[1], ni.mac[2], ni.mac[3], ni.mac[4], ni.mac[5],
            (unsigned long long)(t.rx_bytes / 1024u), (unsigned long long)(t.tx_bytes / 1024u));
        *out_len = n > 0 ? (unsigned)n : 0u;
        return 200;
    }
    int n = snprintf(out, *out_len,
             "{\"apiVersion\":1,\"iface\":\"%s\",\"up\":%s,"
             "\"ip\":\"%u.%u.%u.%u\",\"gateway\":\"%u.%u.%u.%u\",\"dns\":\"%u.%u.%u.%u\",\"linkMbps\":%u}",
             ni.iface, ni.running ? "true" : "false",
             ni.ip[0], ni.ip[1], ni.ip[2], ni.ip[3],
             ni.gateway[0], ni.gateway[1], ni.gateway[2], ni.gateway[3],
             ni.dns[0], ni.dns[1], ni.dns[2], ni.dns[3], (unsigned)ni.link_mbps);
    *out_len = n > 0 ? (unsigned)n : 0u;
    return 200;
}

static int widget_netmon(void *, char *out_json, unsigned cap) {
    PixelHostNetInfo ni{};
    (void)g_api->net_info(&ni);
    snprintf(out_json, cap,
             "{\"iface\":\"%s\",\"up\":%s,\"ip\":\"%u.%u.%u.%u\"}",
             ni.iface, ni.running ? "true" : "false",
             ni.ip[0], ni.ip[1], ni.ip[2], ni.ip[3]);
    return 0;
}

static const PixelModuleDesc kDesc = {
    PIXEL_MODULE_ABI_VERSION, "netmon", "1.0.0", "network",
    "Live network interface, link & DNS monitor", ""
};

} // namespace

extern "C" {
__attribute__((visibility("default")))
const PixelModuleDesc *pixel_module_describe(void) { return &kDesc; }

__attribute__((visibility("default")))
int pixel_module_init(const PixelHostApi *api, PixelModuleHandle mod, const char *) {
    g_api = api;
    api->register_command(mod, "netmon", "Show live network interface & gateway info", cmd_netmon, nullptr);
    api->register_http_route(mod, "/api/v1/ext/netmon", http_netmon, nullptr);
    api->register_widget(mod, "netmon", "Network Monitor", widget_netmon, nullptr);
    api->log("INFO", "netmon", "netmon C++ module initialized");
    return 0;
}

__attribute__((visibility("default")))
void pixel_module_deinit(PixelModuleHandle) {}
}
