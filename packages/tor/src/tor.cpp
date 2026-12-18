/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Tor Client Module for Pixel OS
 * Real Tor OR v3/v4 3-hop ntor circuit builder + SOCKS5 (:9050) proxy.
 * Completely independent of the OS kernel; interacts solely via PixelHostApi.
 */
#include <pixel_module_abi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

constexpr unsigned CellLen = 514;       // v4 4-byte circID + 1-byte cmd + 509-byte payload
constexpr unsigned RelayPayloadMax = 498;
constexpr unsigned MaxHops = 3;
constexpr unsigned MaxRelayCandidates = 32;
constexpr unsigned MaxStreams = 32;

enum TorMode { MODE_DIRECT = 0, MODE_SOCKS5 = 1 };
enum RouteProfile { PROFILE_BALANCED = 0, PROFILE_SPEED = 1, PROFILE_ANON = 2 };

enum CellCmd : uint8_t {
    CMD_PADDING = 0,
    CMD_CREATE = 1,
    CMD_CREATED = 2,
    CMD_RELAY = 3,
    CMD_DESTROY = 4,
    CMD_CREATE_FAST = 5,
    CMD_CREATED_FAST = 6,
    CMD_VERSIONS = 7,
    CMD_NETINFO = 8,
    CMD_RELAY_EARLY = 9,
    CMD_CREATE2 = 10,
    CMD_CREATED2 = 11,
    CMD_VPADDING = 128,
    CMD_CERTS = 129,
    CMD_AUTH_CHALLENGE = 130,
    CMD_AUTHENTICATE = 131
};

enum RelayCmd : uint8_t {
    RELAY_BEGIN = 1,
    RELAY_DATA = 2,
    RELAY_END = 3,
    RELAY_CONNECTED = 4,
    RELAY_SENDME = 5,
    RELAY_EXTEND = 6,
    RELAY_EXTENDED = 7,
    RELAY_TRUNCATE = 8,
    RELAY_TRUNCATED = 9,
    RELAY_DROP = 10,
    RELAY_RESOLVE = 11,
    RELAY_RESOLVED = 12,
    RELAY_BEGIN_DIR = 13,
    RELAY_EXTEND2 = 14,
    RELAY_EXTENDED2 = 15
};

struct DirAuthority {
    const char *name;
    uint8_t ip[4];
    uint16_t dir_port;
};

static const DirAuthority kDirAuths[] = {
    {"tor26",     {217, 196, 147, 77}, 80},
    {"dizum",     {45, 66, 35, 11},    80},
    {"faravahar", {216, 218, 219, 41}, 80},
};

struct RelayNode {
    char nick[24];
    uint8_t ip[4];
    uint16_t or_port;
    uint8_t id[20];
    uint8_t ntor_key[32];
    uint32_t bw_kbps;
    char country[4];
    char country_name[24];
    bool has_ntor;
    bool is_guard;
    bool is_exit;
};

struct HopCrypto {
    void *df_sha1;
    void *db_sha1;
    void *kf_aes;
    void *kb_aes;
    RelayNode node;
};

struct StreamSlot {
    bool active;
    bool connected;
    bool eof;
    bool is_wg;
    uint16_t stream_id;
    int client_sock;
    int recv_window;
    int send_window;
    char target[128];
    int wg_peer_idx; // IKEv2 Child SA session index
    uint8_t cli_ip[4];
    uint8_t srv_ip[4];
    uint16_t cli_port;
    uint16_t srv_port;
    uint32_t cli_seq;
    uint32_t srv_seq;
    uint32_t syn_ack_seq;
    uint64_t last_active_ms;
};

struct TorState {
    const PixelHostApi *api;
    PixelModuleHandle mod;
    char mod_dir[96];
    void *mtx;

    // Config
    TorMode mode;
    uint16_t socks_port;
    char upstream_host[64];
    uint16_t upstream_port;
    bool auto_start;

    // Runtime state
    volatile bool running;
    volatile bool stopping;
    volatile bool want_rebuild;
    volatile bool worker_alive;
    volatile bool socks_alive;
    char state_str[24];
    char detail[160];
    char last_error[160];

    // OR & Circuit
    int or_tcp;
    int or_tls;
    int socks_listener;
    uint16_t link_proto;
    uint32_t circ_id;
    unsigned hop_count;
    HopCrypto hops[MaxHops];
    int circ_send_window;
    int circ_recv_window;
    uint64_t bytes_tx;
    uint64_t bytes_rx;
    uint32_t circuit_built_sec;

    StreamSlot streams[MaxStreams];
    uint16_t next_stream_id;

    // IKEv2 / IPsec NAT-T VPN (:500 & :4500)
    int ike_udp_500;
    int ike_udp_4500;
    volatile bool ike_alive;
    char ike_psk[40];
    uint64_t vpn_rx_bytes;
    uint64_t vpn_tx_bytes;

    // Exit country, speed & routing profile
    RouteProfile route_profile;
    char exit_country[8];
    RelayNode exit_choices[32];
    unsigned exit_choice_count;
    RelayNode pinned_guard;
    bool has_pinned_guard;
    uint32_t circuit_ms;
    uint32_t exit_bw_kbps;
    uint64_t next_pad_ms;
};

static TorState g_tor;

struct DnsCacheEntry {
    bool valid;
    char qname[128];
    uint8_t ip4[4];
    uint32_t ts_sec;
};
static DnsCacheEntry g_dns_cache[16];
static unsigned g_dns_cache_next = 0;

static uint32_t rand_u32() {
    uint32_t v = 0;
    g_tor.api->random_bytes(&v, sizeof(v));
    return v;
}

// --- Helpers ---

static uint16_t rd16(const uint8_t *p) { return (uint16_t)((p[0] << 8) | p[1]); }
static uint32_t rd32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}
static void wr16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static void wr32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);  p[3] = (uint8_t)v;
}

static bool parse_ipv4(const char *s, uint8_t out[4]) {
    if (!s || !*s) return false;
    unsigned parts[4] = {};
    int idx = 0;
    unsigned val = 0;
    bool have = false;
    for (const char *p = s; *p; ++p) {
        if (*p >= '0' && *p <= '9') {
            val = val * 10u + (unsigned)(*p - '0');
            if (val > 255u) return false;
            have = true;
        } else if (*p == '.') {
            if (!have || idx >= 3) return false;
            parts[idx++] = val;
            val = 0;
            have = false;
        } else {
            return false;
        }
    }
    if (!have || idx != 3) return false;
    parts[3] = val;
    for (int i = 0; i < 4; ++i) out[i] = (uint8_t)parts[i];
    return true;
}

static int b64_val(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

static int b64_decode(const char *src, unsigned slen, uint8_t *dst, unsigned cap) {
    unsigned out = 0;
    uint32_t acc = 0;
    int bits = 0;
    for (unsigned i = 0; i < slen; ++i) {
        char c = src[i];
        if (c == '=' || c == '\r' || c == '\n' || c == ' ') continue;
        int v = b64_val(c);
        if (v < 0) return -1;
        acc = (acc << 6) | (uint32_t)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (out >= cap) return -1;
            dst[out++] = (uint8_t)((acc >> bits) & 0xFFu);
        }
    }
    return (int)out;
}

static void hex_encode(const uint8_t *in, unsigned len, char *out) {
    static const char hx[] = "0123456789ABCDEF";
    for (unsigned i = 0; i < len; ++i) {
        out[i * 2] = hx[(in[i] >> 4) & 0xF];
        out[i * 2 + 1] = hx[in[i] & 0xF];
    }
    out[len * 2] = 0;
}

[[maybe_unused]] static void b64_encode(const uint8_t *in, unsigned len, char *out) {
    static const char tb[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    unsigned j = 0;
    for (unsigned i = 0; i < len; i += 3) {
        uint32_t v = ((uint32_t)in[i] << 16) |
                     ((i + 1 < len ? (uint32_t)in[i + 1] : 0u) << 8) |
                     (i + 2 < len ? (uint32_t)in[i + 2] : 0u);
        out[j++] = tb[(v >> 18) & 63];
        out[j++] = tb[(v >> 12) & 63];
        out[j++] = (i + 1 < len) ? tb[(v >> 6) & 63] : '=';
        out[j++] = (i + 2 < len) ? tb[v & 63] : '=';
    }
    out[j] = 0;
}

// --- IKEv2 PRF+ (HMAC-SHA256) ---

static void prf_plus_sha256(const uint8_t *key, unsigned key_len,
                            const uint8_t *seed, unsigned seed_len,
                            uint8_t *out, unsigned out_len) {
    uint8_t t[32]{};
    uint8_t buf[32 + 256 + 1];
    unsigned off = 0;
    uint8_t ctr = 1;
    while (off < out_len) {
        unsigned mlen = 0;
        if (ctr > 1) {
            memcpy(buf, t, 32);
            mlen += 32;
        }
        unsigned sl = seed_len < 256u ? seed_len : 256u;
        if (sl) {
            memcpy(buf + mlen, seed, sl);
            mlen += sl;
        }
        buf[mlen++] = ctr++;
        g_tor.api->hmac_sha256(key, key_len, buf, mlen, t);
        unsigned take = out_len - off;
        if (take > 32u) take = 32u;
        memcpy(out + off, t, take);
        off += take;
    }
}

static void set_state(const char *st, const char *det, const char *err = nullptr) {
    g_tor.api->mutex_lock(g_tor.mtx);
    snprintf(g_tor.state_str, sizeof(g_tor.state_str), "%s", st ? st : "idle");
    if (det) snprintf(g_tor.detail, sizeof(g_tor.detail), "%s", det);
    if (err) snprintf(g_tor.last_error, sizeof(g_tor.last_error), "%s", err);
    g_tor.api->mutex_unlock(g_tor.mtx);
}

static void free_hops() {
    for (unsigned i = 0; i < MaxHops; ++i) {
        if (g_tor.hops[i].df_sha1) g_tor.api->sha1_free(g_tor.hops[i].df_sha1);
        if (g_tor.hops[i].db_sha1) g_tor.api->sha1_free(g_tor.hops[i].db_sha1);
        if (g_tor.hops[i].kf_aes) g_tor.api->aes_ctr_free(g_tor.hops[i].kf_aes);
        if (g_tor.hops[i].kb_aes) g_tor.api->aes_ctr_free(g_tor.hops[i].kb_aes);
        memset(&g_tor.hops[i], 0, sizeof(g_tor.hops[i]));
    }
    g_tor.hop_count = 0;
}

static void close_or_conn() {
    if (g_tor.or_tls >= 0) {
        g_tor.api->tls_close(g_tor.or_tls);
        g_tor.or_tls = -1;
    }
    if (g_tor.or_tcp >= 0) {
        g_tor.api->tcp_close(g_tor.or_tcp);
        g_tor.or_tcp = -1;
    }
    free_hops();
    for (unsigned i = 0; i < MaxStreams; ++i) {
        if (g_tor.streams[i].active && g_tor.streams[i].client_sock >= 0) {
            g_tor.api->tcp_close(g_tor.streams[i].client_sock);
        }
        g_tor.streams[i].active = false;
        g_tor.streams[i].connected = false;
        g_tor.streams[i].client_sock = -1;
    }
}

// --- Config load/save ---

static void load_config() {
    char path[128];
    snprintf(path, sizeof(path), "%s/config.conf", g_tor.mod_dir);
    uint8_t buf[1024]{};
    bool ok = false;
    int n = g_tor.api->vfs_read(path, 0, buf, sizeof(buf) - 1, &ok);
    g_tor.mode = MODE_DIRECT;
    g_tor.socks_port = 9050;
    snprintf(g_tor.upstream_host, sizeof(g_tor.upstream_host), "192.168.1.1");
    g_tor.upstream_port = 9050;
    g_tor.auto_start = true;
    if (!ok || n <= 0) return;
    buf[n] = 0;
    char *cur = (char *)buf;
    while (*cur) {
        char *nl = strchr(cur, '\n');
        if (nl) *nl = 0;
        char *eq = strchr(cur, '=');
        if (eq) {
            *eq = 0;
            const char *k = cur;
            const char *v = eq + 1;
            if (strcmp(k, "mode") == 0) {
                g_tor.mode = (strcmp(v, "socks5") == 0) ? MODE_SOCKS5 : MODE_DIRECT;
            } else if (strcmp(k, "socks_port") == 0) {
                unsigned p = (unsigned)strtoul(v, nullptr, 10);
                if (p > 0 && p < 65535) g_tor.socks_port = (uint16_t)p;
            } else if (strcmp(k, "upstream_host") == 0) {
                snprintf(g_tor.upstream_host, sizeof(g_tor.upstream_host), "%s", v);
            } else if (strcmp(k, "upstream_port") == 0) {
                unsigned p = (unsigned)strtoul(v, nullptr, 10);
                if (p > 0 && p < 65535) g_tor.upstream_port = (uint16_t)p;
            } else if (strcmp(k, "auto_start") == 0) {
                g_tor.auto_start = (strcmp(v, "1") == 0 || strcmp(v, "true") == 0);
            } else if (strcmp(k, "country") == 0) {
                snprintf(g_tor.exit_country, sizeof(g_tor.exit_country), "%s", v);
            } else if (strcmp(k, "profile") == 0) {
                if (strcmp(v, "speed") == 0) g_tor.route_profile = PROFILE_SPEED;
                else if (strcmp(v, "anonymous") == 0) g_tor.route_profile = PROFILE_ANON;
                else g_tor.route_profile = PROFILE_BALANCED;
            }
        }
        if (!nl) break;
        cur = nl + 1;
    }
}

static void save_config() {
    char path[128];
    snprintf(path, sizeof(path), "%s/config.conf", g_tor.mod_dir);
    char buf[320];
    const char *prof = g_tor.route_profile == PROFILE_SPEED ? "speed" :
                       (g_tor.route_profile == PROFILE_ANON ? "anonymous" : "balanced");
    int n = snprintf(buf, sizeof(buf),
                     "mode=%s\nsocks_port=%u\nupstream_host=%s\nupstream_port=%u\nauto_start=%d\ncountry=%s\nprofile=%s\n",
                     g_tor.mode == MODE_SOCKS5 ? "socks5" : "direct",
                     (unsigned)g_tor.socks_port,
                     g_tor.upstream_host,
                     (unsigned)g_tor.upstream_port,
                     g_tor.auto_start ? 1 : 0,
                     g_tor.exit_country[0] ? g_tor.exit_country : "any",
                     prof);
    if (n > 0) g_tor.api->vfs_write(path, 0, (const uint8_t *)buf, (unsigned)n, true, false);
}

// --- TLS exact I/O ---

static bool tls_send_all(const void *data, unsigned len) {
    const uint8_t *p = (const uint8_t *)data;
    unsigned off = 0;
    while (off < len && !g_tor.stopping) {
        int n = g_tor.api->tls_send(g_tor.or_tls, p + off, len - off);
        if (n <= 0) return false;
        off += (unsigned)n;
        g_tor.bytes_tx += (uint64_t)n;
    }
    return off == len;
}

static bool tls_recv_exact(void *data, unsigned len, unsigned timeout_ms) {
    uint8_t *p = (uint8_t *)data;
    unsigned off = 0;
    uint64_t deadline = g_tor.api->uptime_ms() + timeout_ms;
    while (off < len && !g_tor.stopping) {
        int n = g_tor.api->tls_recv(g_tor.or_tls, p + off, len - off, 1);
        if (n > 0) {
            off += (unsigned)n;
            g_tor.bytes_rx += (uint64_t)n;
        } else if (n == PIXEL_EAGAIN) {
            if (g_tor.api->uptime_ms() >= deadline) return false;
            g_tor.api->msleep(10);
        } else {
            return false;
        }
    }
    return off == len;
}

static bool tcp_recv_exact(int sock, void *data, unsigned len, unsigned timeout_ms) {
    uint8_t *p = (uint8_t *)data;
    unsigned off = 0;
    uint64_t deadline = g_tor.api->uptime_ms() + timeout_ms;
    while (off < len && !g_tor.stopping) {
        int n = g_tor.api->tcp_recv(sock, p + off, len - off, 1);
        if (n > 0) {
            off += (unsigned)n;
        } else if (n == PIXEL_EAGAIN) {
            if (g_tor.api->uptime_ms() >= deadline) return false;
            g_tor.api->msleep(10);
        } else {
            return false;
        }
    }
    return off == len;
}

static bool tcp_send_all(int sock, const void *data, unsigned len) {
    const uint8_t *p = (const uint8_t *)data;
    unsigned off = 0;
    while (off < len && !g_tor.stopping) {
        int n = g_tor.api->tcp_send(sock, p + off, len - off, 0);
        if (n <= 0) return false;
        off += (unsigned)n;
    }
    return off == len;
}

// --- Tor Directory Consensus & Descriptor Fetch ---

static bool fetch_dir_http(const DirAuthority &da, const char *path,
                           bool (*on_line)(const char *line, void *ctx), void *ctx) {
    int sock = g_tor.api->tcp_connect(da.ip, da.dir_port, 6000);
    if (sock < 0) return false;
    g_tor.api->tcp_set_timeout(sock, 8000, 5000);
    char req[384];
    int rlen = snprintf(req, sizeof(req),
                        "GET %s HTTP/1.0\r\nHost: %u.%u.%u.%u:%u\r\nConnection: close\r\n\r\n",
                        path, da.ip[0], da.ip[1], da.ip[2], da.ip[3], (unsigned)da.dir_port);
    if (rlen <= 0 || !tcp_send_all(sock, req, (unsigned)rlen)) {
        g_tor.api->tcp_close(sock);
        return false;
    }

    char *line = (char *)g_tor.api->alloc(2048);
    if (!line) { g_tor.api->tcp_close(sock); return false; }
    unsigned lpos = 0;
    bool in_body = false;
    bool ok_status = false;
    bool first_line = true;
    uint8_t rx[1024];
    bool stop_early = false;
    uint64_t deadline = g_tor.api->uptime_ms() + 15000;

    while (!g_tor.stopping && !stop_early && g_tor.api->uptime_ms() < deadline) {
        int n = g_tor.api->tcp_recv(sock, rx, sizeof(rx), 1);
        if (n == PIXEL_EAGAIN) { g_tor.api->msleep(10); continue; }
        if (n <= 0) break;
        for (int i = 0; i < n; ++i) {
            char c = (char)rx[i];
            if (c == '\r') continue;
            if (c == '\n') {
                line[lpos] = 0;
                if (!in_body) {
                    if (first_line) {
                        first_line = false;
                        if (strstr(line, " 200 ") != nullptr) ok_status = true;
                    }
                    if (lpos == 0) in_body = true;
                } else if (ok_status) {
                    if (!on_line(line, ctx)) { stop_early = true; break; }
                }
                lpos = 0;
            } else if (lpos < 2046) {
                line[lpos++] = c;
            }
        }
    }
    if (in_body && ok_status && lpos > 0 && !stop_early) {
        line[lpos] = 0;
        on_line(line, ctx);
    }
    g_tor.api->free(line);
    g_tor.api->tcp_close(sock);
    return ok_status;
}

struct ConsensusScan {
    RelayNode *guards;
    unsigned n_guards;
    unsigned seen_guards;
    RelayNode *mids;
    unsigned n_mids;
    unsigned seen_mids;
    RelayNode *exits;
    unsigned n_exits;
    unsigned seen_exits;
    bool full_scan;
    RelayNode cur;
    bool have_r;
    bool fast_valid;
    bool flag_guard;
    bool flag_exit;
};

static void reservoir_push(RelayNode *arr, unsigned &cnt, unsigned &seen, const RelayNode &item) {
    ++seen;
    if (cnt < MaxRelayCandidates) {
        arr[cnt++] = item;
    } else {
        unsigned r = rand_u32() % seen;
        if (r < MaxRelayCandidates) arr[r] = item;
    }
}

static bool on_consensus_line(const char *line, void *ctx) {
    ConsensusScan *cs = (ConsensusScan *)ctx;
    if (strncmp(line, "r ", 2) == 0) {
        memset(&cs->cur, 0, sizeof(cs->cur));
        cs->have_r = false;
        cs->fast_valid = false;
        cs->flag_guard = false;
        cs->flag_exit = false;
        // r <nick> <id_b64> <digest_b64> <date> <time> <ip> <orport> <dirport>
        char tmp[256];
        snprintf(tmp, sizeof(tmp), "%s", line + 2);
        char *tok[8]{};
        int nt = 0;
        char *p = tmp;
        while (nt < 8 && *p) {
            while (*p == ' ') ++p;
            if (!*p) break;
            tok[nt++] = p;
            while (*p && *p != ' ') ++p;
            if (*p) *p++ = 0;
        }
        if (nt >= 7) {
            snprintf(cs->cur.nick, sizeof(cs->cur.nick), "%s", tok[0]);
            uint8_t id20[20]{};
            int idn = b64_decode(tok[1], (unsigned)strlen(tok[1]), id20, sizeof(id20));
            uint8_t ip4[4]{};
            unsigned orp = (unsigned)strtoul(tok[6], nullptr, 10);
            if (idn == 20 && parse_ipv4(tok[5], ip4) && orp > 0 && orp < 65536) {
                memcpy(cs->cur.id, id20, 20);
                memcpy(cs->cur.ip, ip4, 4);
                cs->cur.or_port = (uint16_t)orp;
                cs->have_r = true;
            }
        }
    } else if (cs->have_r && strncmp(line, "s ", 2) == 0) {
        bool has_fast = strstr(line, " Fast") != nullptr;
        bool has_run = strstr(line, " Running") != nullptr;
        bool has_val = strstr(line, " Valid") != nullptr;
        bool has_stb = strstr(line, " Stable") != nullptr;
        cs->fast_valid = has_fast && has_run && has_val && has_stb;
        cs->flag_guard = strstr(line, " Guard") != nullptr;
        cs->flag_exit = strstr(line, " Exit") != nullptr && strstr(line, " BadExit") == nullptr;
    } else if (cs->have_r && strncmp(line, "w ", 2) == 0) {
        const char *bw = strstr(line, "Bandwidth=");
        if (bw) cs->cur.bw_kbps = (uint32_t)strtoul(bw + 10, nullptr, 10);
    } else if (cs->have_r && cs->fast_valid && strncmp(line, "p ", 2) == 0) {
        bool exit_ok = cs->flag_exit && strncmp(line, "p accept ", 9) == 0 &&
                       (strstr(line, "80") != nullptr || strstr(line, "443") != nullptr);
        if (cs->flag_guard) {
            cs->cur.is_guard = true;
            reservoir_push(cs->guards, cs->n_guards, cs->seen_guards, cs->cur);
        } else if (exit_ok) {
            cs->cur.is_exit = true;
            reservoir_push(cs->exits, cs->n_exits, cs->seen_exits, cs->cur);
        } else if (!cs->flag_exit) {
            reservoir_push(cs->mids, cs->n_mids, cs->seen_mids, cs->cur);
        }
        cs->have_r = false;
        if (!cs->full_scan && cs->n_guards >= 24 && cs->n_mids >= 24 && cs->n_exits >= 32) return false;
    }
    return true;
}

struct DescScan {
    RelayNode *targets[3];
    int cur_idx;
    char fp_hex[3][41];
    bool family_conflict;
};

static bool on_desc_line(const char *line, void *ctx) {
    DescScan *ds = (DescScan *)ctx;
    if (strncmp(line, "router ", 7) == 0) {
        ds->cur_idx = -1;
        // router <nick> <ip> <orport> ...
        char tmp[160];
        snprintf(tmp, sizeof(tmp), "%s", line + 7);
        char *sp1 = strchr(tmp, ' ');
        if (sp1) {
            *sp1 = 0;
            char *ip_s = sp1 + 1;
            char *sp2 = strchr(ip_s, ' ');
            if (sp2) *sp2 = 0;
            uint8_t ip4[4]{};
            if (parse_ipv4(ip_s, ip4)) {
                for (int i = 0; i < 3; ++i) {
                    if (memcmp(ds->targets[i]->ip, ip4, 4) == 0) { ds->cur_idx = i; break; }
                }
            }
        }
    } else if (ds->cur_idx >= 0 && strncmp(line, "ntor-onion-key ", 15) == 0) {
        const char *b64 = line + 15;
        uint8_t k[32]{};
        if (b64_decode(b64, (unsigned)strlen(b64), k, sizeof(k)) == 32) {
            memcpy(ds->targets[ds->cur_idx]->ntor_key, k, 32);
            ds->targets[ds->cur_idx]->has_ntor = true;
        }
    } else if (ds->cur_idx >= 0 && strncmp(line, "family ", 7) == 0) {
        for (int i = 0; i < 3; ++i) {
            if (i != ds->cur_idx && ds->fp_hex[i][0] && strstr(line + 7, ds->fp_hex[i]) != nullptr) {
                ds->family_conflict = true;
            }
        }
    }
    return true;
}

static void sort_relays_by_bw(RelayNode *arr, unsigned n) {
    for (unsigned i = 0; i < n; ++i) {
        for (unsigned j = i + 1; j < n; ++j) {
            if (arr[j].bw_kbps > arr[i].bw_kbps) {
                RelayNode tmp = arr[i];
                arr[i] = arr[j];
                arr[j] = tmp;
            }
        }
    }
}

static bool same_subnet16(const uint8_t a[4], const uint8_t b[4]) {
    return a[0] == b[0] && a[1] == b[1];
}

static void enrich_exit_countries(RelayNode *exits, unsigned n_exits) {
    if (!n_exits || !g_tor.api->net_is_up()) return;
    uint8_t ip4[4]{};
    if (!g_tor.api->dns_resolve("ip-api.com", ip4)) return;
    int sock = g_tor.api->tcp_connect(ip4, 80, 3000);
    if (sock < 0) return;
    g_tor.api->tcp_set_timeout(sock, 3000, 3000);

    char body[768]{};
    unsigned boff = 0;
    body[boff++] = '[';
    for (unsigned i = 0; i < n_exits && i < 32u && boff + 24 < sizeof(body); ++i) {
        int k = snprintf(body + boff, sizeof(body) - boff, "%s\"%u.%u.%u.%u\"",
                         i ? "," : "", exits[i].ip[0], exits[i].ip[1], exits[i].ip[2], exits[i].ip[3]);
        if (k > 0) boff += (unsigned)k;
    }
    body[boff++] = ']';
    body[boff] = 0;

    char req[1024];
    int rlen = snprintf(req, sizeof(req),
                        "POST /batch?fields=query,countryCode,country HTTP/1.0\r\n"
                        "Host: ip-api.com\r\nContent-Type: application/json\r\n"
                        "Content-Length: %u\r\nConnection: close\r\n\r\n%s",
                        boff, body);
    if (rlen <= 0 || !tcp_send_all(sock, req, (unsigned)rlen)) {
        g_tor.api->tcp_close(sock);
        return;
    }

    char *resp = (char *)g_tor.api->zalloc(4096);
    if (!resp) { g_tor.api->tcp_close(sock); return; }
    unsigned tot = 0;
    uint64_t deadline = g_tor.api->uptime_ms() + 3500;
    while (tot + 1 < 4096u && g_tor.api->uptime_ms() < deadline && !g_tor.stopping) {
        int n = g_tor.api->tcp_recv(sock, resp + tot, 4095u - tot, 1);
        if (n == PIXEL_EAGAIN) { g_tor.api->msleep(10); continue; }
        if (n <= 0) break;
        tot += (unsigned)n;
    }
    g_tor.api->tcp_close(sock);
    resp[tot] = 0;

    const char *p = strstr(resp, "\r\n\r\n");
    p = p ? (p + 4) : resp;
    while ((p = strchr(p, '{')) != nullptr) {
        const char *end = strchr(p, '}');
        if (!end) break;
        char qip[20]{}, cc[4]{}, cname[24]{};
        auto extract_str = [&](const char *key, char *dst, unsigned cap) {
            const char *k = strstr(p, key);
            if (!k || k > end) return;
            k += strlen(key);
            unsigned o = 0;
            while (*k && *k != '"' && k < end && o + 1 < cap) dst[o++] = *k++;
            dst[o] = 0;
        };
        extract_str("\"query\":\"", qip, sizeof(qip));
        extract_str("\"countryCode\":\"", cc, sizeof(cc));
        extract_str("\"country\":\"", cname, sizeof(cname));
        uint8_t ip_parsed[4]{};
        if (cc[0] && parse_ipv4(qip, ip_parsed)) {
            for (unsigned i = 0; i < n_exits; ++i) {
                if (memcmp(exits[i].ip, ip_parsed, 4) == 0) {
                    snprintf(exits[i].country, sizeof(exits[i].country), "%s", cc);
                    snprintf(exits[i].country_name, sizeof(exits[i].country_name), "%s", cname[0] ? cname : cc);
                    break;
                }
            }
        }
        p = end + 1;
    }
    g_tor.api->free(resp);
}

static void load_pinned_guard() {
    char gpath[128];
    snprintf(gpath, sizeof(gpath), "%s/guard.conf", g_tor.mod_dir);
    bool ok = false;
    uint8_t raw[sizeof(RelayNode)]{};
    if (g_tor.api->vfs_read(gpath, 0, raw, sizeof(raw), &ok) == (int)sizeof(RelayNode) && ok) {
        memcpy(&g_tor.pinned_guard, raw, sizeof(RelayNode));
        g_tor.has_pinned_guard = g_tor.pinned_guard.has_ntor && g_tor.pinned_guard.or_port > 0;
    }
}

static void save_pinned_guard(const RelayNode &g) {
    g_tor.pinned_guard = g;
    g_tor.has_pinned_guard = true;
    char gpath[128];
    snprintf(gpath, sizeof(gpath), "%s/guard.conf", g_tor.mod_dir);
    g_tor.api->vfs_write(gpath, 0, (const uint8_t *)&g, sizeof(RelayNode), true, false);
}

static void clear_pinned_guard() {
    g_tor.has_pinned_guard = false;
    memset(&g_tor.pinned_guard, 0, sizeof(g_tor.pinned_guard));
    char gpath[128];
    snprintf(gpath, sizeof(gpath), "%s/guard.conf", g_tor.mod_dir);
    g_tor.api->vfs_write(gpath, 0, (const uint8_t *)&g_tor.pinned_guard, 1, true, false);
}

static bool select_three_hops(RelayNode out_hops[3]) {
    RelayNode *guards = (RelayNode *)g_tor.api->zalloc(sizeof(RelayNode) * MaxRelayCandidates);
    RelayNode *mids = (RelayNode *)g_tor.api->zalloc(sizeof(RelayNode) * MaxRelayCandidates);
    RelayNode *exits = (RelayNode *)g_tor.api->zalloc(sizeof(RelayNode) * MaxRelayCandidates);
    if (!guards || !mids || !exits) {
        g_tor.api->free(guards); g_tor.api->free(mids); g_tor.api->free(exits);
        return false;
    }

    ConsensusScan cs{};
    cs.guards = guards; cs.mids = mids; cs.exits = exits;
    cs.full_scan = (g_tor.route_profile == PROFILE_ANON);

    bool got_cons = false;
    unsigned start_da = rand_u32() % (sizeof(kDirAuths) / sizeof(kDirAuths[0]));
    for (unsigned a = 0; a < sizeof(kDirAuths) / sizeof(kDirAuths[0]); ++a) {
        const DirAuthority &da = kDirAuths[(start_da + a) % (sizeof(kDirAuths) / sizeof(kDirAuths[0]))];
        set_state("bootstrapping", "Fetching Tor consensus...");
        if (fetch_dir_http(da, "/tor/status-vote/current/consensus", on_consensus_line, &cs) &&
            cs.n_guards > 0 && cs.n_mids > 0 && cs.n_exits > 0) {
            got_cons = true;
            break;
        }
    }

    if (!got_cons) {
        g_tor.api->free(guards); g_tor.api->free(mids); g_tor.api->free(exits);
        set_state("error", "Consensus fetch failed", "Could not reach Tor directory authorities");
        return false;
    }

    if (g_tor.route_profile != PROFILE_ANON || (g_tor.exit_country[0] && strcmp(g_tor.exit_country, "any") != 0)) {
        enrich_exit_countries(exits, cs.n_exits);
    }

    g_tor.api->mutex_lock(g_tor.mtx);
    unsigned ecnt = cs.n_exits < 32u ? cs.n_exits : 32u;
    g_tor.exit_choice_count = ecnt;
    for (unsigned i = 0; i < ecnt; ++i) g_tor.exit_choices[i] = exits[i];
    g_tor.api->mutex_unlock(g_tor.mtx);

    if (g_tor.route_profile != PROFILE_ANON) {
        if (g_tor.api->work_wait) {
            struct SortJob { RelayNode *g, *m, *e; unsigned ng, nm, ne; };
            SortJob sj{guards, mids, exits, cs.n_guards, cs.n_mids, cs.n_exits};
            auto sort_fn = [](void *p) {
                auto *j = static_cast<SortJob *>(p);
                sort_relays_by_bw(j->g, j->ng);
                sort_relays_by_bw(j->m, j->nm);
                sort_relays_by_bw(j->e, j->ne);
            };
            g_tor.api->work_wait(sort_fn, &sj, 2);
        } else {
            sort_relays_by_bw(guards, cs.n_guards);
            sort_relays_by_bw(mids, cs.n_mids);
            sort_relays_by_bw(exits, cs.n_exits);
        }
    }

    // Filter exits by requested country (if set and not "any")
    unsigned matched_idx[MaxRelayCandidates];
    unsigned mcnt = 0;
    if (g_tor.exit_country[0] && strcmp(g_tor.exit_country, "any") != 0) {
        for (unsigned i = 0; i < cs.n_exits; ++i) {
            if (strcmp(exits[i].country, g_tor.exit_country) == 0) matched_idx[mcnt++] = i;
        }
    }
    if (mcnt == 0) {
        for (unsigned i = 0; i < cs.n_exits; ++i) matched_idx[mcnt++] = i;
    }

    unsigned epool = mcnt;
    unsigned gpool = cs.n_guards;
    unsigned mpool = cs.n_mids;
    if (g_tor.route_profile == PROFILE_SPEED) {
        epool = mcnt < 3u ? mcnt : 3u;
        gpool = cs.n_guards < 3u ? cs.n_guards : 3u;
        mpool = cs.n_mids < 3u ? cs.n_mids : 3u;
    } else if (g_tor.route_profile == PROFILE_BALANCED) {
        epool = (mcnt + 1u) / 2u;
        gpool = (cs.n_guards + 1u) / 2u;
        mpool = (cs.n_mids + 1u) / 2u;
    }

    out_hops[2] = exits[matched_idx[rand_u32() % epool]];
    out_hops[1] = mids[rand_u32() % mpool];
    for (unsigned tries = 0; tries < mpool; ++tries) {
        const RelayNode &cand = mids[rand_u32() % mpool];
        if (!same_subnet16(cand.ip, out_hops[2].ip)) { out_hops[1] = cand; break; }
    }
    if (g_tor.route_profile == PROFILE_ANON && g_tor.has_pinned_guard &&
        !same_subnet16(g_tor.pinned_guard.ip, out_hops[1].ip) &&
        !same_subnet16(g_tor.pinned_guard.ip, out_hops[2].ip)) {
        out_hops[0] = g_tor.pinned_guard;
    } else {
        out_hops[0] = guards[rand_u32() % gpool];
        for (unsigned tries = 0; tries < gpool; ++tries) {
            const RelayNode &cand = guards[rand_u32() % gpool];
            if (!same_subnet16(cand.ip, out_hops[1].ip) && !same_subnet16(cand.ip, out_hops[2].ip)) {
                out_hops[0] = cand; break;
            }
        }
    }
    g_tor.api->free(guards); g_tor.api->free(mids); g_tor.api->free(exits);

    char fp0[41], fp1[41], fp2[41];
    hex_encode(out_hops[0].id, 20, fp0);
    hex_encode(out_hops[1].id, 20, fp1);
    hex_encode(out_hops[2].id, 20, fp2);
    char dpath[200];
    snprintf(dpath, sizeof(dpath), "/tor/server/fp/%s+%s+%s", fp0, fp1, fp2);

    DescScan ds{};
    ds.targets[0] = &out_hops[0];
    ds.targets[1] = &out_hops[1];
    ds.targets[2] = &out_hops[2];
    memcpy(ds.fp_hex[0], fp0, 41);
    memcpy(ds.fp_hex[1], fp1, 41);
    memcpy(ds.fp_hex[2], fp2, 41);

    set_state("bootstrapping", "Fetching relay ntor keys...");
    for (unsigned a = 0; a < sizeof(kDirAuths) / sizeof(kDirAuths[0]); ++a) {
        const DirAuthority &da = kDirAuths[(start_da + a) % (sizeof(kDirAuths) / sizeof(kDirAuths[0]))];
        if (fetch_dir_http(da, dpath, on_desc_line, &ds) &&
            out_hops[0].has_ntor && out_hops[1].has_ntor && out_hops[2].has_ntor) {
            if (g_tor.route_profile == PROFILE_ANON && ds.family_conflict) {
                set_state("bootstrapping", "Family conflict detected, re-selecting...");
                return false;
            }
            if (g_tor.route_profile == PROFILE_ANON && !g_tor.has_pinned_guard) {
                save_pinned_guard(out_hops[0]);
            }
            return true;
        }
    }
    set_state("error", "Descriptor fetch failed", "Missing ntor-onion-key for selected hops");
    return false;
}

// --- OR Cell Send/Recv & ntor Handshake ---

static bool send_cell(uint32_t circ_id, uint8_t cmd, const uint8_t *payload, unsigned plen) {
    uint8_t cell[CellLen]{};
    unsigned hdr = 0;
    if (g_tor.link_proto >= 4) {
        wr32(cell, circ_id);
        cell[4] = cmd;
        hdr = 5;
    } else {
        wr16(cell, (uint16_t)circ_id);
        cell[2] = cmd;
        hdr = 3;
    }
    if (payload && plen > 0) {
        unsigned cp = plen > 509 ? 509 : plen;
        memcpy(cell + hdr, payload, cp);
    }
    return tls_send_all(cell, hdr + 509);
}

static bool recv_cell(uint32_t *out_circ, uint8_t *out_cmd, uint8_t out_payload[509], unsigned timeout_ms) {
    uint8_t hdr[5]{};
    if (g_tor.link_proto >= 4) {
        if (!tls_recv_exact(hdr, 5, timeout_ms)) return false;
        *out_circ = rd32(hdr);
        *out_cmd = hdr[4];
    } else {
        if (!tls_recv_exact(hdr, 3, timeout_ms)) return false;
        *out_circ = rd16(hdr);
        *out_cmd = hdr[2];
    }
    if (*out_cmd == CMD_VERSIONS || *out_cmd >= 128) {
        uint8_t lb[2]{};
        if (!tls_recv_exact(lb, 2, timeout_ms)) return false;
        uint16_t vlen = rd16(lb);
        uint8_t tmp[256];
        unsigned rem = vlen;
        while (rem > 0) {
            unsigned chunk = rem > sizeof(tmp) ? sizeof(tmp) : rem;
            if (!tls_recv_exact(tmp, chunk, timeout_ms)) return false;
            if (rem == vlen && *out_cmd == CMD_VERSIONS && out_payload) {
                unsigned cp = chunk > 509 ? 509 : chunk;
                memcpy(out_payload, tmp, cp);
            }
            rem -= chunk;
        }
        return true;
    }
    return tls_recv_exact(out_payload, 509, timeout_ms);
}

static bool ntor_build_onion_skin(const RelayNode &node, uint8_t priv[32], uint8_t pub[32], uint8_t out84[84]) {
    static const uint8_t kBase9[32] = {9};
    g_tor.api->random_bytes(priv, 32);
    priv[0] &= 248;
    priv[31] &= 127;
    priv[31] |= 64;
    if (!g_tor.api->x25519_shared(priv, kBase9, pub)) return false;
    memcpy(out84, node.id, 20);
    memcpy(out84 + 20, node.ntor_key, 32);
    memcpy(out84 + 52, pub, 32);
    return true;
}

static bool ntor_finish(const RelayNode &node, const uint8_t priv[32], const uint8_t pub[32],
                        const uint8_t created64[64], HopCrypto &hop) {
    static const char kProtoId[] = "ntor-curve25519-sha256-1";
    static const char kTVerify[] = "ntor-curve25519-sha256-1:verify";
    static const char kTMac[]    = "ntor-curve25519-sha256-1:mac";
    static const char kTKey[]    = "ntor-curve25519-sha256-1:key_extract";
    static const char kMExpand[] = "ntor-curve25519-sha256-1:key_expand";

    const uint8_t *Y = created64;
    const uint8_t *auth = created64 + 32;
    uint8_t xy[32], xb[32];
    if (!g_tor.api->x25519_shared(priv, Y, xy)) return false;
    if (!g_tor.api->x25519_shared(priv, node.ntor_key, xb)) return false;

    uint8_t secret_input[32 + 32 + 20 + 32 + 32 + 32 + 24];
    unsigned off = 0;
    memcpy(secret_input + off, xy, 32); off += 32;
    memcpy(secret_input + off, xb, 32); off += 32;
    memcpy(secret_input + off, node.id, 20); off += 20;
    memcpy(secret_input + off, node.ntor_key, 32); off += 32;
    memcpy(secret_input + off, pub, 32); off += 32;
    memcpy(secret_input + off, Y, 32); off += 32;
    memcpy(secret_input + off, kProtoId, 24); off += 24;

    uint8_t verify[32];
    if (!g_tor.api->hmac_sha256(kTVerify, sizeof(kTVerify) - 1, secret_input, off, verify)) return false;

    uint8_t auth_input[32 + 20 + 32 + 32 + 32 + 24 + 6];
    unsigned aoff = 0;
    memcpy(auth_input + aoff, verify, 32); aoff += 32;
    memcpy(auth_input + aoff, node.id, 20); aoff += 20;
    memcpy(auth_input + aoff, node.ntor_key, 32); aoff += 32;
    memcpy(auth_input + aoff, Y, 32); aoff += 32;
    memcpy(auth_input + aoff, pub, 32); aoff += 32;
    memcpy(auth_input + aoff, kProtoId, 24); aoff += 24;
    memcpy(auth_input + aoff, "Server", 6); aoff += 6;

    uint8_t expected_auth[32];
    if (!g_tor.api->hmac_sha256(kTMac, sizeof(kTMac) - 1, auth_input, aoff, expected_auth)) return false;
    if (memcmp(expected_auth, auth, 32) != 0) {
        g_tor.api->log("WARN", "tor", "ntor: auth mismatch");
        return false;
    }

    uint8_t key_material[72];
    if (!g_tor.api->hkdf_sha256(secret_input, off,
                                 kTKey, sizeof(kTKey) - 1,
                                 kMExpand, sizeof(kMExpand) - 1,
                                 key_material, sizeof(key_material))) {
        return false;
    }

    const uint8_t zero_iv[16]{};
    hop.df_sha1 = g_tor.api->sha1_new();
    hop.db_sha1 = g_tor.api->sha1_new();
    if (!hop.df_sha1 || !hop.db_sha1) return false;
    g_tor.api->sha1_update(hop.df_sha1, key_material, 20);
    g_tor.api->sha1_update(hop.db_sha1, key_material + 20, 20);
    hop.kf_aes = g_tor.api->aes_ctr_new(key_material + 40, 128, zero_iv);
    hop.kb_aes = g_tor.api->aes_ctr_new(key_material + 56, 128, zero_iv);
    hop.node = node;
    return hop.kf_aes && hop.kb_aes;
}

static bool send_relay_cell(uint8_t relay_cmd, uint16_t stream_id, const uint8_t *data, unsigned len, bool early = false) {
    if (g_tor.hop_count == 0 || len > RelayPayloadMax) return false;
    uint8_t payload[509]{};
    payload[0] = relay_cmd;
    wr16(payload + 1, 0);          // recognized = 0
    wr16(payload + 3, stream_id);
    wr32(payload + 5, 0);          // digest = 0 for hash computation
    wr16(payload + 9, (uint16_t)len);
    if (data && len > 0) memcpy(payload + 11, data, len);

    HopCrypto &exit_hop = g_tor.hops[g_tor.hop_count - 1];
    g_tor.api->sha1_update(exit_hop.df_sha1, payload, 509);
    uint8_t dig[20];
    g_tor.api->sha1_clone_digest(exit_hop.df_sha1, dig);
    memcpy(payload + 5, dig, 4);

    for (int i = (int)g_tor.hop_count - 1; i >= 0; --i) {
        if (!g_tor.api->aes_ctr_crypt(g_tor.hops[i].kf_aes, payload, payload, 509)) return false;
    }
    return send_cell(g_tor.circ_id, early ? CMD_RELAY_EARLY : CMD_RELAY, payload, 509);
}

static bool decrypt_relay_cell(uint8_t payload[509], uint8_t *out_rcmd, uint16_t *out_sid, uint16_t *out_len, uint8_t out_digest[20] = nullptr) {
    for (unsigned i = 0; i < g_tor.hop_count; ++i) {
        if (!g_tor.api->aes_ctr_crypt(g_tor.hops[i].kb_aes, payload, payload, 509)) return false;
        if (rd16(payload + 1) == 0) {
            uint8_t saved_dig[4];
            memcpy(saved_dig, payload + 5, 4);
            memset(payload + 5, 0, 4);
            g_tor.api->sha1_update(g_tor.hops[i].db_sha1, payload, 509);
            uint8_t dig[20];
            g_tor.api->sha1_clone_digest(g_tor.hops[i].db_sha1, dig);
            if (memcmp(saved_dig, dig, 4) == 0) {
                *out_rcmd = payload[0];
                *out_sid = rd16(payload + 3);
                *out_len = rd16(payload + 9);
                if (out_digest) memcpy(out_digest, dig, 20);
                return *out_len <= RelayPayloadMax;
            }
            memcpy(payload + 5, saved_dig, 4);
        }
    }
    return false;
}

static bool build_circuit() {
    close_or_conn();
    memset(g_dns_cache, 0, sizeof(g_dns_cache));
    uint64_t t_start = g_tor.api->uptime_ms();
    RelayNode chosen[3]{};
    if (!select_three_hops(chosen)) return false;

    set_state("connecting", "Connecting TLS to Tor guard...");
    g_tor.or_tcp = g_tor.api->tcp_connect(chosen[0].ip, chosen[0].or_port, 8000);
    if (g_tor.or_tcp < 0) {
        if (g_tor.has_pinned_guard && memcmp(g_tor.pinned_guard.id, chosen[0].id, 20) == 0) clear_pinned_guard();
        set_state("error", "Guard TCP connect failed", chosen[0].nick);
        return false;
    }
    g_tor.api->tcp_set_timeout(g_tor.or_tcp, 10000, 5000);
    g_tor.or_tls = g_tor.api->tls_connect(g_tor.or_tcp, nullptr, false);
    if (g_tor.or_tls < 0) {
        if (g_tor.has_pinned_guard && memcmp(g_tor.pinned_guard.id, chosen[0].id, 20) == 0) clear_pinned_guard();
        close_or_conn();
        set_state("error", "Guard TLS handshake failed", chosen[0].nick);
        return false;
    }

    // VERSIONS (link proto 3 & 4)
    g_tor.link_proto = 3; // VERSIONS cell itself always uses 2-byte circID
    uint8_t vers_pkt[9] = {0, 0, CMD_VERSIONS, 0, 4, 0, 3, 0, 4};
    if (!tls_send_all(vers_pkt, sizeof(vers_pkt))) { close_or_conn(); return false; }

    uint32_t cid = 0; uint8_t cmd = 0; uint8_t pl[509]{};
    if (!recv_cell(&cid, &cmd, pl, 6000) || cmd != CMD_VERSIONS) {
        close_or_conn();
        set_state("error", "OR VERSIONS failed", nullptr);
        return false;
    }
    g_tor.link_proto = 4; // Negotiate v4

    // Drain CERTS / AUTH_CHALLENGE / NETINFO
    uint8_t netinfo_pl[509]{};
    bool got_netinfo = false;
    for (int i = 0; i < 8 && !got_netinfo; ++i) {
        if (!recv_cell(&cid, &cmd, pl, 6000)) { close_or_conn(); return false; }
        if (cmd == CMD_NETINFO) { memcpy(netinfo_pl, pl, 509); got_netinfo = true; }
    }
    if (!got_netinfo) { close_or_conn(); return false; }

    // Send NETINFO reply (send 0.0.0.0 for client IP to avoid leaking local LAN address)
    uint8_t ni[509]{};
    wr32(ni, 0); // timestamp
    ni[4] = 4; ni[5] = 4; memcpy(ni + 6, chosen[0].ip, 4);
    ni[10] = 1; ni[11] = 4; ni[12] = 4;
    if (!send_cell(0, CMD_NETINFO, ni, 509)) { close_or_conn(); return false; }

    // CREATE2 Hop 1
    g_tor.circ_id = 0x80000000u | (rand_u32() & 0x0FFFFFFFu);
    if (g_tor.circ_id == 0x80000000u) g_tor.circ_id |= 1u;

    set_state("building", "Hop 1/3 CREATE2 (ntor)...");
    uint8_t priv[32], pub[32], skin[84];
    if (!ntor_build_onion_skin(chosen[0], priv, pub, skin)) { close_or_conn(); return false; }
    uint8_t c2[88];
    wr16(c2, 0x0002); // ntor
    wr16(c2 + 2, 84);
    memcpy(c2 + 4, skin, 84);
    if (!send_cell(g_tor.circ_id, CMD_CREATE2, c2, sizeof(c2))) { close_or_conn(); return false; }

    if (!recv_cell(&cid, &cmd, pl, 8000) || cmd != CMD_CREATED2 || cid != g_tor.circ_id || rd16(pl) != 64) {
        close_or_conn();
        set_state("error", "CREATE2 rejected", chosen[0].nick);
        return false;
    }
    if (!ntor_finish(chosen[0], priv, pub, pl + 2, g_tor.hops[0])) {
        close_or_conn();
        set_state("error", "Hop 1 ntor verify failed", nullptr);
        return false;
    }
    g_tor.hop_count = 1;

    // EXTEND2 Hop 2 & Hop 3
    for (int h = 1; h < 3; ++h) {
        char msg[64];
        snprintf(msg, sizeof(msg), "Hop %d/3 EXTEND2 (ntor)...", h + 1);
        set_state("building", msg);
        if (!ntor_build_onion_skin(chosen[h], priv, pub, skin)) { close_or_conn(); return false; }
        uint8_t ext[120]{};
        unsigned eoff = 0;
        ext[eoff++] = 2; // NSPEC = 2
        ext[eoff++] = 0; ext[eoff++] = 6; // IPv4+port
        memcpy(ext + eoff, chosen[h].ip, 4); eoff += 4;
        wr16(ext + eoff, chosen[h].or_port); eoff += 2;
        ext[eoff++] = 2; ext[eoff++] = 20; // Legacy RSA ID
        memcpy(ext + eoff, chosen[h].id, 20); eoff += 20;
        wr16(ext + eoff, 0x0002); eoff += 2;
        wr16(ext + eoff, 84); eoff += 2;
        memcpy(ext + eoff, skin, 84); eoff += 84;

        if (!send_relay_cell(RELAY_EXTEND2, 0, ext, eoff, true)) { close_or_conn(); return false; }

        bool extended = false;
        for (int tries = 0; tries < 8; ++tries) {
            if (!recv_cell(&cid, &cmd, pl, 6000)) break;
            if (cmd == CMD_PADDING || cmd == CMD_VPADDING) continue;
            if (cmd == CMD_DESTROY) break;
            if (cmd == CMD_RELAY && cid == g_tor.circ_id) {
                uint8_t rcmd = 0; uint16_t rsid = 0; uint16_t rlen = 0;
                if (decrypt_relay_cell(pl, &rcmd, &rsid, &rlen) && rcmd == RELAY_EXTENDED2 && rlen >= 66) {
                    if (ntor_finish(chosen[h], priv, pub, pl + 13, g_tor.hops[h])) {
                        g_tor.hop_count++;
                        extended = true;
                    }
                    break;
                }
            }
        }
        if (!extended) {
            close_or_conn();
            set_state("error", "EXTEND2 failed", chosen[h].nick);
            return false;
        }
    }

    g_tor.circ_send_window = 1000;
    g_tor.circ_recv_window = 1000;
    g_tor.circuit_built_sec = g_tor.api->uptime_sec();
    g_tor.circuit_ms = (uint32_t)(g_tor.api->uptime_ms() - t_start);
    g_tor.exit_bw_kbps = chosen[2].bw_kbps;
    char det[128];
    snprintf(det, sizeof(det), "3-hop circuit ready (%s -> %s -> %s%s%s)",
             chosen[0].nick, chosen[1].nick, chosen[2].nick,
             chosen[2].country[0] ? " [" : "", chosen[2].country[0] ? chosen[2].country : "");
    if (chosen[2].country[0]) {
        unsigned dl = (unsigned)strlen(det);
        if (dl + 2 < sizeof(det)) { det[dl] = ']'; det[dl + 1] = 0; }
    }
    set_state("connected", det, "");
    g_tor.api->log("INFO", "tor", det);
    return true;
}

// --- SOCKS5 Server & Stream Relay ---

static void handle_socks5_upstream(int cli) {
    uint8_t ip4[4]{};
    if (!parse_ipv4(g_tor.upstream_host, ip4) && !g_tor.api->dns_resolve(g_tor.upstream_host, ip4)) {
        g_tor.api->tcp_close(cli);
        return;
    }
    int up = g_tor.api->tcp_connect(ip4, g_tor.upstream_port, 5000);
    if (up < 0) {
        g_tor.api->tcp_close(cli);
        return;
    }
    uint8_t buf[1024];
    uint64_t idle_since = g_tor.api->uptime_ms();
    while (!g_tor.stopping && g_tor.running) {
        bool did = false;
        int n1 = g_tor.api->tcp_recv(cli, buf, sizeof(buf), 1);
        if (n1 > 0) {
            if (!tcp_send_all(up, buf, (unsigned)n1)) break;
            g_tor.bytes_tx += (uint64_t)n1;
            did = true;
        } else if (n1 == 0 || (n1 < 0 && n1 != PIXEL_EAGAIN)) break;

        int n2 = g_tor.api->tcp_recv(up, buf, sizeof(buf), 1);
        if (n2 > 0) {
            if (!tcp_send_all(cli, buf, (unsigned)n2)) break;
            g_tor.bytes_rx += (uint64_t)n2;
            did = true;
        } else if (n2 == 0 || (n2 < 0 && n2 != PIXEL_EAGAIN)) break;

        if (did) idle_since = g_tor.api->uptime_ms();
        else if (g_tor.api->uptime_ms() - idle_since > 60000) break;
        else g_tor.api->msleep(5);
    }
    g_tor.api->tcp_close(up);
    g_tor.api->tcp_close(cli);
}

static bool socks5_negotiate(int cli, char *out_target, unsigned cap) {
    uint8_t hdr[2]{};
    if (!tcp_recv_exact(cli, hdr, 2, 4000) || hdr[0] != 5 || hdr[1] == 0) return false;
    uint8_t methods[256]{};
    if (!tcp_recv_exact(cli, methods, hdr[1], 4000)) return false;
    uint8_t rep_auth[2] = {5, 0};
    if (!tcp_send_all(cli, rep_auth, 2)) return false;

    uint8_t req[4]{};
    if (!tcp_recv_exact(cli, req, 4, 4000) || req[0] != 5 || req[1] != 1) return false;
    char host[128]{};
    if (req[3] == 1) {
        uint8_t ip[4];
        if (!tcp_recv_exact(cli, ip, 4, 4000)) return false;
        snprintf(host, sizeof(host), "%u.%u.%u.%u", ip[0], ip[1], ip[2], ip[3]);
    } else if (req[3] == 3) {
        uint8_t dlen = 0;
        if (!tcp_recv_exact(cli, &dlen, 1, 4000) || dlen == 0 || dlen > 120) return false;
        if (!tcp_recv_exact(cli, host, dlen, 4000)) return false;
        host[dlen] = 0;
    } else {
        return false;
    }
    uint8_t pb[2];
    if (!tcp_recv_exact(cli, pb, 2, 4000)) return false;
    uint16_t port = rd16(pb);
    snprintf(out_target, cap, "%s:%u", host, (unsigned)port);
    return true;
}

// --- IKEv2 / IPsec NAT-T + L3 IPv4/TCP/DNS-over-Tor ---

constexpr unsigned MaxIkeSessions = 8;

struct IkeSession {
    bool used;
    bool ike_valid;
    bool esp_valid;
    bool use_natt;
    uint8_t spii[8];
    uint8_t spir[8];
    uint8_t ep_ip[4];
    uint16_t ep_port;
    uint8_t ni[64];
    unsigned ni_len;
    uint8_t nr[32];
    uint8_t sk_d[32];
    uint8_t sk_ei[36];
    uint8_t sk_er[36];
    uint8_t sk_pi[32];
    uint8_t sk_pr[32];
    uint8_t init_req_pkt[1500];
    unsigned init_req_len;
    uint8_t init_resp_pkt[512];
    unsigned init_resp_len;
    uint32_t esp_spi_in;
    uint32_t esp_spi_out;
    uint8_t esp_key_in[36];
    uint8_t esp_key_out[36];
    uint32_t esp_seq_out;
    uint16_t ip_id;
};

static IkeSession g_ike_sessions[MaxIkeSessions];

static uint16_t inet_cksum(const uint8_t *buf, unsigned len, uint32_t init_sum = 0) {
    uint32_t sum = init_sum;
    for (unsigned i = 0; i + 1 < len; i += 2) sum += ((uint32_t)buf[i] << 8) | buf[i + 1];
    if (len & 1u) sum += (uint32_t)buf[len - 1] << 8;
    while (sum >> 16) sum = (sum & 0xFFFFu) + (sum >> 16);
    return (uint16_t)(~sum);
}

static uint16_t tcp_udp_cksum(const uint8_t src[4], const uint8_t dst[4], uint8_t proto, const uint8_t *seg, unsigned len) {
    uint32_t sum = ((uint32_t)src[0] << 8) | src[1];
    sum += ((uint32_t)src[2] << 8) | src[3];
    sum += ((uint32_t)dst[0] << 8) | dst[1];
    sum += ((uint32_t)dst[2] << 8) | dst[3];
    sum += (uint32_t)proto + len;
    return inet_cksum(seg, len, sum);
}

static void vpn_send_ip_packet(int sess_idx, const uint8_t *ip_pkt, unsigned ip_len) {
    if (sess_idx < 0 || (unsigned)sess_idx >= MaxIkeSessions) return;
    IkeSession &s = g_ike_sessions[sess_idx];
    if (!s.used || !s.esp_valid || g_tor.ike_udp_4500 < 0 || ip_len > 1420) return;

    unsigned pad_len = (4u - ((ip_len + 2u) & 3u)) & 3u;
    unsigned pt_len = ip_len + pad_len + 2u;
    uint8_t pt[1440]{};
    if (ip_len) memcpy(pt, ip_pkt, ip_len);
    for (unsigned i = 0; i < pad_len; ++i) pt[ip_len + i] = (uint8_t)(i + 1);
    pt[ip_len + pad_len] = (uint8_t)pad_len;
    pt[ip_len + pad_len + 1] = 4; // IPv4

    uint32_t seq = ++s.esp_seq_out;
    uint8_t pkt[16 + 1440 + 16]{};
    wr32(pkt, s.esp_spi_out);
    wr32(pkt + 4, seq);
    memset(pkt + 8, 0, 4);
    wr32(pkt + 12, seq);

    uint8_t nonce[12];
    memcpy(nonce, s.esp_key_out + 32, 4);
    memcpy(nonce + 4, pkt + 8, 8);
    if (!g_tor.api->aes_gcm_encrypt(s.esp_key_out, nonce, 12, pkt, 8, pt, pt_len, pkt + 16, pkt + 16 + pt_len)) return;

    unsigned total = 16u + pt_len + 16u;
    int sent = g_tor.api->udp_sendto(g_tor.ike_udp_4500, pkt, total, s.ep_ip, s.ep_port);
    if (sent > 0) g_tor.vpn_tx_bytes += (uint64_t)sent;
}

static void vpn_send_tcp_seg(int sess_idx, const uint8_t src_ip[4], const uint8_t dst_ip[4],
                             uint16_t src_port, uint16_t dst_port,
                             uint32_t seq, uint32_t ack, uint8_t flags,
                             const uint8_t *data, unsigned dlen) {
    const bool add_mss = ((flags & 0x02u) != 0) && dlen == 0;
    const unsigned tcp_hdr_len = add_mss ? 24u : 20u;
    const unsigned total_len = 20u + tcp_hdr_len + dlen;
    if (sess_idx < 0 || (unsigned)sess_idx >= MaxIkeSessions || total_len > 1400u) return;
    uint8_t pkt[1420]{};
    pkt[0] = 0x45; pkt[1] = 0;
    wr16(pkt + 2, (uint16_t)total_len);
    wr16(pkt + 4, ++g_ike_sessions[sess_idx].ip_id);
    wr16(pkt + 6, 0x4000);
    pkt[8] = 64; pkt[9] = 6;
    memcpy(pkt + 12, src_ip, 4);
    memcpy(pkt + 16, dst_ip, 4);
    wr16(pkt + 10, inet_cksum(pkt, 20));

    uint8_t *tcp = pkt + 20;
    wr16(tcp, src_port);
    wr16(tcp + 2, dst_port);
    wr32(tcp + 4, seq);
    wr32(tcp + 8, ack);
    tcp[12] = add_mss ? 0x60 : 0x50;
    tcp[13] = flags;
    wr16(tcp + 14, 32768);
    if (add_mss) {
        // MSS = 1280 bytes so client IP+TCP+ESP stays comfortably within 1420-byte tunnel MTU
        tcp[20] = 2; tcp[21] = 4; wr16(tcp + 22, 1280);
    } else if (data && dlen) {
        memcpy(tcp + 20, data, dlen);
    }
    wr16(tcp + 16, tcp_udp_cksum(src_ip, dst_ip, 6, tcp, tcp_hdr_len + dlen));
    vpn_send_ip_packet(sess_idx, pkt, total_len);
}

static void ike_load_or_create_psk() {
    char ppath[128];
    snprintf(ppath, sizeof(ppath), "%s/ikev2.psk", g_tor.mod_dir);
    bool ok = false;
    uint8_t raw[64]{};
    int n = g_tor.api->vfs_read(ppath, 0, raw, sizeof(raw) - 1, &ok);
    if (ok && n >= 8) {
        while (n > 0 && (raw[n - 1] == '\n' || raw[n - 1] == '\r' || raw[n - 1] == ' ')) --n;
        raw[n] = 0;
        snprintf(g_tor.ike_psk, sizeof(g_tor.ike_psk), "%s", (const char *)raw);
        return;
    }
    static const char kAlpha[] = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
    uint8_t rnd[24]{};
    g_tor.api->random_bytes(rnd, sizeof(rnd));
    for (unsigned i = 0; i < 24; ++i) g_tor.ike_psk[i] = kAlpha[rnd[i] % (sizeof(kAlpha) - 1)];
    g_tor.ike_psk[24] = 0;
    g_tor.api->vfs_write(ppath, 0, (const uint8_t *)g_tor.ike_psk, 24, true, false);
}

struct DnsSlot {
    bool active;
    uint16_t stream_id;
    int sess_idx;
    uint8_t cli_ip[4];
    uint8_t srv_ip[4];
    uint16_t sport;
    uint16_t dport;
    uint8_t dns_q[160];
    unsigned qend;
    uint64_t created_ms;
};

constexpr unsigned MaxDnsSlots = 32;
static DnsSlot g_dns_slots[MaxDnsSlots];

static void vpn_send_dns_reply(int sess_idx, const uint8_t cli_ip[4], const uint8_t srv_ip[4],
                               uint16_t sport, uint16_t dport,
                               const uint8_t *dns_q, unsigned qend,
                               bool resolved, const uint8_t ans_ip[4], bool nxdomain) {
    if (qend > 160 || sess_idx < 0 || (unsigned)sess_idx >= MaxIkeSessions) return;
    uint8_t resp[300]{};
    uint8_t *rp = resp + 28;
    memcpy(rp, dns_q, qend);
    rp[2] = 0x81;
    rp[3] = resolved ? 0x80 : (nxdomain ? 0x83 : 0x80);
    wr16(rp + 6, resolved ? 1 : 0);
    wr16(rp + 8, 0); wr16(rp + 10, 0);
    unsigned dns_rlen = qend;
    if (resolved && ans_ip) {
        wr16(rp + dns_rlen, 0xC00Cu); dns_rlen += 2;
        wr16(rp + dns_rlen, 1); dns_rlen += 2;
        wr16(rp + dns_rlen, 1); dns_rlen += 2;
        wr32(rp + dns_rlen, 60); dns_rlen += 4;
        wr16(rp + dns_rlen, 4); dns_rlen += 2;
        memcpy(rp + dns_rlen, ans_ip, 4); dns_rlen += 4;
    }
    resp[0] = 0x45;
    wr16(resp + 2, (uint16_t)(28 + dns_rlen));
    wr16(resp + 4, ++g_ike_sessions[sess_idx].ip_id);
    wr16(resp + 6, 0x4000); resp[8] = 64; resp[9] = 17;
    memcpy(resp + 12, srv_ip, 4);
    memcpy(resp + 16, cli_ip, 4);
    wr16(resp + 10, inet_cksum(resp, 20));
    wr16(resp + 20, dport); wr16(resp + 22, sport);
    wr16(resp + 24, (uint16_t)(8 + dns_rlen));
    wr16(resp + 26, tcp_udp_cksum(resp + 12, resp + 16, 17, resp + 20, 8 + dns_rlen));
    vpn_send_ip_packet(sess_idx, resp, 28 + dns_rlen);
}

static void vpn_handle_dns(int sess_idx, const uint8_t *ip_pkt, unsigned ip_len) {
    unsigned ihl = (ip_pkt[0] & 0x0Fu) * 4u;
    if (ip_len < ihl + 8 + 12) return;
    const uint8_t *udp = ip_pkt + ihl;
    uint16_t sport = rd16(udp), dport = rd16(udp + 2);
    if (dport != 53) return;
    if (g_tor.hop_count < 3) {
        g_tor.api->log("WARN", "tor", "VPN DNS dropped: 3-hop circuit not ready");
        return;
    }
    const uint8_t *dns = udp + 8;
    unsigned dlen = ip_len - ihl - 8;
    if (dlen < 13) return;

    char qname[128]{};
    unsigned pos = 12, qoff = 0;
    while (pos < dlen) {
        uint8_t lab = dns[pos++];
        if (lab == 0) break;
        if (pos + lab > dlen || qoff + lab + 2 >= sizeof(qname)) return;
        if (qoff) qname[qoff++] = '.';
        memcpy(qname + qoff, dns + pos, lab);
        qoff += lab;
        pos += lab;
    }
    qname[qoff] = 0;
    if (pos + 4 > dlen || !qoff) return;
    uint16_t qtype = rd16(dns + pos);
    unsigned qend = pos + 4;
    if (qend > 160) return;

    if (qtype != 1) {
        // Return NOERROR (0 answers) for AAAA/HTTPS/SVCB so macOS doesn't negative-cache NXDOMAIN
        vpn_send_dns_reply(sess_idx, ip_pkt + 12, ip_pkt + 16, sport, dport, dns, qend, false, nullptr, false);
        return;
    }

    uint32_t now_s = g_tor.api->uptime_sec();
    g_tor.api->mutex_lock(g_tor.mtx);
    for (unsigned i = 0; i < 16; ++i) {
        if (g_dns_cache[i].valid && now_s - g_dns_cache[i].ts_sec < 120u &&
            strcmp(g_dns_cache[i].qname, qname) == 0) {
            uint8_t cached_ip[4];
            memcpy(cached_ip, g_dns_cache[i].ip4, 4);
            g_tor.api->mutex_unlock(g_tor.mtx);
            vpn_send_dns_reply(sess_idx, ip_pkt + 12, ip_pkt + 16, sport, dport, dns, qend, true, cached_ip, false);
            return;
        }
    }
    uint64_t now_ms = g_tor.api->uptime_ms();
    int slot = -1;
    int oldest = 0;
    for (unsigned i = 0; i < MaxDnsSlots; ++i) {
        if (g_dns_slots[i].active && now_ms - g_dns_slots[i].created_ms > 10000u) {
            g_dns_slots[i].active = false;
        }
        if (!g_dns_slots[i].active) { slot = (int)i; break; }
        if (g_dns_slots[i].created_ms < g_dns_slots[oldest].created_ms) oldest = (int)i;
    }
    if (slot < 0) slot = oldest;
    DnsSlot &ds = g_dns_slots[slot];
    ds.active = true;
    ds.created_ms = now_ms;
    ds.sess_idx = sess_idx;
    memcpy(ds.cli_ip, ip_pkt + 12, 4);
    memcpy(ds.srv_ip, ip_pkt + 16, 4);
    ds.sport = sport;
    ds.dport = dport;
    memcpy(ds.dns_q, dns, qend);
    ds.qend = qend;
    ds.stream_id = g_tor.next_stream_id++;
    if (g_tor.next_stream_id == 0) g_tor.next_stream_id = 1;
    send_relay_cell(RELAY_RESOLVE, ds.stream_id, (const uint8_t *)qname, (unsigned)strlen(qname) + 1);
    g_tor.api->mutex_unlock(g_tor.mtx);
}

static void vpn_handle_ip(int sess_idx, const uint8_t *pkt, unsigned len) {
    if (len < 20 || (pkt[0] >> 4) != 4) return;
    unsigned ihl = (pkt[0] & 0x0Fu) * 4u;
    unsigned tot = rd16(pkt + 2);
    if (ihl < 20 || tot > len || tot < ihl) return;
    uint8_t proto = pkt[9];
    if (proto == 17) {
        vpn_handle_dns(sess_idx, pkt, tot);
        return;
    }
    if (proto != 6 || tot < ihl + 20 || g_tor.hop_count < 3) return;
    const uint8_t *tcp = pkt + ihl;
    unsigned doff = ((tcp[12] >> 4) & 0x0Fu) * 4u;
    if (doff < 20 || ihl + doff > tot) return;
    uint16_t sport = rd16(tcp), dport = rd16(tcp + 2);
    uint32_t seq = rd32(tcp + 4);
    uint8_t flags = tcp[13];
    const uint8_t *payload = tcp + doff;
    unsigned plen = tot - ihl - doff;
    const uint64_t now_ms = g_tor.api->uptime_ms();

    g_tor.api->mutex_lock(g_tor.mtx);
    int sidx = -1;
    for (unsigned i = 0; i < MaxStreams; ++i) {
        StreamSlot &s = g_tor.streams[i];
        if (s.active && s.is_wg && s.cli_port == sport && s.srv_port == dport &&
            memcmp(s.srv_ip, pkt + 16, 4) == 0) {
            sidx = (int)i; break;
        }
    }
    if (flags & 0x02) { // SYN
        if (sidx >= 0) {
            StreamSlot &s = g_tor.streams[sidx];
            s.wg_peer_idx = sess_idx;
            s.last_active_ms = now_ms;
            if (s.connected && s.srv_seq == s.syn_ack_seq + 1u) {
                vpn_send_tcp_seg(s.wg_peer_idx, s.srv_ip, s.cli_ip, s.srv_port, s.cli_port,
                                 s.syn_ack_seq, s.cli_seq, 0x12, nullptr, 0);
            }
            g_tor.api->mutex_unlock(g_tor.mtx);
            return;
        }
        for (unsigned i = 0; i < MaxStreams; ++i) {
            if (!g_tor.streams[i].active) { sidx = (int)i; break; }
        }
        if (sidx < 0) {
            int evict = -1;
            for (unsigned i = 0; i < MaxStreams; ++i) {
                StreamSlot &cand = g_tor.streams[i];
                if (!cand.active || !cand.is_wg) continue;
                uint64_t age = now_ms - cand.last_active_ms;
                if ((!cand.connected && age > 5000u) || age > 30000u) {
                    if (evict < 0 || cand.last_active_ms < g_tor.streams[evict].last_active_ms) evict = (int)i;
                }
            }
            if (evict >= 0) {
                uint8_t reason = 6;
                send_relay_cell(RELAY_END, g_tor.streams[evict].stream_id, &reason, 1);
                g_tor.streams[evict].active = false;
                sidx = evict;
            }
        }
        if (sidx >= 0) {
            StreamSlot &s = g_tor.streams[sidx];
            memset(&s, 0, sizeof(s));
            s.active = true; s.is_wg = true; s.client_sock = -1;
            s.wg_peer_idx = sess_idx;
            s.stream_id = g_tor.next_stream_id++;
            if (g_tor.next_stream_id == 0) g_tor.next_stream_id = 1;
            memcpy(s.cli_ip, pkt + 12, 4);
            memcpy(s.srv_ip, pkt + 16, 4);
            s.cli_port = sport; s.srv_port = dport;
            s.cli_seq = seq + 1u;
            s.srv_seq = rand_u32();
            s.syn_ack_seq = s.srv_seq;
            s.last_active_ms = now_ms;
            s.recv_window = 500; s.send_window = 500;
            snprintf(s.target, sizeof(s.target), "%u.%u.%u.%u:%u",
                     s.srv_ip[0], s.srv_ip[1], s.srv_ip[2], s.srv_ip[3], (unsigned)dport);
            send_relay_cell(RELAY_BEGIN, s.stream_id, (const uint8_t *)s.target, (unsigned)strlen(s.target) + 1);
        }
        g_tor.api->mutex_unlock(g_tor.mtx);
        return;
    }
    if (sidx < 0) { g_tor.api->mutex_unlock(g_tor.mtx); return; }
    StreamSlot &s = g_tor.streams[sidx];
    s.wg_peer_idx = sess_idx;
    s.last_active_ms = now_ms;
    if (flags & 0x04) { // RST
        uint8_t reason = 6;
        send_relay_cell(RELAY_END, s.stream_id, &reason, 1);
        s.active = false;
        g_tor.api->mutex_unlock(g_tor.mtx);
        return;
    }
    if (plen > 0 && s.connected) {
        int32_t diff = (int32_t)(seq - s.cli_seq);
        if (diff == 0) {
            for (unsigned off = 0; off < plen; off += RelayPayloadMax) {
                unsigned chunk = (plen - off) > RelayPayloadMax ? RelayPayloadMax : (plen - off);
                send_relay_cell(RELAY_DATA, s.stream_id, payload + off, chunk);
            }
            s.cli_seq += plen;
        } else if (diff < 0) {
            uint32_t overlap = (uint32_t)(-diff);
            if (overlap < plen) {
                unsigned fresh = plen - overlap;
                for (unsigned off = 0; off < fresh; off += RelayPayloadMax) {
                    unsigned chunk = (fresh - off) > RelayPayloadMax ? RelayPayloadMax : (fresh - off);
                    send_relay_cell(RELAY_DATA, s.stream_id, payload + overlap + off, chunk);
                }
                s.cli_seq += fresh;
            }
        }
        vpn_send_tcp_seg(s.wg_peer_idx, s.srv_ip, s.cli_ip, s.srv_port, s.cli_port,
                         s.srv_seq, s.cli_seq, 0x10, nullptr, 0);
    }
    if (flags & 0x01) { // FIN
        if ((int32_t)((seq + plen) - s.cli_seq) == 0) {
            s.cli_seq += 1u;
            vpn_send_tcp_seg(s.wg_peer_idx, s.srv_ip, s.cli_ip, s.srv_port, s.cli_port,
                             s.srv_seq++, s.cli_seq, 0x11, nullptr, 0);
            uint8_t reason = 6;
            send_relay_cell(RELAY_END, s.stream_id, &reason, 1);
            s.active = false;
        } else {
            vpn_send_tcp_seg(s.wg_peer_idx, s.srv_ip, s.cli_ip, s.srv_port, s.cli_port,
                             s.srv_seq, s.cli_seq, 0x10, nullptr, 0);
        }
    }
    g_tor.api->mutex_unlock(g_tor.mtx);
}

static void ike_send_pkt(int sock, bool natt, const uint8_t *ike_msg, unsigned len,
                         const uint8_t peer_ip[4], uint16_t peer_port) {
    if (sock < 0 || len > 1400) return;
    uint8_t buf[1410]{};
    unsigned off = 0;
    if (natt) { memset(buf, 0, 4); off = 4; }
    memcpy(buf + off, ike_msg, len);
    int sent = g_tor.api->udp_sendto(sock, buf, off + len, peer_ip, peer_port);
    if (sent > 0) g_tor.vpn_tx_bytes += (uint64_t)sent;
}

static unsigned ike_build_sk_reply(IkeSession &sess, uint8_t exch, uint32_t msg_id,
                                   uint8_t first_inner_pt, const uint8_t *inner, unsigned inner_len,
                                   uint8_t *out, unsigned cap) {
    if (28u + 4u + 8u + inner_len + 4u + 16u > cap) return 0;
    memcpy(out, sess.spii, 8);
    memcpy(out + 8, sess.spir, 8);
    out[16] = 46; // SK
    out[17] = 0x20;
    out[18] = exch;
    out[19] = 0x20; // Response flag
    wr32(out + 20, msg_id);

    uint8_t pt[1200];
    if (inner_len) memcpy(pt, inner, inner_len);
    unsigned pad_len = (4u - ((inner_len + 1u) & 3u)) & 3u;
    for (unsigned i = 0; i < pad_len; ++i) pt[inner_len + i] = 0;
    pt[inner_len + pad_len] = (uint8_t)pad_len;
    unsigned pt_len = inner_len + pad_len + 1u;

    unsigned sk_len = 4u + 8u + pt_len + 16u;
    unsigned tot_len = 28u + sk_len;
    wr32(out + 24, tot_len);

    out[28] = first_inner_pt;
    out[29] = 0;
    wr16(out + 30, (uint16_t)sk_len);
    g_tor.api->random_bytes(out + 32, 8); // IV

    uint8_t nonce[12];
    memcpy(nonce, sess.sk_er + 32, 4);
    memcpy(nonce + 4, out + 32, 8);
    if (!g_tor.api->aes_gcm_encrypt(sess.sk_er, nonce, 12, out, 32, pt, pt_len, out + 40, out + 40 + pt_len)) return 0;
    return tot_len;
}

static void ike_handle_sa_init(const uint8_t *msg, unsigned len, int sock, bool natt,
                               const uint8_t peer_ip[4], uint16_t peer_port) {
    if (len < 32 || len > 1500) return;
    uint8_t np = msg[16];
    unsigned pos = 28;
    const uint8_t *ke_p = nullptr; unsigned ke_len = 0; uint16_t ke_grp = 0;
    const uint8_t *ni_p = nullptr; unsigned ni_len = 0;
    uint8_t chosen_prop = 1;
    bool sa_ok = false;

    while (np != 0 && pos + 4 <= len) {
        uint8_t next_np = msg[pos];
        uint16_t plen = rd16(msg + pos + 2);
        if (plen < 4 || pos + plen > len) return;
        const uint8_t *pl = msg + pos + 4;
        unsigned dlen = plen - 4u;
        if (np == 33 && dlen >= 8) { // SA
            unsigned ppos = 0;
            while (ppos + 8 <= dlen) {
                uint8_t last = pl[ppos];
                uint16_t prop_len = rd16(pl + ppos + 2);
                if (prop_len < 8 || ppos + prop_len > dlen) break;
                uint8_t pnum = pl[ppos + 4];
                uint8_t proto = pl[ppos + 5];
                uint8_t spi_sz = pl[ppos + 6];
                uint8_t ntrans = pl[ppos + 7];
                if (proto == 1 && 8u + spi_sz <= prop_len) {
                    bool has_gcm256 = false, has_prf256 = false, has_dh19 = false;
                    unsigned tpos = ppos + 8u + spi_sz;
                    for (unsigned ti = 0; ti < ntrans && tpos + 8 <= ppos + prop_len; ++ti) {
                        uint16_t tlen = rd16(pl + tpos + 2);
                        if (tlen < 8 || tpos + tlen > ppos + prop_len) break;
                        uint8_t ttype = pl[tpos + 4];
                        uint16_t tid = rd16(pl + tpos + 6);
                        if (ttype == 1 && tid == 20) {
                            if (tlen >= 12 && rd16(pl + tpos + 8) == 0x800Eu && rd16(pl + tpos + 10) == 256) has_gcm256 = true;
                        } else if (ttype == 2 && tid == 5) has_prf256 = true;
                        else if (ttype == 4 && tid == 19) has_dh19 = true;
                        tpos += tlen;
                    }
                    if (has_gcm256 && has_prf256 && has_dh19 && !sa_ok) {
                        chosen_prop = pnum;
                        sa_ok = true;
                    }
                }
                ppos += prop_len;
                if (last == 0) break;
            }
        } else if (np == 34 && dlen >= 4) { // KE
            ke_grp = rd16(pl);
            if (ke_grp == 19 && dlen >= 68) { ke_p = pl + 4; ke_len = dlen - 4u; }
        } else if (np == 40 && dlen >= 16) { // Nonce
            ni_p = pl; ni_len = dlen > 64u ? 64u : dlen;
        }
        np = next_np;
        pos += plen;
    }

    if (sa_ok && ke_grp != 0 && ke_grp != 19) {
        // Send N(INVALID_KE_PAYLOAD = 17) requesting DH Group 19 (ECP-256)
        uint8_t rsp[38]{};
        memcpy(rsp, msg, 8);
        rsp[16] = 41; rsp[17] = 0x20; rsp[18] = 34; rsp[19] = 0x20;
        wr32(rsp + 20, 0); wr32(rsp + 24, sizeof(rsp));
        rsp[28] = 0; rsp[29] = 0; wr16(rsp + 30, 10);
        rsp[32] = 0; rsp[33] = 0; wr16(rsp + 34, 17);
        wr16(rsp + 36, 19);
        ike_send_pkt(sock, natt, rsp, sizeof(rsp), peer_ip, peer_port);
        g_tor.api->log("INFO", "tor", "IKE_SA_INIT requested DH Group 19 via INVALID_KE_PAYLOAD");
        return;
    }

    if (!sa_ok || !ke_p || ke_len != 64 || !ni_p) {
        char msg_err[128];
        snprintf(msg_err, sizeof(msg_err), "IKE_SA_INIT rejected (sa=%d ke_grp=%u ke_len=%u ni=%u len=%u)",
                 sa_ok ? 1 : 0, (unsigned)ke_grp, ke_len, ni_len, len);
        g_tor.api->log("WARN", "tor", msg_err);
        return;
    }

    uint8_t peer_pub65[65];
    peer_pub65[0] = 0x04;
    memcpy(peer_pub65 + 1, ke_p, 64);
    uint8_t our_priv[32]{}, our_pub65[65]{}, shared[32]{};
    if (!g_tor.api->ecdh_p256_keygen(our_priv, our_pub65)) return;
    if (!g_tor.api->ecdh_p256_shared(our_priv, peer_pub65, shared)) return;

    int sidx = -1;
    for (unsigned i = 0; i < MaxIkeSessions; ++i) {
        if (g_ike_sessions[i].used && memcmp(g_ike_sessions[i].spii, msg, 8) == 0) { sidx = (int)i; break; }
    }
    if (sidx < 0) {
        for (unsigned i = 0; i < MaxIkeSessions; ++i) {
            if (!g_ike_sessions[i].used) { sidx = (int)i; break; }
        }
    }
    if (sidx < 0) sidx = 0;

    IkeSession &sess = g_ike_sessions[sidx];
    memset(&sess, 0, sizeof(sess));
    sess.used = true;
    sess.use_natt = natt;
    memcpy(sess.spii, msg, 8);
    g_tor.api->random_bytes(sess.spir, 8);
    memcpy(sess.ep_ip, peer_ip, 4);
    sess.ep_port = peer_port;
    memcpy(sess.ni, ni_p, ni_len);
    sess.ni_len = ni_len;
    g_tor.api->random_bytes(sess.nr, 32);
    memcpy(sess.init_req_pkt, msg, len);
    sess.init_req_len = len;

    uint8_t ninr[96], skeyseed[32], seed[112], keymat[168];
    memcpy(ninr, sess.ni, sess.ni_len);
    memcpy(ninr + sess.ni_len, sess.nr, 32);
    g_tor.api->hmac_sha256(ninr, sess.ni_len + 32u, shared, 32, skeyseed);

    memcpy(seed, ninr, sess.ni_len + 32u);
    memcpy(seed + sess.ni_len + 32u, sess.spii, 8);
    memcpy(seed + sess.ni_len + 40u, sess.spir, 8);
    prf_plus_sha256(skeyseed, 32, seed, sess.ni_len + 48u, keymat, sizeof(keymat));

    memcpy(sess.sk_d,  keymat, 32);
    memcpy(sess.sk_ei, keymat + 32, 36);
    memcpy(sess.sk_er, keymat + 68, 36);
    memcpy(sess.sk_pi, keymat + 104, 32);
    memcpy(sess.sk_pr, keymat + 136, 32);
    sess.ike_valid = true;

    // Build IKE_SA_INIT response: SAr1 + KEr + Nr + N(NAT_DETECTION_SOURCE_IP) + N(NAT_DETECTION_DESTINATION_IP)
    uint8_t *r = sess.init_resp_pkt;
    memcpy(r, sess.spii, 8);
    memcpy(r + 8, sess.spir, 8);
    r[16] = 33; r[17] = 0x20; r[18] = 34; r[19] = 0x20;
    wr32(r + 20, 0);
    unsigned o = 28;

    // SA (4-byte hdr + 8-byte proposal + 12-byte ENCR + 8-byte PRF + 8-byte DH = 40 bytes)
    r[o++] = 34; r[o++] = 0; wr16(r + o, 40); o += 2;
    r[o++] = 0; r[o++] = 0; wr16(r + o, 36); o += 2;
    r[o++] = chosen_prop; r[o++] = 1; r[o++] = 0; r[o++] = 3;
    r[o++] = 3; r[o++] = 0; wr16(r + o, 12); o += 2; r[o++] = 1; r[o++] = 0; wr16(r + o, 20); o += 2; wr16(r + o, 0x800Eu); o += 2; wr16(r + o, 256); o += 2;
    r[o++] = 3; r[o++] = 0; wr16(r + o, 8); o += 2; r[o++] = 2; r[o++] = 0; wr16(r + o, 5); o += 2;
    r[o++] = 0; r[o++] = 0; wr16(r + o, 8); o += 2; r[o++] = 4; r[o++] = 0; wr16(r + o, 19); o += 2;

    // KE (4 + 4 + 64 = 72 bytes)
    r[o++] = 40; r[o++] = 0; wr16(r + o, 72); o += 2;
    wr16(r + o, 19); o += 2; wr16(r + o, 0); o += 2;
    memcpy(r + o, our_pub65 + 1, 64); o += 64;

    // Nonce (4 + 32 = 36 bytes)
    r[o++] = 41; r[o++] = 0; wr16(r + o, 36); o += 2;
    memcpy(r + o, sess.nr, 32); o += 32;

    // NAT_DETECTION_SOURCE_IP (16388) + NAT_DETECTION_DESTINATION_IP (16389)
    // Supply non-matching digests so the client always uses NAT-T UDP :4500 even on LAN
    uint8_t nat_dig[32];
    g_tor.api->hmac_sha256(sess.spir, 8, sess.spii, 8, nat_dig);
    r[o++] = 41; r[o++] = 0; wr16(r + o, 28); o += 2;
    r[o++] = 0; r[o++] = 0; wr16(r + o, 16388); o += 2;
    memcpy(r + o, nat_dig, 20); o += 20;

    r[o++] = 0; r[o++] = 0; wr16(r + o, 28); o += 2;
    r[o++] = 0; r[o++] = 0; wr16(r + o, 16389); o += 2;
    memcpy(r + o, nat_dig + 4, 20); o += 20;

    wr32(r + 24, o);
    sess.init_resp_len = o;
    ike_send_pkt(sock, natt, r, o, peer_ip, peer_port);
}

static void ike_handle_encrypted(const uint8_t *msg, unsigned len, int sock, bool natt,
                                 const uint8_t peer_ip[4], uint16_t peer_port) {
    if (len < 28 + 4 + 8 + 1 + 16 || msg[16] != 46) return;
    int sidx = -1;
    for (unsigned i = 0; i < MaxIkeSessions; ++i) {
        if (g_ike_sessions[i].used && g_ike_sessions[i].ike_valid &&
            memcmp(g_ike_sessions[i].spii, msg, 8) == 0 &&
            memcmp(g_ike_sessions[i].spir, msg + 8, 8) == 0) {
            sidx = (int)i; break;
        }
    }
    if (sidx < 0) return;
    IkeSession &sess = g_ike_sessions[sidx];

    uint8_t inner_np = msg[28];
    uint16_t sk_len = rd16(msg + 30);
    if (sk_len < 4 + 8 + 1 + 16 || 28u + sk_len > len) return;

    uint8_t nonce[12];
    memcpy(nonce, sess.sk_ei + 32, 4);
    memcpy(nonce + 4, msg + 32, 8);
    unsigned ct_len = sk_len - 4u - 8u - 16u;
    uint8_t pt[1200];
    if (ct_len > sizeof(pt)) return;
    if (!g_tor.api->aes_gcm_decrypt(sess.sk_ei, nonce, 12, msg, 32, msg + 40, ct_len, msg + 40 + ct_len, pt)) return;

    uint8_t pad_len = pt[ct_len - 1];
    if (ct_len < 1u + pad_len) return;
    unsigned pt_len = ct_len - 1u - pad_len;

    memcpy(sess.ep_ip, peer_ip, 4);
    sess.ep_port = peer_port;
    sess.use_natt = natt;
    uint8_t exch = msg[18];
    uint32_t msg_id = rd32(msg + 20);

    if (exch == 37) { // INFORMATIONAL
        uint8_t np = inner_np;
        unsigned pos = 0;
        while (np != 0 && pos + 4 <= pt_len) {
            uint8_t next_np = pt[pos];
            uint16_t plen = rd16(pt + pos + 2);
            if (plen < 4 || pos + plen > pt_len) break;
            if (np == 42 && plen >= 8 && pt[pos + 4] == 1) { // Delete IKE SA
                sess.used = false; sess.ike_valid = false; sess.esp_valid = false;
            }
            np = next_np;
            pos += plen;
        }
        uint8_t rep[128];
        unsigned rlen = ike_build_sk_reply(sess, 37, msg_id, 0, nullptr, 0, rep, sizeof(rep));
        if (rlen) ike_send_pkt(sock, natt, rep, rlen, peer_ip, peer_port);
        return;
    }

    if (exch != 35) return; // IKE_AUTH

    const uint8_t *idi_body = nullptr; unsigned idi_len = 0;
    const uint8_t *auth_data = nullptr; unsigned auth_len = 0; uint8_t auth_method = 0;
    uint8_t cli_esp_spi[4]{};
    uint8_t child_prop_num = 1;
    bool child_sa_ok = false, has_cp = false;
    bool ts_0_all = false;

    uint8_t np = inner_np;
    unsigned pos = 0;
    while (np != 0 && pos + 4 <= pt_len) {
        uint8_t next_np = pt[pos];
        uint16_t plen = rd16(pt + pos + 2);
        if (plen < 4 || pos + plen > pt_len) return;
        const uint8_t *pl = pt + pos + 4;
        unsigned dlen = plen - 4u;
        if (np == 35 && dlen >= 4) { // IDi
            idi_body = pl; idi_len = dlen;
        } else if (np == 39 && dlen >= 8) { // AUTH
            auth_method = pl[0];
            auth_data = pl + 4;
            auth_len = dlen - 4u;
        } else if (np == 47) { // CP
            has_cp = true;
        } else if (np == 44 && dlen >= 16) { // TSi
            if (dlen >= 24 && pl[8] == 7 && memcmp(pl + 16, "\x00\x00\x00\x00\xff\xff\xff\xff", 8) == 0) ts_0_all = true;
        } else if (np == 33 && dlen >= 12) { // SAi2
            unsigned ppos = 0;
            while (ppos + 8 <= dlen) {
                uint8_t last = pl[ppos];
                uint16_t prop_len = rd16(pl + ppos + 2);
                if (prop_len < 8 || ppos + prop_len > dlen) break;
                uint8_t pnum = pl[ppos + 4];
                uint8_t proto = pl[ppos + 5];
                uint8_t spi_sz = pl[ppos + 6];
                uint8_t ntrans = pl[ppos + 7];
                if (proto == 3 && spi_sz == 4 && 12u <= prop_len) {
                    bool has_gcm256 = false;
                    unsigned tpos = ppos + 12u;
                    for (unsigned ti = 0; ti < ntrans && tpos + 8 <= ppos + prop_len; ++ti) {
                        uint16_t tlen = rd16(pl + tpos + 2);
                        if (tlen < 8 || tpos + tlen > ppos + prop_len) break;
                        if (pl[tpos + 4] == 1 && rd16(pl + tpos + 6) == 20 &&
                            tlen >= 12 && rd16(pl + tpos + 8) == 0x800Eu && rd16(pl + tpos + 10) == 256) {
                            has_gcm256 = true;
                        }
                        tpos += tlen;
                    }
                    if (has_gcm256 && !child_sa_ok) {
                        child_prop_num = pnum;
                        memcpy(cli_esp_spi, pl + ppos + 8, 4);
                        child_sa_ok = true;
                    }
                }
                ppos += prop_len;
                if (last == 0) break;
            }
        }
        np = next_np;
        pos += plen;
    }

    if (!idi_body || !auth_data || auth_method != 2 || auth_len != 32 || !child_sa_ok) {
        g_tor.api->log("WARN", "tor", "IKE_AUTH rejected (missing PSK AUTH or AES-256-GCM Child SA)");
        return;
    }

    // Verify PSK AUTH = prf(prf(PSK, "Key Pad for IKEv2"), init_req_pkt | Nr | prf(SK_pi, IDi))
    uint8_t key_pad[32], mac_idi[32], expected_auth[32];
    g_tor.api->hmac_sha256(g_tor.ike_psk, (unsigned)strlen(g_tor.ike_psk), "Key Pad for IKEv2", 17, key_pad);
    g_tor.api->hmac_sha256(sess.sk_pi, 32, idi_body, idi_len, mac_idi);

    uint8_t signed_i[1500 + 32 + 32];
    memcpy(signed_i, sess.init_req_pkt, sess.init_req_len);
    memcpy(signed_i + sess.init_req_len, sess.nr, 32);
    memcpy(signed_i + sess.init_req_len + 32, mac_idi, 32);
    g_tor.api->hmac_sha256(key_pad, 32, signed_i, sess.init_req_len + 64u, expected_auth);
    if (memcmp(expected_auth, auth_data, 32) != 0) {
        g_tor.api->log("WARN", "tor", "IKE_AUTH PSK verification failed");
        return;
    }

    // Derive Child SA ESP keys (RFC 7296 Sec 2.17): prf+(SK_d, Ni | Nr)
    uint8_t ninr[96], child_km[72];
    memcpy(ninr, sess.ni, sess.ni_len);
    memcpy(ninr + sess.ni_len, sess.nr, 32);
    prf_plus_sha256(sess.sk_d, 32, ninr, sess.ni_len + 32u, child_km, sizeof(child_km));

    memcpy(sess.esp_key_in, child_km, 36);
    memcpy(sess.esp_key_out, child_km + 36, 36);
    sess.esp_spi_out = rd32(cli_esp_spi);
    uint8_t rspi[4];
    g_tor.api->random_bytes(rspi, 4);
    sess.esp_spi_in = rd32(rspi);
    if (sess.esp_spi_in == 0) sess.esp_spi_in = 0x50585431u;
    sess.esp_seq_out = 0;
    sess.esp_valid = true;

    // Responder IDr = ID_FQDN "pixelos.tor" (15 bytes)
    static const char kServerId[] = "pixelos.tor";
    uint8_t idr_body[4 + 11]{};
    idr_body[0] = 2; // ID_FQDN
    memcpy(idr_body + 4, kServerId, 11);

    uint8_t mac_idr[32], resp_auth[32], signed_r[512 + 64 + 32];
    g_tor.api->hmac_sha256(sess.sk_pr, 32, idr_body, sizeof(idr_body), mac_idr);
    memcpy(signed_r, sess.init_resp_pkt, sess.init_resp_len);
    memcpy(signed_r + sess.init_resp_len, sess.ni, sess.ni_len);
    memcpy(signed_r + sess.init_resp_len + sess.ni_len, mac_idr, 32);
    g_tor.api->hmac_sha256(key_pad, 32, signed_r, sess.init_resp_len + sess.ni_len + 32u, resp_auth);

    // Build inner payloads: IDr(36), AUTH(39), [CP(47)], SAr2(33), TSi(44), TSr(45)
    uint8_t inner[512]{};
    unsigned io = 0;

    // IDr (4 + 15 = 19)
    inner[io++] = 39; inner[io++] = 0; wr16(inner + io, 19); io += 2;
    memcpy(inner + io, idr_body, 15); io += 15;

    // AUTH (4 + 4 + 32 = 40)
    inner[io++] = has_cp ? 47 : 33; inner[io++] = 0; wr16(inner + io, 40); io += 2;
    inner[io++] = 2; inner[io++] = 0; inner[io++] = 0; inner[io++] = 0;
    memcpy(inner + io, resp_auth, 32); io += 32;

    if (has_cp) {
        // CP CFG_REPLY (4 + 4 + 3*(4+4) = 32 bytes)
        inner[io++] = 33; inner[io++] = 0; wr16(inner + io, 32); io += 2;
        inner[io++] = 2; inner[io++] = 0; inner[io++] = 0; inner[io++] = 0; // CFG_REPLY
        wr16(inner + io, 1); io += 2; wr16(inner + io, 4); io += 2; // INTERNAL_IP4_ADDRESS 10.66.0.2
        inner[io++] = 10; inner[io++] = 66; inner[io++] = 0; inner[io++] = 2;
        wr16(inner + io, 2); io += 2; wr16(inner + io, 4); io += 2; // INTERNAL_IP4_NETMASK 255.255.255.0
        inner[io++] = 255; inner[io++] = 255; inner[io++] = 255; inner[io++] = 0;
        wr16(inner + io, 3); io += 2; wr16(inner + io, 4); io += 2; // INTERNAL_IP4_DNS 10.66.0.1
        inner[io++] = 10; inner[io++] = 66; inner[io++] = 0; inner[io++] = 1;
    }

    // SAr2 (4 + 12 + 12 + 8 = 36 bytes)
    inner[io++] = 44; inner[io++] = 0; wr16(inner + io, 36); io += 2;
    inner[io++] = 0; inner[io++] = 0; wr16(inner + io, 32); io += 2;
    inner[io++] = child_prop_num; inner[io++] = 3; inner[io++] = 4; inner[io++] = 2;
    wr32(inner + io, sess.esp_spi_in); io += 4;
    inner[io++] = 3; inner[io++] = 0; wr16(inner + io, 12); io += 2; inner[io++] = 1; inner[io++] = 0; wr16(inner + io, 20); io += 2; wr16(inner + io, 0x800Eu); io += 2; wr16(inner + io, 256); io += 2;
    inner[io++] = 0; inner[io++] = 0; wr16(inner + io, 8); io += 2; inner[io++] = 5; inner[io++] = 0; wr16(inner + io, 0); io += 2;

    // TSi (4 + 4 + 16 = 24 bytes)
    inner[io++] = 45; inner[io++] = 0; wr16(inner + io, 24); io += 2;
    inner[io++] = 1; inner[io++] = 0; inner[io++] = 0; inner[io++] = 0;
    inner[io++] = 7; inner[io++] = 0; wr16(inner + io, 16); io += 2;
    wr16(inner + io, 0); io += 2; wr16(inner + io, 65535); io += 2;
    if (has_cp || !ts_0_all) {
        inner[io++] = 10; inner[io++] = 66; inner[io++] = 0; inner[io++] = 2;
        inner[io++] = 10; inner[io++] = 66; inner[io++] = 0; inner[io++] = 2;
    } else {
        memset(inner + io, 0, 4); io += 4;
        memset(inner + io, 0xFF, 4); io += 4;
    }

    // TSr (4 + 4 + 16 = 24 bytes)
    inner[io++] = 0; inner[io++] = 0; wr16(inner + io, 24); io += 2;
    inner[io++] = 1; inner[io++] = 0; inner[io++] = 0; inner[io++] = 0;
    inner[io++] = 7; inner[io++] = 0; wr16(inner + io, 16); io += 2;
    wr16(inner + io, 0); io += 2; wr16(inner + io, 65535); io += 2;
    memset(inner + io, 0, 4); io += 4;
    memset(inner + io, 0xFF, 4); io += 4;

    uint8_t rep[700];
    unsigned rlen = ike_build_sk_reply(sess, 35, msg_id, 36, inner, io, rep, sizeof(rep));
    if (rlen) ike_send_pkt(sock, natt, rep, rlen, peer_ip, peer_port);
    g_tor.api->log("INFO", "tor", "IKEv2/IPsec NAT-T VPN session established");
}

static void ike_handle_esp(const uint8_t *buf, unsigned len, const uint8_t peer_ip[4], uint16_t peer_port) {
    if (len < 32) return;
    uint32_t spi = rd32(buf);
    int sidx = -1;
    for (unsigned i = 0; i < MaxIkeSessions; ++i) {
        if (g_ike_sessions[i].used && g_ike_sessions[i].esp_valid && g_ike_sessions[i].esp_spi_in == spi) {
            sidx = (int)i; break;
        }
    }
    if (sidx < 0) return;
    IkeSession &sess = g_ike_sessions[sidx];
    unsigned ct_len = len - 16u - 16u;
    uint8_t pt[1600];
    if (ct_len > sizeof(pt) || ct_len < 2) return;

    uint8_t nonce[12];
    memcpy(nonce, sess.esp_key_in + 32, 4);
    memcpy(nonce + 4, buf + 8, 8);
    if (!g_tor.api->aes_gcm_decrypt(sess.esp_key_in, nonce, 12, buf, 8, buf + 16, ct_len, buf + 16 + ct_len, pt)) return;

    uint8_t pad_len = pt[ct_len - 2];
    uint8_t next_hdr = pt[ct_len - 1];
    if (ct_len < 2u + pad_len) return;
    unsigned ip_len = ct_len - 2u - pad_len;

    memcpy(sess.ep_ip, peer_ip, 4);
    sess.ep_port = peer_port;
    if (next_hdr == 4 && ip_len >= 20) vpn_handle_ip(sidx, pt, ip_len);
}

static void ike_handle_packet(const uint8_t *buf, unsigned len, int sock, bool is_4500,
                              const uint8_t peer_ip[4], uint16_t peer_port) {
    if (len == 0) return;
    g_tor.vpn_rx_bytes += (uint64_t)len;
    if (is_4500) {
        if (len == 1 && buf[0] == 0xFF) return; // NAT-T keepalive
        if (len >= 32 && buf[0] == 0 && buf[1] == 0 && buf[2] == 0 && buf[3] == 0) {
            buf += 4; len -= 4;
        } else {
            ike_handle_esp(buf, len, peer_ip, peer_port);
            return;
        }
    }
    if (len < 28 || (buf[17] & 0xF0u) != 0x20u) return;
    uint8_t exch = buf[18];
    if (exch == 34) ike_handle_sa_init(buf, len, sock, is_4500, peer_ip, peer_port);
    else if (exch == 35 || exch == 37) ike_handle_encrypted(buf, len, sock, is_4500, peer_ip, peer_port);
}

static void ike_worker_task(void *) {
    g_tor.ike_alive = true;
    uint8_t buf[1600];
    while (!g_tor.stopping) {
        if (!g_tor.running || !g_tor.api->net_is_up()) {
            if (g_tor.ike_udp_500 >= 0) { g_tor.api->udp_close(g_tor.ike_udp_500); g_tor.ike_udp_500 = -1; }
            if (g_tor.ike_udp_4500 >= 0) { g_tor.api->udp_close(g_tor.ike_udp_4500); g_tor.ike_udp_4500 = -1; }
            g_tor.api->msleep(200);
            continue;
        }
        if (g_tor.ike_udp_500 < 0) g_tor.ike_udp_500 = g_tor.api->udp_bind(500);
        if (g_tor.ike_udp_4500 < 0) g_tor.ike_udp_4500 = g_tor.api->udp_bind(4500);
        if (g_tor.ike_udp_500 < 0 && g_tor.ike_udp_4500 < 0) { g_tor.api->msleep(1000); continue; }

        bool did_work = false;
        uint8_t pip[4]{}; uint16_t pport = 0;
        if (g_tor.ike_udp_500 >= 0) {
            int n = g_tor.api->udp_recvfrom(g_tor.ike_udp_500, buf, sizeof(buf), pip, &pport, 1);
            if (n > 0) { ike_handle_packet(buf, (unsigned)n, g_tor.ike_udp_500, false, pip, pport); did_work = true; }
        }
        if (g_tor.ike_udp_4500 >= 0) {
            int n = g_tor.api->udp_recvfrom(g_tor.ike_udp_4500, buf, sizeof(buf), pip, &pport, 1);
            if (n > 0) { ike_handle_packet(buf, (unsigned)n, g_tor.ike_udp_4500, true, pip, pport); did_work = true; }
        }
        if (!did_work) g_tor.api->msleep(5);
    }
    if (g_tor.ike_udp_500 >= 0) { g_tor.api->udp_close(g_tor.ike_udp_500); g_tor.ike_udp_500 = -1; }
    if (g_tor.ike_udp_4500 >= 0) { g_tor.api->udp_close(g_tor.ike_udp_4500); g_tor.ike_udp_4500 = -1; }
    g_tor.ike_alive = false;
}

static void pump_or_and_streams() {
    // 1. Drain incoming OR cells non-blockingly (up to 16 per tick)
    for (int cells = 0; cells < 16 && !g_tor.stopping; ++cells) {
        uint8_t hdr[5]{};
        int hn = g_tor.api->tls_recv(g_tor.or_tls, hdr, g_tor.link_proto >= 4 ? 5 : 3, 1);
        if (hn <= 0) {
            if (hn == 0 || hn != PIXEL_EAGAIN) g_tor.want_rebuild = true;
            break;
        }
        unsigned need = (g_tor.link_proto >= 4 ? 5u : 3u) - (unsigned)hn;
        if (need == 0 || tls_recv_exact(hdr + hn, need, 2000)) {
            uint32_t cid = g_tor.link_proto >= 4 ? rd32(hdr) : rd16(hdr);
            uint8_t cmd = g_tor.link_proto >= 4 ? hdr[4] : hdr[2];
            uint8_t pl[509]{};
            if (tls_recv_exact(pl, 509, 2000)) {
                g_tor.bytes_rx += 514;
                if (cmd == CMD_DESTROY) {
                    g_tor.want_rebuild = true;
                } else if (cmd == CMD_RELAY && cid == g_tor.circ_id) {
                    uint8_t rcmd = 0; uint16_t rsid = 0; uint16_t rlen = 0;
                    uint8_t cell_digest[20]{};
                    if (decrypt_relay_cell(pl, &rcmd, &rsid, &rlen, cell_digest)) {
                        if (rcmd == RELAY_RESOLVED) {
                            g_tor.api->mutex_lock(g_tor.mtx);
                            for (unsigned i = 0; i < MaxDnsSlots; ++i) {
                                DnsSlot &ds = g_dns_slots[i];
                                if (!ds.active || ds.stream_id != rsid) continue;
                                ds.active = false;
                                uint8_t ans_ip[4]{};
                                bool resolved = false;
                                unsigned roff = 0;
                                const uint8_t *rp = pl + 11;
                                while (roff + 2 <= rlen) {
                                    uint8_t atype = rp[roff], alen = rp[roff + 1];
                                    if (roff + 2u + alen > rlen) break;
                                    if (atype == 4 && alen == 4) { memcpy(ans_ip, rp + roff + 2, 4); resolved = true; break; }
                                    roff += 2u + alen;
                                }
                                if (resolved) {
                                    DnsCacheEntry &ce = g_dns_cache[g_dns_cache_next++ % 16u];
                                    ce.valid = true;
                                    ce.ts_sec = g_tor.api->uptime_sec();
                                    memcpy(ce.ip4, ans_ip, 4);
                                    unsigned p2 = 12, qo = 0;
                                    while (p2 < ds.qend) {
                                        uint8_t lab = ds.dns_q[p2++];
                                        if (lab == 0 || p2 + lab > ds.qend || qo + lab + 2 >= sizeof(ce.qname)) break;
                                        if (qo) ce.qname[qo++] = '.';
                                        memcpy(ce.qname + qo, ds.dns_q + p2, lab);
                                        qo += lab; p2 += lab;
                                    }
                                    ce.qname[qo] = 0;
                                }
                                vpn_send_dns_reply(ds.sess_idx, ds.cli_ip, ds.srv_ip, ds.sport, ds.dport,
                                                   ds.dns_q, ds.qend, resolved, ans_ip, !resolved);
                                break;
                            }
                            g_tor.api->mutex_unlock(g_tor.mtx);
                            continue;
                        }
                        g_tor.api->mutex_lock(g_tor.mtx);
                        for (unsigned i = 0; i < MaxStreams; ++i) {
                            StreamSlot &s = g_tor.streams[i];
                            if (!s.active || s.stream_id != rsid) continue;
                            s.last_active_ms = g_tor.api->uptime_ms();
                            if (rcmd == RELAY_CONNECTED) {
                                s.connected = true;
                                if (s.is_wg) {
                                    s.syn_ack_seq = s.srv_seq;
                                    vpn_send_tcp_seg(s.wg_peer_idx, s.srv_ip, s.cli_ip, s.srv_port, s.cli_port,
                                                     s.srv_seq++, s.cli_seq, 0x12, nullptr, 0);
                                } else {
                                    const uint8_t ok_rep[10] = {5, 0, 0, 1, 0, 0, 0, 0, 0, 0};
                                    tcp_send_all(s.client_sock, ok_rep, 10);
                                }
                            } else if (rcmd == RELAY_DATA) {
                                if (s.is_wg) {
                                    vpn_send_tcp_seg(s.wg_peer_idx, s.srv_ip, s.cli_ip, s.srv_port, s.cli_port,
                                                     s.srv_seq, s.cli_seq, 0x18, pl + 11, rlen);
                                    s.srv_seq += rlen;
                                } else {
                                    tcp_send_all(s.client_sock, pl + 11, rlen);
                                }
                                if (--s.recv_window <= 450) {
                                    s.recv_window += 50;
                                    send_relay_cell(RELAY_SENDME, s.stream_id, nullptr, 0);
                                }
                                if (--g_tor.circ_recv_window <= 900) {
                                    g_tor.circ_recv_window += 100;
                                    uint8_t sendme[23];
                                    sendme[0] = 1; // Authenticated SENDME v1 (Tor prop289)
                                    wr16(sendme + 1, 20);
                                    memcpy(sendme + 3, cell_digest, 20);
                                    send_relay_cell(RELAY_SENDME, 0, sendme, sizeof(sendme));
                                }
                            } else if (rcmd == RELAY_END) {
                                if (s.is_wg) {
                                    vpn_send_tcp_seg(s.wg_peer_idx, s.srv_ip, s.cli_ip, s.srv_port, s.cli_port,
                                                     s.srv_seq++, s.cli_seq, 0x11, nullptr, 0);
                                } else {
                                    g_tor.api->tcp_close(s.client_sock);
                                }
                                s.active = false;
                                s.client_sock = -1;
                            }
                            break;
                        }
                        g_tor.api->mutex_unlock(g_tor.mtx);
                    }
                }
            } else {
                g_tor.want_rebuild = true;
                break;
            }
        } else {
            g_tor.want_rebuild = true;
            break;
        }
    }

    // 2. Expire stale half-open or idle VPN streams so slots stay available
    const uint64_t now_ms = g_tor.api->uptime_ms();
    g_tor.api->mutex_lock(g_tor.mtx);
    for (unsigned i = 0; i < MaxStreams; ++i) {
        StreamSlot &s = g_tor.streams[i];
        if (!s.active || !s.is_wg) continue;
        uint64_t age = now_ms - s.last_active_ms;
        if ((!s.connected && age > 15000u) || age > 120000u) {
            uint8_t reason = 6;
            send_relay_cell(RELAY_END, s.stream_id, &reason, 1);
            s.active = false;
        }
    }
    g_tor.api->mutex_unlock(g_tor.mtx);

    // 3. Forward data from connected SOCKS5 clients into Tor circuit
    uint8_t buf[RelayPayloadMax];
    for (unsigned i = 0; i < MaxStreams; ++i) {
        StreamSlot &s = g_tor.streams[i];
        if (!s.active || !s.connected || s.is_wg) continue;
        int n = g_tor.api->tcp_recv(s.client_sock, buf, sizeof(buf), 1);
        if (n > 0) {
            g_tor.api->mutex_lock(g_tor.mtx);
            bool ok = send_relay_cell(RELAY_DATA, s.stream_id, buf, (unsigned)n);
            g_tor.api->mutex_unlock(g_tor.mtx);
            if (!ok) {
                g_tor.want_rebuild = true;
                break;
            }
        } else if (n == 0 || (n < 0 && n != PIXEL_EAGAIN)) {
            uint8_t reason = 6; // REASON_DONE
            g_tor.api->mutex_lock(g_tor.mtx);
            send_relay_cell(RELAY_END, s.stream_id, &reason, 1);
            g_tor.api->tcp_close(s.client_sock);
            s.active = false;
            s.client_sock = -1;
            g_tor.api->mutex_unlock(g_tor.mtx);
        }
    }
}

static void tor_worker_task(void *) {
    g_tor.worker_alive = true;
    unsigned retry_delay_ms = 500;
    while (!g_tor.stopping) {
        if (!g_tor.running) {
            if (g_tor.or_tcp >= 0) close_or_conn();
            retry_delay_ms = 500;
            g_tor.api->msleep(200);
            continue;
        }

        if (g_tor.mode == MODE_SOCKS5) {
            set_state("connected", "Upstream SOCKS5 relay mode active", "");
            retry_delay_ms = 500;
            g_tor.api->msleep(250);
            continue;
        }

        if (!g_tor.api->net_is_up()) {
            set_state("waiting", "Waiting for network...", nullptr);
            retry_delay_ms = 500;
            g_tor.api->msleep(500);
            continue;
        }

        if (g_tor.hop_count < 3 || g_tor.want_rebuild ||
            (g_tor.route_profile == PROFILE_ANON && g_tor.circuit_built_sec > 0 &&
             g_tor.api->uptime_sec() - g_tor.circuit_built_sec >= 600u)) {
            g_tor.want_rebuild = false;
            if (!build_circuit()) {
                set_state("waiting", "Tor circuit failed; retrying with backoff", g_tor.last_error);
                g_tor.api->msleep(retry_delay_ms);
                if (retry_delay_ms < 30000u) {
                    retry_delay_ms *= 2u;
                    if (retry_delay_ms > 30000u) retry_delay_ms = 30000u;
                }
                continue;
            }
            retry_delay_ms = 500;
        }

        pump_or_and_streams();
        if (g_tor.route_profile == PROFILE_ANON && g_tor.hop_count == 3) {
            uint64_t now_ms = g_tor.api->uptime_ms();
            if (now_ms >= g_tor.next_pad_ms) {
                g_tor.next_pad_ms = now_ms + 1500u + (rand_u32() % 2500u);
                if (rand_u32() & 1u) send_relay_cell(RELAY_DROP, 0, nullptr, 0);
                else send_cell(0, CMD_PADDING, nullptr, 0);
            }
        }
        g_tor.api->msleep(10);
    }
    close_or_conn();
    g_tor.worker_alive = false;
}

static void socks_accept_task(void *) {
    g_tor.socks_alive = true;
    while (!g_tor.stopping) {
        if (!g_tor.running) {
            if (g_tor.socks_listener >= 0) {
                g_tor.api->tcp_close(g_tor.socks_listener);
                g_tor.socks_listener = -1;
            }
            g_tor.api->msleep(200);
            continue;
        }
        if (g_tor.socks_listener < 0 && g_tor.api->net_is_up()) {
            g_tor.socks_listener = g_tor.api->tcp_listen(g_tor.socks_port, 8);
            if (g_tor.socks_listener < 0) { g_tor.api->msleep(1000); continue; }
        }
        if (g_tor.socks_listener < 0) { g_tor.api->msleep(200); continue; }

        uint8_t peer[4]{}; uint16_t pport = 0;
        int cli = g_tor.api->tcp_accept(g_tor.socks_listener, peer, &pport);
        if (cli < 0) { g_tor.api->msleep(20); continue; }

        if (g_tor.mode == MODE_SOCKS5) {
            handle_socks5_upstream(cli);
            continue;
        }

        char target[128]{};
        if (!socks5_negotiate(cli, target, sizeof(target)) || g_tor.hop_count < 3) {
            const uint8_t fail_rep[10] = {5, 1, 0, 1, 0, 0, 0, 0, 0, 0};
            tcp_send_all(cli, fail_rep, 10);
            g_tor.api->tcp_close(cli);
            continue;
        }

        bool placed = false;
        g_tor.api->mutex_lock(g_tor.mtx);
        for (unsigned i = 0; i < MaxStreams; ++i) {
            if (!g_tor.streams[i].active) {
                StreamSlot &s = g_tor.streams[i];
                s.active = true;
                s.connected = false;
                s.eof = false;
                s.stream_id = g_tor.next_stream_id++;
                if (g_tor.next_stream_id == 0) g_tor.next_stream_id = 1;
                s.client_sock = cli;
                s.recv_window = 500;
                s.send_window = 500;
                snprintf(s.target, sizeof(s.target), "%s", target);
                send_relay_cell(RELAY_BEGIN, s.stream_id,
                                (const uint8_t *)s.target, (unsigned)strlen(s.target) + 1);
                placed = true;
                break;
            }
        }
        g_tor.api->mutex_unlock(g_tor.mtx);
        if (!placed) g_tor.api->tcp_close(cli);
    }
    if (g_tor.socks_listener >= 0) {
        g_tor.api->tcp_close(g_tor.socks_listener);
        g_tor.socks_listener = -1;
    }
    g_tor.socks_alive = false;
}

// --- OS Extensions (Service, CLI, HTTP, Widget) ---

static const char *svc_state(void *) {
    return g_tor.running ? g_tor.state_str : "stopped";
}

static int svc_ctrl(void *, const char *action, char *out, unsigned cap) {
    if (strcmp(action, "start") == 0) {
        g_tor.running = true;
        set_state("starting", "Starting Tor client...", "");
        snprintf(out, cap, "Tor started (%s mode)", g_tor.mode == MODE_SOCKS5 ? "socks5" : "direct");
        return 0;
    }
    if (strcmp(action, "stop") == 0) {
        g_tor.running = false;
        set_state("stopped", "Tor stopped");
        snprintf(out, cap, "Tor stopped");
        return 0;
    }
    if (strcmp(action, "restart") == 0 || strcmp(action, "newnym") == 0) {
        g_tor.running = true;
        g_tor.want_rebuild = true;
        set_state("rebuilding", "Rebuilding 3-hop Tor circuit...", "");
        snprintf(out, cap, "Tor circuit rebuild requested");
        return 0;
    }
    snprintf(out, cap, "tor: %s (%s)", g_tor.state_str, g_tor.detail);
    return 0;
}

static int cmd_tor(void *, const char *args, char *out, unsigned cap) {
    while (*args == ' ') ++args;
    if (!*args || strcmp(args, "status") == 0) {
        g_tor.api->mutex_lock(g_tor.mtx);
        snprintf(out, cap,
                 "tor: running=%s mode=%s state=%s socks=:%u hops=%u tx=%llu rx=%llu\n%s%s%s",
                 g_tor.running ? "yes" : "no",
                 g_tor.mode == MODE_SOCKS5 ? "socks5" : "direct",
                 g_tor.state_str,
                 (unsigned)g_tor.socks_port,
                 g_tor.hop_count,
                 (unsigned long long)g_tor.bytes_tx,
                 (unsigned long long)g_tor.bytes_rx,
                 g_tor.detail,
                 g_tor.last_error[0] ? " err=" : "",
                 g_tor.last_error);
        g_tor.api->mutex_unlock(g_tor.mtx);
        return 0;
    }
    if (strcmp(args, "start") == 0 || strcmp(args, "stop") == 0 ||
        strcmp(args, "restart") == 0 || strcmp(args, "newnym") == 0) {
        return svc_ctrl(nullptr, args, out, cap);
    }
    if (strncmp(args, "mode ", 5) == 0) {
        const char *m = args + 5;
        g_tor.mode = (strcmp(m, "socks5") == 0) ? MODE_SOCKS5 : MODE_DIRECT;
        save_config();
        g_tor.want_rebuild = true;
        snprintf(out, cap, "Tor mode set to %s", g_tor.mode == MODE_SOCKS5 ? "socks5" : "direct");
        return 0;
    }
    snprintf(out, cap, "Usage: tor [status|start|stop|restart|newnym|mode direct|mode socks5]");
    return 0;
}

static int http_tor(void *, const char *method, const char *subpath,
                    const char *, const char *body, unsigned body_len,
                    char *out, unsigned *out_len, const char **content_type) {
    (void)body_len;
    unsigned cap = *out_len;
    *content_type = "application/json";
    if (strcmp(subpath, "/ui") == 0) {
        if (strcmp(method, "POST") == 0) {
            char msg[160]{};
            if (strstr(body, "action=start")) svc_ctrl(nullptr, "start", msg, sizeof(msg));
            else if (strstr(body, "action=stop")) svc_ctrl(nullptr, "stop", msg, sizeof(msg));
            else if (strstr(body, "action=newnym") || strstr(body, "action=restart")) svc_ctrl(nullptr, "newnym", msg, sizeof(msg));
            else if (strstr(body, "action=mode")) {
                g_tor.mode = (g_tor.mode == MODE_SOCKS5) ? MODE_DIRECT : MODE_SOCKS5;
                save_config();
                g_tor.want_rebuild = true;
                snprintf(msg, sizeof(msg), "Switched to %s mode", g_tor.mode == MODE_SOCKS5 ? "SOCKS5" : "Direct 3-hop");
            } else {
                bool changed = false;
                if (const char *mp = strstr(body, "mode=")) {
                    mp += 5;
                    if (strncmp(mp, "socks5", 6) == 0) { g_tor.mode = MODE_SOCKS5; changed = true; }
                    else if (strncmp(mp, "direct", 6) == 0) { g_tor.mode = MODE_DIRECT; changed = true; }
                }
                if (const char *pp = strstr(body, "route_profile=")) {
                    pp += 14;
                    if (strncmp(pp, "speed", 5) == 0) g_tor.route_profile = PROFILE_SPEED;
                    else if (strncmp(pp, "anonymous", 9) == 0) g_tor.route_profile = PROFILE_ANON;
                    else g_tor.route_profile = PROFILE_BALANCED;
                    changed = true;
                }
                if (const char *cp = strstr(body, "exit_country=")) {
                    cp += 13;
                    char cc[8]{}; unsigned ci = 0;
                    while (*cp && *cp != '&' && ci + 1 < sizeof(cc)) cc[ci++] = *cp++;
                    if (strcmp(cc, "any") == 0) g_tor.exit_country[0] = 0;
                    else snprintf(g_tor.exit_country, sizeof(g_tor.exit_country), "%s", cc);
                    changed = true;
                }
                if (const char *sp = strstr(body, "socks_port=")) {
                    unsigned v = (unsigned)atoi(sp + 11);
                    if (v >= 1024 && v <= 65535) { g_tor.socks_port = (uint16_t)v; changed = true; }
                }
                if (const char *ap = strstr(body, "auto_start=")) {
                    g_tor.auto_start = strncmp(ap + 11, "true", 4) == 0;
                    changed = true;
                }
                if (changed) {
                    save_config();
                    g_tor.want_rebuild = true;
                    snprintf(msg, sizeof(msg), "Tor configuration saved");
                } else {
                    snprintf(msg, sizeof(msg), "No changes applied");
                }
            }
            int n = snprintf(out, cap, "{\"apiVersion\":1,\"ok\":true,\"result\":\"%s\"}", msg);
            *out_len = n > 0 ? (unsigned)n : 0u;
            return 200;
        }
        g_tor.api->mutex_lock(g_tor.mtx);
        char h0[48]{}, h1[48]{}, h2[48]{};
        unsigned isess = 0, iact = 0;
        for (unsigned i = 0; i < MaxIkeSessions; ++i) {
            if (g_ike_sessions[i].used) { isess++; if (g_ike_sessions[i].esp_valid) iact++; }
        }
        if (g_tor.hop_count >= 1) snprintf(h0, sizeof(h0), "%s", g_tor.hops[0].node.nick);
        if (g_tor.hop_count >= 2) snprintf(h1, sizeof(h1), "%s", g_tor.hops[1].node.nick);
        if (g_tor.hop_count >= 3) snprintf(h2, sizeof(h2), "%s", g_tor.hops[2].node.nick);
        const char *prof = g_tor.route_profile == PROFILE_SPEED ? "speed" :
                           (g_tor.route_profile == PROFILE_ANON ? "anonymous" : "balanced");
        const char *st_tone = strcmp(g_tor.state_str, "connected") == 0 ? "ok" :
                              (strcmp(g_tor.state_str, "error") == 0 ? "err" : "warn");
        int n = snprintf(out, cap,
            "{\"apiVersion\":1,\"id\":\"tor\",\"title\":\"Tor Network\",\"category\":\"network\","
            "\"subtitle\":\"3-hop OR ntor client, SOCKS5 proxy & IKEv2 VPN\","
            "\"tabs\":["
            "{\"id\":\"overview\",\"label\":\"Overview\","
            "\"actions\":["
            "{\"id\":\"%s\",\"label\":\"%s\",\"style\":\"%s\"},"
            "{\"id\":\"newnym\",\"label\":\"New Circuit\"},"
            "{\"id\":\"mode\",\"label\":\"Toggle Mode\"},"
            "{\"id\":\"vpn_profile\",\"label\":\"Download VPN Profile\",\"style\":\"pri\"}"
            "],\"stats\":["
            "{\"label\":\"State\",\"value\":\"%s\",\"detail\":\"%s\",\"tone\":\"%s\"},"
            "{\"label\":\"Mode & SOCKS5\",\"value\":\"%s\",\"detail\":\"SOCKS5 :%u\"},"
            "{\"label\":\"3-Hop Circuit\",\"value\":\"%s -> %s -> %s\",\"detail\":\"%u ms | Exit %u KB/s\"},"
            "{\"label\":\"Traffic\",\"value\":\"TX %llu KB\",\"detail\":\"RX %llu KB\"}"
            "],\"fields\":[]},"
            "{\"id\":\"routing\",\"label\":\"Circuit & Routing\",\"actions\":[{\"id\":\"newnym\",\"label\":\"Rebuild Circuit\",\"style\":\"pri\"}],"
            "\"stats\":[{\"label\":\"Profile\",\"value\":\"%s\",\"detail\":\"Exit: %s\"}],"
            "\"fields\":["
            "{\"key\":\"route_profile\",\"label\":\"Routing Profile\",\"type\":\"select\",\"value\":\"%s\",\"options\":[\"balanced\",\"speed\",\"anonymous\"]},"
            "{\"key\":\"exit_country\",\"label\":\"Exit Country (code or any)\",\"type\":\"text\",\"value\":\"%s\"}"
            "]},"
            "{\"id\":\"vpn\",\"label\":\"IKEv2 VPN\",\"actions\":[{\"id\":\"vpn_profile\",\"label\":\"Download VPN Profile\",\"style\":\"pri\"}],"
            "\"stats\":["
            "{\"label\":\"IKEv2 Ports\",\"value\":\"500 / 4500\",\"detail\":\"NAT-T enabled\",\"tone\":\"ok\"},"
            "{\"label\":\"Sessions\",\"value\":\"%u active\",\"detail\":\"%u total\"},"
            "{\"label\":\"Server ID\",\"value\":\"pixelos.tor\",\"detail\":\"Client: pixelos-client\"}"
            "],\"fields\":[]},"
            "{\"id\":\"config\",\"label\":\"Config\",\"actions\":[],"
            "\"stats\":[],"
            "\"fields\":["
            "{\"key\":\"mode\",\"label\":\"Transport Mode\",\"type\":\"select\",\"value\":\"%s\",\"options\":[\"direct\",\"socks5\"]},"
            "{\"key\":\"socks_port\",\"label\":\"SOCKS5 Port\",\"type\":\"text\",\"value\":\"%u\"},"
            "{\"key\":\"auto_start\",\"label\":\"Auto-start on boot\",\"type\":\"select\",\"value\":\"%s\",\"options\":[\"true\",\"false\"]}"
            "]}"
            "]}",
            g_tor.running ? "stop" : "start", g_tor.running ? "Stop" : "Start", g_tor.running ? "dng" : "pri",
            g_tor.running ? g_tor.state_str : "stopped", g_tor.detail, st_tone,
            g_tor.mode == MODE_SOCKS5 ? "socks5" : "direct", (unsigned)g_tor.socks_port,
            h0[0] ? h0 : "-", h1[0] ? h1 : "-", h2[0] ? h2 : "-", g_tor.circuit_ms, g_tor.exit_bw_kbps,
            (unsigned long long)((g_tor.bytes_tx + g_tor.vpn_tx_bytes) / 1024u),
            (unsigned long long)((g_tor.bytes_rx + g_tor.vpn_rx_bytes) / 1024u),
            prof, g_tor.exit_country[0] ? g_tor.exit_country : "any",
            prof, g_tor.exit_country[0] ? g_tor.exit_country : "any",
            iact, isess,
            g_tor.mode == MODE_SOCKS5 ? "socks5" : "direct",
            (unsigned)g_tor.socks_port,
            g_tor.auto_start ? "true" : "false");
        g_tor.api->mutex_unlock(g_tor.mtx);
        *out_len = n > 0 ? (unsigned)n : 0u;
        return 200;
    }

    if (strcmp(subpath, "/ikev2_profile") == 0) {
        int n = snprintf(out, cap,
                 "{\"apiVersion\":1,\"ok\":true,\"psk\":\"%s\",\"serverId\":\"pixelos.tor\","
                 "\"clientId\":\"pixelos-client\",\"ikePort\":500,\"nattPort\":4500,"
                 "\"address\":\"10.66.0.2\",\"dns\":\"10.66.0.1\"}",
                 g_tor.ike_psk);
        *out_len = n > 0 ? (unsigned)n : 0u;
        return 200;
    }

    if (strcmp(subpath, "/status") == 0 || strcmp(subpath, "/") == 0) {
        g_tor.api->mutex_lock(g_tor.mtx);
        char h0[48]{}, h1[48]{}, h2[48]{};
        unsigned isess = 0, iact = 0;
        for (unsigned i = 0; i < MaxIkeSessions; ++i) {
            if (g_ike_sessions[i].used) { isess++; if (g_ike_sessions[i].esp_valid) iact++; }
        }
        if (g_tor.hop_count >= 1) snprintf(h0, sizeof(h0), "%s (%u.%u.%u.%u:%u)", g_tor.hops[0].node.nick, g_tor.hops[0].node.ip[0], g_tor.hops[0].node.ip[1], g_tor.hops[0].node.ip[2], g_tor.hops[0].node.ip[3], (unsigned)g_tor.hops[0].node.or_port);
        if (g_tor.hop_count >= 2) snprintf(h1, sizeof(h1), "%s (%u.%u.%u.%u:%u)", g_tor.hops[1].node.nick, g_tor.hops[1].node.ip[0], g_tor.hops[1].node.ip[1], g_tor.hops[1].node.ip[2], g_tor.hops[1].node.ip[3], (unsigned)g_tor.hops[1].node.or_port);
        if (g_tor.hop_count >= 3) snprintf(h2, sizeof(h2), "%s (%u.%u.%u.%u:%u)", g_tor.hops[2].node.nick, g_tor.hops[2].node.ip[0], g_tor.hops[2].node.ip[1], g_tor.hops[2].node.ip[2], g_tor.hops[2].node.ip[3], (unsigned)g_tor.hops[2].node.or_port);
        char countries_json[1024]{};
        unsigned co = 0;
        countries_json[co++] = '[';
        char seen_cc[16][4]{};
        unsigned n_seen = 0;
        for (unsigned i = 0; i < g_tor.exit_choice_count && n_seen < 16 && co + 64 < sizeof(countries_json); ++i) {
            const char *cc = g_tor.exit_choices[i].country;
            if (!cc[0]) continue;
            bool dup = false;
            for (unsigned j = 0; j < n_seen; ++j) {
                if (strcmp(seen_cc[j], cc) == 0) { dup = true; break; }
            }
            if (dup) continue;
            snprintf(seen_cc[n_seen++], 4, "%s", cc);
            unsigned cnt = 0;
            for (unsigned k = 0; k < g_tor.exit_choice_count; ++k) {
                if (strcmp(g_tor.exit_choices[k].country, cc) == 0) ++cnt;
            }
            int k = snprintf(countries_json + co, sizeof(countries_json) - co,
                             "%s{\"code\":\"%s\",\"name\":\"%s\",\"count\":%u}",
                             n_seen > 1 ? "," : "", cc,
                             g_tor.exit_choices[i].country_name[0] ? g_tor.exit_choices[i].country_name : cc,
                             cnt);
            if (k > 0) co += (unsigned)k;
        }
        countries_json[co++] = ']';
        countries_json[co] = 0;
        const char *prof = g_tor.route_profile == PROFILE_SPEED ? "speed" :
                           (g_tor.route_profile == PROFILE_ANON ? "anonymous" : "balanced");
        int n = snprintf(out, cap,
                 "{\"apiVersion\":1,\"running\":%s,\"mode\":\"%s\",\"state\":\"%s\","
                 "\"detail\":\"%s\",\"lastError\":\"%s\",\"socksPort\":%u,\"ikePort\":500,\"nattPort\":4500,"
                 "\"ikeSessions\":%u,\"ikeActive\":%u,"
                 "\"upstreamHost\":\"%s\",\"upstreamPort\":%u,\"hopCount\":%u,"
                 "\"hops\":[\"%s\",\"%s\",\"%s\"],\"routeProfile\":\"%s\","
                 "\"exitCountry\":\"%s\",\"countries\":%s,\"circuitMs\":%u,\"exitBw\":%u,"
                 "\"bytesTx\":%llu,\"bytesRx\":%llu}",
                 g_tor.running ? "true" : "false",
                 g_tor.mode == MODE_SOCKS5 ? "socks5" : "direct",
                 g_tor.state_str, g_tor.detail, g_tor.last_error,
                 (unsigned)g_tor.socks_port, isess, iact,
                 g_tor.upstream_host, (unsigned)g_tor.upstream_port,
                 g_tor.hop_count, h0, h1, h2,
                 prof,
                 g_tor.exit_country[0] ? g_tor.exit_country : "any",
                 countries_json,
                 g_tor.circuit_ms, g_tor.exit_bw_kbps,
                 (unsigned long long)(g_tor.bytes_tx + g_tor.vpn_tx_bytes),
                 (unsigned long long)(g_tor.bytes_rx + g_tor.vpn_rx_bytes));
        g_tor.api->mutex_unlock(g_tor.mtx);
        *out_len = n > 0 ? (unsigned)n : 0u;
        return 200;
    }

    if (strcmp(method, "POST") == 0 && strcmp(subpath, "/control") == 0) {
        char msg[160]{};
        if (strstr(body, "action=start")) svc_ctrl(nullptr, "start", msg, sizeof(msg));
        else if (strstr(body, "action=stop")) svc_ctrl(nullptr, "stop", msg, sizeof(msg));
        else if (strstr(body, "action=restart") || strstr(body, "action=newnym")) svc_ctrl(nullptr, "newnym", msg, sizeof(msg));
        else if (strstr(body, "mode=socks5")) {
            g_tor.mode = MODE_SOCKS5;
            save_config();
            snprintf(msg, sizeof(msg), "Switched to upstream SOCKS5 mode");
        } else if (strstr(body, "mode=direct")) {
            g_tor.mode = MODE_DIRECT;
            save_config();
            g_tor.want_rebuild = true;
            snprintf(msg, sizeof(msg), "Switched to direct 3-hop Tor OR mode");
        } else if (const char *cp = strstr(body, "country=")) {
            cp += 8;
            char cc[8]{};
            unsigned ci = 0;
            while (*cp && *cp != '&' && ci + 1 < sizeof(cc)) cc[ci++] = *cp++;
            cc[ci] = 0;
            if (strcmp(cc, "any") == 0) g_tor.exit_country[0] = 0;
            else snprintf(g_tor.exit_country, sizeof(g_tor.exit_country), "%s", cc);
            save_config();
            g_tor.want_rebuild = true;
            snprintf(msg, sizeof(msg), "Exit country set to %s", cc[0] ? cc : "any");
        } else if (const char *pp = strstr(body, "profile=")) {
            pp += 8;
            char pr[16]{};
            unsigned pi = 0;
            while (*pp && *pp != '&' && pi + 1 < sizeof(pr)) pr[pi++] = *pp++;
            pr[pi] = 0;
            if (strcmp(pr, "speed") == 0) g_tor.route_profile = PROFILE_SPEED;
            else if (strcmp(pr, "anonymous") == 0) g_tor.route_profile = PROFILE_ANON;
            else g_tor.route_profile = PROFILE_BALANCED;
            save_config();
            g_tor.want_rebuild = true;
            snprintf(msg, sizeof(msg), "Routing profile set to %s", pr);
        } else {
            snprintf(msg, sizeof(msg), "Unknown Tor control action");
        }
        int n = snprintf(out, cap, "{\"apiVersion\":1,\"ok\":true,\"result\":\"%s\"}", msg);
        *out_len = n > 0 ? (unsigned)n : 0u;
        return 200;
    }

    int n = snprintf(out, cap, "{\"apiVersion\":1,\"error\":\"not found\"}");
    *out_len = n > 0 ? (unsigned)n : 0u;
    return 404;
}

static int widget_tor(void *, char *out_json, unsigned cap) {
    g_tor.api->mutex_lock(g_tor.mtx);
    snprintf(out_json, cap,
             "{\"state\":\"%s\",\"mode\":\"%s\",\"hops\":%u,\"socksPort\":%u,\"tx\":%llu,\"rx\":%llu}",
             g_tor.running ? g_tor.state_str : "stopped",
             g_tor.mode == MODE_SOCKS5 ? "socks5" : "direct",
             g_tor.hop_count,
             (unsigned)g_tor.socks_port,
             (unsigned long long)g_tor.bytes_tx,
             (unsigned long long)g_tor.bytes_rx);
    g_tor.api->mutex_unlock(g_tor.mtx);
    return 0;
}

static const PixelModuleDesc kDesc = {
    PIXEL_MODULE_ABI_VERSION,
    "tor",
    "1.0.0",
    "network",
    "Standalone Tor OR v3/v4 3-hop ntor client & SOCKS5 proxy",
    ""
};

} // namespace

extern "C" {

__attribute__((visibility("default")))
const PixelModuleDesc *pixel_module_describe(void) {
    return &kDesc;
}

__attribute__((visibility("default")))
int pixel_module_init(const PixelHostApi *api, PixelModuleHandle mod, const char *mod_dir) {
    memset(&g_tor, 0, sizeof(g_tor));
    g_tor.api = api;
    g_tor.mod = mod;
    g_tor.or_tcp = -1;
    g_tor.or_tls = -1;
    g_tor.socks_listener = -1;
    g_tor.ike_udp_500 = -1;
    g_tor.ike_udp_4500 = -1;
    g_tor.next_stream_id = 1;
    snprintf(g_tor.mod_dir, sizeof(g_tor.mod_dir), "%s", mod_dir ? mod_dir : "/opt/modules/tor");
    g_tor.mtx = api->mutex_create();

    load_config();
    load_pinned_guard();
    ike_load_or_create_psk();
    g_tor.running = g_tor.auto_start;
    set_state(g_tor.running ? "starting" : "stopped",
              g_tor.running ? "Tor + IKEv2 VPN initialized" : "Tor stopped");

    api->register_command(mod, "tor", "Tor client control (status|start|stop|newnym|mode)", cmd_tor, nullptr);
    api->register_service(mod, "tor", "Tor 3-hop OR / IKEv2 VPN / SOCKS5", svc_state, svc_ctrl, nullptr);
    api->register_http_route(mod, "/api/v1/ext/tor", http_tor, nullptr);
    api->register_widget(mod, "tor", "Tor Network", widget_tor, nullptr);

    api->task_spawn(tor_worker_task, nullptr, 32768, "mod-tor-or");
    api->task_spawn(socks_accept_task, nullptr, 16384, "mod-tor-socks");
    api->task_spawn(ike_worker_task, nullptr, 24576, "mod-tor-ikev2");
    api->log("INFO", "tor", "Tor C++ module loaded");
    return 0;
}

__attribute__((visibility("default")))
void pixel_module_deinit(PixelModuleHandle) {
    g_tor.stopping = true;
    g_tor.running = false;
    for (int i = 0; i < 240 && (g_tor.worker_alive || g_tor.socks_alive || g_tor.ike_alive); ++i) {
        g_tor.api->msleep(25);
    }
    if (!g_tor.worker_alive && !g_tor.socks_alive && !g_tor.ike_alive && g_tor.mtx) {
        g_tor.api->mutex_destroy(g_tor.mtx);
        g_tor.mtx = nullptr;
    }
}

} // extern "C"
