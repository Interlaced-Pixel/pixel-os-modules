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
constexpr unsigned MaxStreams = 8;

enum TorMode { MODE_DIRECT = 0, MODE_SOCKS5 = 1 };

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
    {"moria1",    {128, 31, 0, 34},   9231},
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
    // WireGuard virtual TCP state
    int wg_peer_idx;
    uint8_t cli_ip[4];
    uint8_t srv_ip[4];
    uint16_t cli_port;
    uint16_t srv_port;
    uint32_t cli_seq;
    uint32_t srv_seq;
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

    // WireGuard VPN (:51820)
    int wg_udp;
    uint16_t wg_port;
    volatile bool wg_alive;
    uint8_t wg_priv[32];
    uint8_t wg_pub[32];
    uint64_t wg_rx_bytes;
    uint64_t wg_tx_bytes;
};

static TorState g_tor;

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

static void b64_encode(const uint8_t *in, unsigned len, char *out) {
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

// --- WireGuard Crypto (BLAKE2s + ChaCha20-Poly1305) ---

static uint32_t ror32(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }
static uint32_t rol32(uint32_t x, int n) { return (x << n) | (x >> (32 - n)); }
static uint32_t rd32_le(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static uint64_t rd64_le(const uint8_t *p) {
    return (uint64_t)rd32_le(p) | ((uint64_t)rd32_le(p + 4) << 32);
}
static void wr32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}
static void wr64_le(uint8_t *p, uint64_t v) {
    wr32_le(p, (uint32_t)v); wr32_le(p + 4, (uint32_t)(v >> 32));
}

struct Blake2sCtx {
    uint32_t h[8];
    uint32_t t[2];
    uint8_t buf[64];
    unsigned c;
    unsigned outlen;
};

static void blake2s_compress(Blake2sCtx *S, bool last) {
    static const uint32_t iv[8] = {
        0x6A09E667u, 0xBB67AE85u, 0x3C6EF372u, 0xA54FF53Au,
        0x510E527Fu, 0x9B05688Cu, 0x1F83D9ABu, 0x5BE0CD19u
    };
    static const uint8_t sig[10][16] = {
        {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15},{14,10,4,8,9,15,13,6,1,12,0,2,11,7,5,3},
        {11,8,12,0,5,2,15,13,10,14,3,6,7,1,9,4},{7,9,3,1,13,12,11,14,2,6,5,10,4,0,15,8},
        {9,0,5,7,2,4,10,15,14,1,11,12,6,8,3,13},{2,12,6,10,0,11,8,3,4,13,7,5,15,14,1,9},
        {12,5,1,15,14,13,4,10,0,7,6,3,9,2,8,11},{13,11,7,14,12,1,3,9,5,0,15,4,8,6,2,10},
        {6,15,14,9,11,3,0,8,12,2,13,7,1,4,10,5},{10,2,8,4,7,6,1,5,15,11,9,14,3,12,13,0}
    };
    uint32_t v[16], m[16];
    for (int i = 0; i < 8; ++i) { v[i] = S->h[i]; v[i + 8] = iv[i]; }
    v[12] ^= S->t[0]; v[13] ^= S->t[1];
    if (last) v[14] = ~v[14];
    for (int i = 0; i < 16; ++i) m[i] = rd32_le(S->buf + i * 4);
    auto G = [&](int a, int b, int c, int d, uint32_t x, uint32_t y) {
        v[a] += v[b] + x; v[d] = ror32(v[d] ^ v[a], 16);
        v[c] += v[d];     v[b] = ror32(v[b] ^ v[c], 12);
        v[a] += v[b] + y; v[d] = ror32(v[d] ^ v[a], 8);
        v[c] += v[d];     v[b] = ror32(v[b] ^ v[c], 7);
    };
    for (int r = 0; r < 10; ++r) {
        G(0,4,8,12,  m[sig[r][0]],  m[sig[r][1]]);  G(1,5,9,13,  m[sig[r][2]],  m[sig[r][3]]);
        G(2,6,10,14, m[sig[r][4]],  m[sig[r][5]]);  G(3,7,11,15, m[sig[r][6]],  m[sig[r][7]]);
        G(0,5,10,15, m[sig[r][8]],  m[sig[r][9]]);  G(1,6,11,12, m[sig[r][10]], m[sig[r][11]]);
        G(2,7,8,13,  m[sig[r][12]], m[sig[r][13]]); G(3,4,9,14,  m[sig[r][14]], m[sig[r][15]]);
    }
    for (int i = 0; i < 8; ++i) S->h[i] ^= v[i] ^ v[i + 8];
}

static void blake2s_init(Blake2sCtx *S, unsigned outlen, const void *key, unsigned keylen) {
    static const uint32_t iv[8] = {
        0x6A09E667u, 0xBB67AE85u, 0x3C6EF372u, 0xA54FF53Au,
        0x510E527Fu, 0x9B05688Cu, 0x1F83D9ABu, 0x5BE0CD19u
    };
    memset(S, 0, sizeof(*S));
    S->outlen = outlen;
    for (int i = 0; i < 8; ++i) S->h[i] = iv[i];
    S->h[0] ^= 0x01010000u ^ (keylen << 8) ^ outlen;
    if (keylen > 0) {
        memcpy(S->buf, key, keylen);
        S->c = 64;
    }
}

static void blake2s_update(Blake2sCtx *S, const void *in, unsigned inlen) {
    const uint8_t *p = (const uint8_t *)in;
    for (unsigned i = 0; i < inlen; ++i) {
        if (S->c == 64) {
            S->t[0] += 64;
            if (S->t[0] < 64) S->t[1]++;
            blake2s_compress(S, false);
            S->c = 0;
        }
        S->buf[S->c++] = p[i];
    }
}

static void blake2s_final(Blake2sCtx *S, uint8_t *out) {
    S->t[0] += S->c;
    if (S->t[0] < S->c) S->t[1]++;
    while (S->c < 64) S->buf[S->c++] = 0;
    blake2s_compress(S, true);
    uint8_t tmp[32];
    for (int i = 0; i < 8; ++i) wr32_le(tmp + i * 4, S->h[i]);
    memcpy(out, tmp, S->outlen);
}

static void blake2s(const void *in, unsigned len, uint8_t *out, unsigned outlen = 32, const void *key = nullptr, unsigned keylen = 0) {
    Blake2sCtx S;
    blake2s_init(&S, outlen, key, keylen);
    if (in && len) blake2s_update(&S, in, len);
    blake2s_final(&S, out);
}

static void hmac_blake2s(const uint8_t *key, unsigned klen, const uint8_t *d, unsigned dlen, uint8_t out[32]) {
    uint8_t k[64]{};
    if (klen > 64) blake2s(key, klen, k, 32);
    else memcpy(k, key, klen);
    uint8_t pad[64];
    for (int i = 0; i < 64; ++i) pad[i] = k[i] ^ 0x36;
    Blake2sCtx S;
    blake2s_init(&S, 32, nullptr, 0);
    blake2s_update(&S, pad, 64);
    if (d && dlen) blake2s_update(&S, d, dlen);
    uint8_t inner[32];
    blake2s_final(&S, inner);
    for (int i = 0; i < 64; ++i) pad[i] = k[i] ^ 0x5c;
    blake2s_init(&S, 32, nullptr, 0);
    blake2s_update(&S, pad, 64);
    blake2s_update(&S, inner, 32);
    blake2s_final(&S, out);
}

static void wg_kdf(const uint8_t c[32], const uint8_t *in, unsigned inlen, uint8_t *t1, uint8_t *t2, uint8_t *t3) {
    uint8_t prk[32];
    hmac_blake2s(c, 32, in, inlen, prk);
    uint8_t b1 = 1;
    hmac_blake2s(prk, 32, &b1, 1, t1);
    if (t2) {
        uint8_t m2[33]; memcpy(m2, t1, 32); m2[32] = 2;
        hmac_blake2s(prk, 32, m2, 33, t2);
        if (t3) {
            uint8_t m3[33]; memcpy(m3, t2, 32); m3[32] = 3;
            hmac_blake2s(prk, 32, m3, 33, t3);
        }
    }
}

static void chacha20_block(const uint8_t key[32], uint32_t ctr, const uint8_t nonce[12], uint8_t out[64]) {
    uint32_t st[16] = {
        0x61707865u, 0x3320646eu, 0x79622d32u, 0x6b206574u,
        rd32_le(key), rd32_le(key + 4), rd32_le(key + 8), rd32_le(key + 12),
        rd32_le(key + 16), rd32_le(key + 20), rd32_le(key + 24), rd32_le(key + 28),
        ctr, rd32_le(nonce), rd32_le(nonce + 4), rd32_le(nonce + 8)
    };
    uint32_t x[16];
    memcpy(x, st, sizeof(x));
    auto QR = [&](int a, int b, int c, int d) {
        x[a] += x[b]; x[d] = rol32(x[d] ^ x[a], 16);
        x[c] += x[d]; x[b] = rol32(x[b] ^ x[c], 12);
        x[a] += x[b]; x[d] = rol32(x[d] ^ x[a], 8);
        x[c] += x[d]; x[b] = rol32(x[b] ^ x[c], 7);
    };
    for (int i = 0; i < 10; ++i) {
        QR(0,4,8,12); QR(1,5,9,13); QR(2,6,10,14); QR(3,7,11,15);
        QR(0,5,10,15); QR(1,6,11,12); QR(2,7,8,13); QR(3,4,9,14);
    }
    for (int i = 0; i < 16; ++i) wr32_le(out + i * 4, x[i] + st[i]);
}

static void chacha20_xor(const uint8_t key[32], uint32_t ctr, const uint8_t nonce[12], const uint8_t *in, uint8_t *out, unsigned len) {
    uint8_t blk[64];
    for (unsigned off = 0; off < len; off += 64, ++ctr) {
        chacha20_block(key, ctr, nonce, blk);
        unsigned take = (len - off) < 64 ? (len - off) : 64;
        for (unsigned i = 0; i < take; ++i) out[off + i] = in[off + i] ^ blk[i];
    }
}

static void poly1305_mac(const uint8_t key[32], const uint8_t *aad, unsigned alen,
                         const uint8_t *ct, unsigned clen, uint8_t tag[16]) {
    uint32_t r0 = rd32_le(key)      & 0x0fffffffu;
    uint32_t r1 = rd32_le(key + 4)  & 0x0ffffffcu;
    uint32_t r2 = rd32_le(key + 8)  & 0x0ffffffcu;
    uint32_t r3 = rd32_le(key + 12) & 0x0ffffffcu;
    uint64_t h0 = 0, h1 = 0, h2 = 0, h3 = 0, h4 = 0;
    uint64_t s1 = r1 * 5ULL, s2 = r2 * 5ULL, s3 = r3 * 5ULL;
    auto block = [&](const uint8_t *b, unsigned n, bool pad1) {
        uint8_t tmp[16]{};
        memcpy(tmp, b, n);
        if (n < 16 && pad1) tmp[n] = 1;
        h0 += rd32_le(tmp) & 0x3ffffffu;
        h1 += (rd32_le(tmp + 3) >> 2) & 0x3ffffffu;
        h2 += (rd32_le(tmp + 6) >> 4) & 0x3ffffffu;
        h3 += (rd32_le(tmp + 9) >> 6) & 0x3ffffffu;
        h4 += (rd32_le(tmp + 12) >> 8) | ((n == 16 || !pad1) ? (1u << 24) : 0u);
        (void)s1; (void)s2; (void)s3; (void)r0;
    };
    (void)block;
    // Use 32-bit 5-limb Poly1305 (26-bit limbs)
    uint32_t pr0 = rd32_le(key) & 0x3ffffffu;
    uint32_t pr1 = (rd32_le(key + 3) >> 2) & 0x3ffff03u;
    uint32_t pr2 = (rd32_le(key + 6) >> 4) & 0x3ffc0ffu;
    uint32_t pr3 = (rd32_le(key + 9) >> 6) & 0x3f03fffu;
    uint32_t pr4 = (rd32_le(key + 12) >> 8) & 0x00fffffu;
    uint32_t ps1 = pr1 * 5u, ps2 = pr2 * 5u, ps3 = pr3 * 5u, ps4 = pr4 * 5u;
    h0 = h1 = h2 = h3 = h4 = 0;
    auto feed = [&](const uint8_t *p, unsigned len) {
        for (unsigned off = 0; off < len; off += 16) {
            uint8_t blk[17]{};
            unsigned take = (len - off) < 16 ? (len - off) : 16;
            memcpy(blk, p + off, take);
            blk[take] = 1;
            h0 += rd32_le(blk) & 0x3ffffffu;
            h1 += (rd32_le(blk + 3) >> 2) & 0x3ffffffu;
            h2 += (rd32_le(blk + 6) >> 4) & 0x3ffffffu;
            h3 += (rd32_le(blk + 9) >> 6) & 0x3ffffffu;
            h4 += (rd32_le(blk + 12) >> 8) | ((uint32_t)blk[16] << 24);
            uint64_t d0 = h0*pr0 + h1*ps4 + h2*ps3 + h3*ps2 + h4*ps1;
            uint64_t d1 = h0*pr1 + h1*pr0 + h2*ps4 + h3*ps3 + h4*ps2;
            uint64_t d2 = h0*pr2 + h1*pr1 + h2*pr0 + h3*ps4 + h4*ps3;
            uint64_t d3 = h0*pr3 + h1*pr2 + h2*pr1 + h3*pr0 + h4*ps4;
            uint64_t d4 = h0*pr4 + h1*pr3 + h2*pr2 + h3*pr1 + h4*pr0;
            uint64_t c = d0 >> 26; h0 = d0 & 0x3ffffffu; d1 += c;
            c = d1 >> 26; h1 = d1 & 0x3ffffffu; d2 += c;
            c = d2 >> 26; h2 = d2 & 0x3ffffffu; d3 += c;
            c = d3 >> 26; h3 = d3 & 0x3ffffffu; d4 += c;
            c = d4 >> 26; h4 = d4 & 0x3ffffffu; h0 += c * 5u;
            c = h0 >> 26; h0 &= 0x3ffffffu; h1 += c;
        }
    };
    auto pad16 = [&](unsigned len) {
        uint8_t z[16]{};
        if (len & 15u) feed(z, 16u - (len & 15u));
    };
    if (alen) { feed(aad, alen); pad16(alen); }
    if (clen) { feed(ct, clen); pad16(clen); }
    uint8_t lens[16];
    wr64_le(lens, alen); wr64_le(lens + 8, clen);
    feed(lens, 16);

    uint64_t c = h1 >> 26; h1 &= 0x3ffffffu; h2 += c;
    c = h2 >> 26; h2 &= 0x3ffffffu; h3 += c;
    c = h3 >> 26; h3 &= 0x3ffffffu; h4 += c;
    c = h4 >> 26; h4 &= 0x3ffffffu; h0 += c * 5u;
    c = h0 >> 26; h0 &= 0x3ffffffu; h1 += c;
    uint64_t g0 = h0 + 5u; c = g0 >> 26; g0 &= 0x3ffffffu;
    uint64_t g1 = h1 + c;  c = g1 >> 26; g1 &= 0x3ffffffu;
    uint64_t g2 = h2 + c;  c = g2 >> 26; g2 &= 0x3ffffffu;
    uint64_t g3 = h3 + c;  c = g3 >> 26; g3 &= 0x3ffffffu;
    uint64_t g4 = h4 + c - (1ULL << 26);
    uint64_t mask = (g4 >> 63) - 1ULL;
    h0 = (h0 & ~mask) | (g0 & mask); h1 = (h1 & ~mask) | (g1 & mask);
    h2 = (h2 & ~mask) | (g2 & mask); h3 = (h3 & ~mask) | (g3 & mask);
    h4 = (h4 & ~mask) | (g4 & mask);
    uint64_t f0 = (h0 | (h1 << 26)) + rd32_le(key + 16);
    uint64_t f1 = ((h1 >> 6) | (h2 << 20)) + rd32_le(key + 20) + (f0 >> 32);
    uint64_t f2 = ((h2 >> 12) | (h3 << 14)) + rd32_le(key + 24) + (f1 >> 32);
    uint64_t f3 = ((h3 >> 18) | (h4 << 8)) + rd32_le(key + 28) + (f2 >> 32);
    wr32_le(tag, (uint32_t)f0); wr32_le(tag + 4, (uint32_t)f1);
    wr32_le(tag + 8, (uint32_t)f2); wr32_le(tag + 12, (uint32_t)f3);
}

static void wg_aead_encrypt(const uint8_t key[32], uint64_t counter, const uint8_t *aad, unsigned alen,
                            const uint8_t *pt, unsigned len, uint8_t *ct_and_tag) {
    uint8_t nonce[12]{}; wr64_le(nonce + 4, counter);
    uint8_t poly_key[64];
    chacha20_block(key, 0, nonce, poly_key);
    if (len) chacha20_xor(key, 1, nonce, pt, ct_and_tag, len);
    poly1305_mac(poly_key, aad, alen, ct_and_tag, len, ct_and_tag + len);
}

static bool wg_aead_decrypt(const uint8_t key[32], uint64_t counter, const uint8_t *aad, unsigned alen,
                            const uint8_t *ct_and_tag, unsigned total_len, uint8_t *pt) {
    if (total_len < 16) return false;
    unsigned clen = total_len - 16;
    uint8_t nonce[12]{}; wr64_le(nonce + 4, counter);
    uint8_t poly_key[64], tag[16];
    chacha20_block(key, 0, nonce, poly_key);
    poly1305_mac(poly_key, aad, alen, ct_and_tag, clen, tag);
    uint8_t diff = 0;
    for (int i = 0; i < 16; ++i) diff |= tag[i] ^ ct_and_tag[clen + i];
    if (diff != 0) return false;
    if (clen) chacha20_xor(key, 1, nonce, ct_and_tag, pt, clen);
    return true;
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
            }
        }
        if (!nl) break;
        cur = nl + 1;
    }
}

static void save_config() {
    char path[128];
    snprintf(path, sizeof(path), "%s/config.conf", g_tor.mod_dir);
    char buf[256];
    int n = snprintf(buf, sizeof(buf),
                     "mode=%s\nsocks_port=%u\nupstream_host=%s\nupstream_port=%u\nauto_start=%d\n",
                     g_tor.mode == MODE_SOCKS5 ? "socks5" : "direct",
                     (unsigned)g_tor.socks_port,
                     g_tor.upstream_host,
                     (unsigned)g_tor.upstream_port,
                     g_tor.auto_start ? 1 : 0);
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
    RelayNode *mids;
    unsigned n_mids;
    RelayNode *exits;
    unsigned n_exits;
    RelayNode cur;
    bool have_r;
    bool fast_valid;
    bool flag_guard;
    bool flag_exit;
};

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
        cs->fast_valid = has_fast && has_run && has_val;
        cs->flag_guard = strstr(line, " Guard") != nullptr;
        cs->flag_exit = strstr(line, " Exit") != nullptr && strstr(line, " BadExit") == nullptr;
    } else if (cs->have_r && cs->fast_valid && strncmp(line, "p ", 2) == 0) {
        bool exit_ok = cs->flag_exit && strncmp(line, "p accept ", 9) == 0 &&
                       (strstr(line, "80") != nullptr || strstr(line, "443") != nullptr);
        if (cs->flag_guard && cs->n_guards < MaxRelayCandidates) {
            cs->cur.is_guard = true;
            cs->guards[cs->n_guards++] = cs->cur;
        } else if (exit_ok && cs->n_exits < MaxRelayCandidates) {
            cs->cur.is_exit = true;
            cs->exits[cs->n_exits++] = cs->cur;
        } else if (!cs->flag_exit && cs->n_mids < MaxRelayCandidates) {
            cs->mids[cs->n_mids++] = cs->cur;
        }
        cs->have_r = false;
        if (cs->n_guards >= 12 && cs->n_mids >= 12 && cs->n_exits >= 12) return false;
    }
    return true;
}

struct DescScan {
    RelayNode *targets[3];
    int cur_idx;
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
    }
    return true;
}

static uint32_t rand_u32() {
    uint32_t v = 0;
    g_tor.api->random_bytes(&v, sizeof(v));
    return v;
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

    out_hops[0] = guards[rand_u32() % cs.n_guards];
    out_hops[1] = mids[rand_u32() % cs.n_mids];
    out_hops[2] = exits[rand_u32() % cs.n_exits];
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

    set_state("bootstrapping", "Fetching relay ntor keys...");
    for (unsigned a = 0; a < sizeof(kDirAuths) / sizeof(kDirAuths[0]); ++a) {
        const DirAuthority &da = kDirAuths[(start_da + a) % (sizeof(kDirAuths) / sizeof(kDirAuths[0]))];
        if (fetch_dir_http(da, dpath, on_desc_line, &ds) &&
            out_hops[0].has_ntor && out_hops[1].has_ntor && out_hops[2].has_ntor) {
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
    if (!g_tor.api->x25519_keygen(priv, pub)) return false;
    memcpy(out84, node.id, 20);
    memcpy(out84 + 20, node.ntor_key, 32);
    memcpy(out84 + 52, pub, 32);
    return true;
}

static bool ntor_finish(const RelayNode &node, const uint8_t priv[32], const uint8_t pub[32],
                        const uint8_t created64[64], HopCrypto &hop) {
    static const char kProtoId[] = "tor-ntor-curve25519-sha256-1";
    static const char kTVerify[] = "tor-ntor-curve25519-sha256-1:verify";
    static const char kTMac[]    = "tor-ntor-curve25519-sha256-1:mac";
    static const char kTKey[]    = "tor-ntor-curve25519-sha256-1:key_extract";
    static const char kMExpand[] = "tor-ntor-curve25519-sha256-1:key_expand";

    const uint8_t *Y = created64;
    const uint8_t *auth = created64 + 32;
    uint8_t xy[32], xb[32];
    if (!g_tor.api->x25519_shared(priv, Y, xy)) return false;
    if (!g_tor.api->x25519_shared(priv, node.ntor_key, xb)) return false;

    uint8_t secret_input[32 + 32 + 20 + 32 + 32 + 32 + 28];
    unsigned off = 0;
    memcpy(secret_input + off, xy, 32); off += 32;
    memcpy(secret_input + off, xb, 32); off += 32;
    memcpy(secret_input + off, node.id, 20); off += 20;
    memcpy(secret_input + off, node.ntor_key, 32); off += 32;
    memcpy(secret_input + off, pub, 32); off += 32;
    memcpy(secret_input + off, Y, 32); off += 32;
    memcpy(secret_input + off, kProtoId, 28); off += 28;

    uint8_t verify[32];
    if (!g_tor.api->hmac_sha256(kTVerify, sizeof(kTVerify) - 1, secret_input, off, verify)) return false;

    uint8_t auth_input[32 + 20 + 32 + 32 + 32 + 28 + 6];
    unsigned aoff = 0;
    memcpy(auth_input + aoff, verify, 32); aoff += 32;
    memcpy(auth_input + aoff, node.id, 20); aoff += 20;
    memcpy(auth_input + aoff, node.ntor_key, 32); aoff += 32;
    memcpy(auth_input + aoff, Y, 32); aoff += 32;
    memcpy(auth_input + aoff, pub, 32); aoff += 32;
    memcpy(auth_input + aoff, kProtoId, 28); aoff += 28;
    memcpy(auth_input + aoff, "Server", 6); aoff += 6;

    uint8_t expected_auth[32];
    if (!g_tor.api->hmac_sha256(kTMac, sizeof(kTMac) - 1, auth_input, aoff, expected_auth)) return false;
    if (memcmp(expected_auth, auth, 32) != 0) return false;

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

static bool decrypt_relay_cell(uint8_t payload[509], uint8_t *out_rcmd, uint16_t *out_sid, uint16_t *out_len) {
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
                return *out_len <= RelayPayloadMax;
            }
            memcpy(payload + 5, saved_dig, 4);
        }
    }
    return false;
}

static bool build_circuit() {
    close_or_conn();
    RelayNode chosen[3]{};
    if (!select_three_hops(chosen)) return false;

    set_state("connecting", "Connecting TLS to Tor guard...");
    g_tor.or_tcp = g_tor.api->tcp_connect(chosen[0].ip, chosen[0].or_port, 8000);
    if (g_tor.or_tcp < 0) {
        set_state("error", "Guard TCP connect failed", chosen[0].nick);
        return false;
    }
    g_tor.api->tcp_set_timeout(g_tor.or_tcp, 10000, 5000);
    g_tor.or_tls = g_tor.api->tls_connect(g_tor.or_tcp, nullptr, false);
    if (g_tor.or_tls < 0) {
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

    // Send NETINFO reply
    uint8_t ni[509]{};
    wr32(ni, 0); // timestamp
    ni[4] = 4; ni[5] = 4; memcpy(ni + 6, chosen[0].ip, 4);
    ni[10] = 1; ni[11] = 4; ni[12] = 4;
    PixelHostNetInfo ninfo{};
    if (g_tor.api->net_info(&ninfo)) memcpy(ni + 13, ninfo.ip, 4);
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
            if (!recv_cell(&cid, &cmd, pl, 8000)) break;
            if (cmd == CMD_PADDING || cmd == CMD_VPADDING) continue;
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
    char det[128];
    snprintf(det, sizeof(det), "3-hop circuit ready (%s -> %s -> %s)",
             chosen[0].nick, chosen[1].nick, chosen[2].nick);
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

// --- WireGuard Noise_IKpsk2 + L3 IPv4/TCP/DNS-over-Tor ---

constexpr unsigned MaxWgPeers = 8;

struct WgPeer {
    bool used;
    bool session_valid;
    uint8_t pub[32];
    uint8_t ep_ip[4];
    uint16_t ep_port;
    uint32_t our_idx;
    uint32_t peer_idx;
    uint8_t key_recv[32];
    uint8_t key_send[32];
    uint64_t tx_ctr;
    uint16_t ip_id;
};

static WgPeer g_wg_peers[MaxWgPeers];
static uint32_t g_next_wg_idx = 1;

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

static void wg_send_ip_packet(int peer_idx, const uint8_t *ip_pkt, unsigned ip_len) {
    if (peer_idx < 0 || (unsigned)peer_idx >= MaxWgPeers) return;
    WgPeer &p = g_wg_peers[peer_idx];
    if (!p.used || !p.session_valid || g_tor.wg_udp < 0) return;

    unsigned padded = (ip_len + 15u) & ~15u;
    if (padded > 1440) padded = ip_len;
    uint8_t pt[1460]{};
    if (ip_len) memcpy(pt, ip_pkt, ip_len);

    uint8_t pkt[16 + 1460 + 16]{};
    pkt[0] = 4;
    wr32_le(pkt + 4, p.peer_idx);
    uint64_t ctr = p.tx_ctr++;
    wr64_le(pkt + 8, ctr);
    wg_aead_encrypt(p.key_send, ctr, nullptr, 0, pt, padded, pkt + 16);
    unsigned total = 16u + padded + 16u;
    int sent = g_tor.api->udp_sendto(g_tor.wg_udp, pkt, total, p.ep_ip, p.ep_port);
    if (sent > 0) g_tor.wg_tx_bytes += (uint64_t)sent;
}

static void wg_send_tcp_seg(int peer_idx, const uint8_t src_ip[4], const uint8_t dst_ip[4],
                            uint16_t src_port, uint16_t dst_port,
                            uint32_t seq, uint32_t ack, uint8_t flags,
                            const uint8_t *data, unsigned dlen) {
    if (peer_idx < 0 || (unsigned)peer_idx >= MaxWgPeers || 40 + dlen > 1420) return;
    uint8_t pkt[1440]{};
    pkt[0] = 0x45; pkt[1] = 0;
    wr16(pkt + 2, (uint16_t)(40 + dlen));
    wr16(pkt + 4, ++g_wg_peers[peer_idx].ip_id);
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
    tcp[12] = 0x50; // 20-byte header
    tcp[13] = flags;
    wr16(tcp + 14, 32768);
    if (data && dlen) memcpy(tcp + 20, data, dlen);
    wr16(tcp + 16, tcp_udp_cksum(src_ip, dst_ip, 6, tcp, 20 + dlen));
    wg_send_ip_packet(peer_idx, pkt, 40 + dlen);
}

static void wg_load_or_create_keys() {
    char kpath[128], ppath[128];
    snprintf(kpath, sizeof(kpath), "%s/wg.key", g_tor.mod_dir);
    bool ok = false;
    uint8_t raw[64]{};
    if (g_tor.api->vfs_read(kpath, 0, raw, 64, &ok) == 64 && ok) {
        memcpy(g_tor.wg_priv, raw, 32);
        memcpy(g_tor.wg_pub, raw + 32, 32);
    } else {
        g_tor.api->x25519_keygen(g_tor.wg_priv, g_tor.wg_pub);
        memcpy(raw, g_tor.wg_priv, 32);
        memcpy(raw + 32, g_tor.wg_pub, 32);
        g_tor.api->vfs_write(kpath, 0, raw, 64, true, false);
    }
    snprintf(ppath, sizeof(ppath), "%s/wg_peers.conf", g_tor.mod_dir);
    uint8_t pbuf[1024]{};
    int pn = g_tor.api->vfs_read(ppath, 0, pbuf, sizeof(pbuf) - 1, &ok);
    if (ok && pn > 0) {
        pbuf[pn] = 0;
        char *cur = (char *)pbuf;
        while (*cur) {
            char *nl = strchr(cur, '\n');
            if (nl) *nl = 0;
            uint8_t pk[32]{};
            if (b64_decode(cur, (unsigned)strlen(cur), pk, 32) == 32) {
                for (unsigned i = 0; i < MaxWgPeers; ++i) {
                    if (!g_wg_peers[i].used) {
                        g_wg_peers[i].used = true;
                        memcpy(g_wg_peers[i].pub, pk, 32);
                        break;
                    }
                }
            }
            if (!nl) break;
            cur = nl + 1;
        }
    }
}

static void wg_add_peer_pub(const uint8_t pub[32]) {
    for (unsigned i = 0; i < MaxWgPeers; ++i) {
        if (g_wg_peers[i].used && memcmp(g_wg_peers[i].pub, pub, 32) == 0) return;
    }
    for (unsigned i = 0; i < MaxWgPeers; ++i) {
        if (!g_wg_peers[i].used) {
            memset(&g_wg_peers[i], 0, sizeof(g_wg_peers[i]));
            g_wg_peers[i].used = true;
            memcpy(g_wg_peers[i].pub, pub, 32);
            break;
        }
    }
    char ppath[128];
    snprintf(ppath, sizeof(ppath), "%s/wg_peers.conf", g_tor.mod_dir);
    char out[600]{};
    unsigned off = 0;
    for (unsigned i = 0; i < MaxWgPeers; ++i) {
        if (!g_wg_peers[i].used) continue;
        char b64[64];
        b64_encode(g_wg_peers[i].pub, 32, b64);
        int n = snprintf(out + off, sizeof(out) - off, "%s\n", b64);
        if (n > 0) off += (unsigned)n;
    }
    if (off) g_tor.api->vfs_write(ppath, 0, (const uint8_t *)out, off, true, false);
}

static void wg_handle_dns(int peer_idx, const uint8_t *ip_pkt, unsigned ip_len) {
    unsigned ihl = (ip_pkt[0] & 0x0Fu) * 4u;
    if (ip_len < ihl + 8 + 12) return;
    const uint8_t *udp = ip_pkt + ihl;
    uint16_t sport = rd16(udp), dport = rd16(udp + 2);
    if (dport != 53 || g_tor.hop_count < 3) return;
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

    uint8_t ans_ip[4]{};
    bool resolved = false;
    if (qtype == 1) {
        g_tor.api->mutex_lock(g_tor.mtx);
        uint16_t rsid = g_tor.next_stream_id++;
        if (g_tor.next_stream_id == 0) g_tor.next_stream_id = 1;
        send_relay_cell(RELAY_RESOLVE, rsid, (const uint8_t *)qname, (unsigned)strlen(qname) + 1);
        g_tor.api->mutex_unlock(g_tor.mtx);

        for (int tries = 0; tries < 25 && !g_tor.stopping; ++tries) {
            uint32_t cid = 0; uint8_t cmd = 0; uint8_t pl[509]{};
            if (recv_cell(&cid, &cmd, pl, 150)) {
                if (cmd == CMD_RELAY && cid == g_tor.circ_id) {
                    uint8_t rcmd = 0; uint16_t sid = 0, rlen = 0;
                    if (decrypt_relay_cell(pl, &rcmd, &sid, &rlen) && rcmd == RELAY_RESOLVED && sid == rsid && rlen >= 6) {
                        if (pl[11] == 4 && pl[12] == 4) { memcpy(ans_ip, pl + 13, 4); resolved = true; }
                        break;
                    }
                }
            }
        }
    }

    uint8_t resp[300]{};
    uint8_t *rp = resp + 28;
    memcpy(rp, dns, qend);
    rp[2] = 0x81; rp[3] = resolved ? 0x80 : 0x83;
    wr16(rp + 6, resolved ? 1 : 0);
    wr16(rp + 8, 0); wr16(rp + 10, 0);
    unsigned dns_rlen = qend;
    if (resolved) {
        wr16(rp + dns_rlen, 0xC00Cu); dns_rlen += 2;
        wr16(rp + dns_rlen, 1); dns_rlen += 2;
        wr16(rp + dns_rlen, 1); dns_rlen += 2;
        wr32(rp + dns_rlen, 60); dns_rlen += 4;
        wr16(rp + dns_rlen, 4); dns_rlen += 2;
        memcpy(rp + dns_rlen, ans_ip, 4); dns_rlen += 4;
    }
    resp[0] = 0x45;
    wr16(resp + 2, (uint16_t)(28 + dns_rlen));
    wr16(resp + 4, ++g_wg_peers[peer_idx].ip_id);
    wr16(resp + 6, 0x4000); resp[8] = 64; resp[9] = 17;
    memcpy(resp + 12, ip_pkt + 16, 4);
    memcpy(resp + 16, ip_pkt + 12, 4);
    wr16(resp + 10, inet_cksum(resp, 20));
    wr16(resp + 20, dport); wr16(resp + 22, sport);
    wr16(resp + 24, (uint16_t)(8 + dns_rlen));
    wr16(resp + 26, tcp_udp_cksum(resp + 12, resp + 16, 17, resp + 20, 8 + dns_rlen));
    wg_send_ip_packet(peer_idx, resp, 28 + dns_rlen);
}

static void wg_handle_ip(int peer_idx, const uint8_t *pkt, unsigned len) {
    if (len < 20 || (pkt[0] >> 4) != 4) return;
    unsigned ihl = (pkt[0] & 0x0Fu) * 4u;
    unsigned tot = rd16(pkt + 2);
    if (ihl < 20 || tot > len || tot < ihl) return;
    uint8_t proto = pkt[9];
    if (proto == 17) {
        wg_handle_dns(peer_idx, pkt, tot);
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
        if (sidx < 0) {
            for (unsigned i = 0; i < MaxStreams; ++i) {
                if (!g_tor.streams[i].active) { sidx = (int)i; break; }
            }
        }
        if (sidx >= 0) {
            StreamSlot &s = g_tor.streams[sidx];
            memset(&s, 0, sizeof(s));
            s.active = true; s.is_wg = true; s.client_sock = -1;
            s.wg_peer_idx = peer_idx;
            s.stream_id = g_tor.next_stream_id++;
            if (g_tor.next_stream_id == 0) g_tor.next_stream_id = 1;
            memcpy(s.cli_ip, pkt + 12, 4);
            memcpy(s.srv_ip, pkt + 16, 4);
            s.cli_port = sport; s.srv_port = dport;
            s.cli_seq = seq + 1u;
            s.srv_seq = rand_u32();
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
    if (flags & 0x04) { // RST
        uint8_t reason = 6;
        send_relay_cell(RELAY_END, s.stream_id, &reason, 1);
        s.active = false;
        g_tor.api->mutex_unlock(g_tor.mtx);
        return;
    }
    if (plen > 0 && s.connected) {
        for (unsigned off = 0; off < plen; off += RelayPayloadMax) {
            unsigned chunk = (plen - off) > RelayPayloadMax ? RelayPayloadMax : (plen - off);
            send_relay_cell(RELAY_DATA, s.stream_id, payload + off, chunk);
        }
        s.cli_seq = seq + plen;
        wg_send_tcp_seg(s.wg_peer_idx, s.srv_ip, s.cli_ip, s.srv_port, s.cli_port,
                        s.srv_seq, s.cli_seq, 0x10, nullptr, 0);
    }
    if (flags & 0x01) { // FIN
        s.cli_seq = seq + plen + 1u;
        wg_send_tcp_seg(s.wg_peer_idx, s.srv_ip, s.cli_ip, s.srv_port, s.cli_port,
                        s.srv_seq++, s.cli_seq, 0x11, nullptr, 0);
        uint8_t reason = 6;
        send_relay_cell(RELAY_END, s.stream_id, &reason, 1);
        s.active = false;
    }
    g_tor.api->mutex_unlock(g_tor.mtx);
}

static void wg_handle_packet(const uint8_t *buf, unsigned len, const uint8_t peer_ip[4], uint16_t peer_port) {
    if (len < 4) return;
    g_tor.wg_rx_bytes += (uint64_t)len;
    uint8_t type = buf[0];
    if (type == 1 && len == 148) {
        // Noise_IKpsk2 Handshake Initiation
        static const char kConstr[] = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
        static const char kIdent[]  = "WireGuard v1 zx2c4 Jason@zx2c4.com";
        static const char kMac1L[]  = "mac1----";
        uint8_t mac1_key[32], mac1_in[40], expected_mac1[16];
        memcpy(mac1_in, kMac1L, 8); memcpy(mac1_in + 8, g_tor.wg_pub, 32);
        blake2s(mac1_in, 40, mac1_key, 32);
        blake2s(buf, 116, expected_mac1, 16, mac1_key, 32);
        if (memcmp(expected_mac1, buf + 116, 16) != 0) return;

        uint8_t C[32], H[32], tmp[64];
        blake2s(kConstr, sizeof(kConstr) - 1, C, 32);
        memcpy(tmp, C, 32); memcpy(tmp + 32, kIdent, sizeof(kIdent) - 1);
        // kIdent is 34 bytes -> tmp needs 66 bytes
        uint8_t tmp66[66];
        memcpy(tmp66, C, 32); memcpy(tmp66 + 32, kIdent, 34);
        blake2s(tmp66, 66, H, 32);
        memcpy(tmp, H, 32); memcpy(tmp + 32, g_tor.wg_pub, 32);
        blake2s(tmp, 64, H, 32);

        uint32_t cli_idx = rd32_le(buf + 4);
        const uint8_t *e_i = buf + 8;
        wg_kdf(C, e_i, 32, C, nullptr, nullptr);
        memcpy(tmp, H, 32); memcpy(tmp + 32, e_i, 32);
        blake2s(tmp, 64, H, 32);

        uint8_t ss[32], k[32];
        if (!g_tor.api->x25519_shared(g_tor.wg_priv, e_i, ss)) return;
        wg_kdf(C, ss, 32, C, k, nullptr);

        uint8_t s_i[32];
        if (!wg_aead_decrypt(k, 0, H, 32, buf + 40, 48, s_i)) return;
        uint8_t h_in[80];
        memcpy(h_in, H, 32); memcpy(h_in + 32, buf + 40, 48);
        blake2s(h_in, 80, H, 32);

        int pidx = -1;
        for (unsigned i = 0; i < MaxWgPeers; ++i) {
            if (g_wg_peers[i].used && memcmp(g_wg_peers[i].pub, s_i, 32) == 0) { pidx = (int)i; break; }
        }
        if (pidx < 0) return;

        if (!g_tor.api->x25519_shared(g_tor.wg_priv, s_i, ss)) return;
        wg_kdf(C, ss, 32, C, k, nullptr);
        uint8_t ts[12];
        if (!wg_aead_decrypt(k, 0, H, 32, buf + 88, 28, ts)) return;
        memcpy(h_in, H, 32); memcpy(h_in + 32, buf + 88, 28);
        blake2s(h_in, 60, H, 32);

        // Build Handshake Response (92 bytes)
        uint8_t er_priv[32], er_pub[32];
        if (!g_tor.api->x25519_keygen(er_priv, er_pub)) return;
        wg_kdf(C, er_pub, 32, C, nullptr, nullptr);
        memcpy(tmp, H, 32); memcpy(tmp + 32, er_pub, 32);
        blake2s(tmp, 64, H, 32);

        if (!g_tor.api->x25519_shared(er_priv, e_i, ss)) return;
        wg_kdf(C, ss, 32, C, nullptr, nullptr);
        if (!g_tor.api->x25519_shared(er_priv, s_i, ss)) return;
        wg_kdf(C, ss, 32, C, nullptr, nullptr);

        uint8_t psk[32]{}, tau[32];
        wg_kdf(C, psk, 32, C, tau, k);
        memcpy(tmp, H, 32); memcpy(tmp + 32, tau, 32);
        blake2s(tmp, 64, H, 32);

        uint8_t resp[92]{};
        resp[0] = 2;
        uint32_t our_idx = g_next_wg_idx++;
        wr32_le(resp + 4, our_idx);
        wr32_le(resp + 8, cli_idx);
        memcpy(resp + 12, er_pub, 32);
        wg_aead_encrypt(k, 0, H, 32, nullptr, 0, resp + 44);

        memcpy(mac1_in, kMac1L, 8); memcpy(mac1_in + 8, s_i, 32);
        blake2s(mac1_in, 40, mac1_key, 32);
        blake2s(resp, 60, resp + 60, 16, mac1_key, 32);

        WgPeer &p = g_wg_peers[pidx];
        p.our_idx = our_idx;
        p.peer_idx = cli_idx;
        memcpy(p.ep_ip, peer_ip, 4);
        p.ep_port = peer_port;
        p.tx_ctr = 0;
        wg_kdf(C, nullptr, 0, p.key_recv, p.key_send, nullptr);
        p.session_valid = true;

        int sent = g_tor.api->udp_sendto(g_tor.wg_udp, resp, sizeof(resp), peer_ip, peer_port);
        if (sent > 0) g_tor.wg_tx_bytes += (uint64_t)sent;
        g_tor.api->log("INFO", "tor", "WireGuard VPN peer handshake complete");
    } else if (type == 4 && len >= 32) {
        uint32_t ridx = rd32_le(buf + 4);
        int pidx = -1;
        for (unsigned i = 0; i < MaxWgPeers; ++i) {
            if (g_wg_peers[i].used && g_wg_peers[i].session_valid && g_wg_peers[i].our_idx == ridx) {
                pidx = (int)i; break;
            }
        }
        if (pidx < 0) return;
        uint64_t ctr = rd64_le(buf + 8);
        uint8_t pt[1500];
        if (!wg_aead_decrypt(g_wg_peers[pidx].key_recv, ctr, nullptr, 0, buf + 16, len - 16, pt)) return;
        memcpy(g_wg_peers[pidx].ep_ip, peer_ip, 4);
        g_wg_peers[pidx].ep_port = peer_port;
        unsigned ptlen = len - 32;
        if (ptlen >= 20) wg_handle_ip(pidx, pt, ptlen);
    }
}

static void wg_worker_task(void *) {
    g_tor.wg_alive = true;
    uint8_t buf[1600];
    while (!g_tor.stopping) {
        if (!g_tor.running || !g_tor.api->net_is_up()) {
            if (g_tor.wg_udp >= 0) { g_tor.api->udp_close(g_tor.wg_udp); g_tor.wg_udp = -1; }
            g_tor.api->msleep(200);
            continue;
        }
        if (g_tor.wg_udp < 0) {
            g_tor.wg_udp = g_tor.api->udp_bind(g_tor.wg_port);
            if (g_tor.wg_udp < 0) { g_tor.api->msleep(1000); continue; }
        }
        uint8_t pip[4]{}; uint16_t pport = 0;
        int n = g_tor.api->udp_recvfrom(g_tor.wg_udp, buf, sizeof(buf), pip, &pport, 1);
        if (n > 0) wg_handle_packet(buf, (unsigned)n, pip, pport);
        else g_tor.api->msleep(5);
    }
    if (g_tor.wg_udp >= 0) { g_tor.api->udp_close(g_tor.wg_udp); g_tor.wg_udp = -1; }
    g_tor.wg_alive = false;
}

static void pump_or_and_streams() {
    // 1. Drain any incoming OR cells non-blockingly
    uint8_t hdr[5]{};
    int hn = g_tor.api->tls_recv(g_tor.or_tls, hdr, g_tor.link_proto >= 4 ? 5 : 3, 1);
    if (hn > 0) {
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
                    if (decrypt_relay_cell(pl, &rcmd, &rsid, &rlen)) {
                        for (unsigned i = 0; i < MaxStreams; ++i) {
                            StreamSlot &s = g_tor.streams[i];
                            if (!s.active || s.stream_id != rsid) continue;
                            if (rcmd == RELAY_CONNECTED) {
                                s.connected = true;
                                if (s.is_wg) {
                                    wg_send_tcp_seg(s.wg_peer_idx, s.srv_ip, s.cli_ip, s.srv_port, s.cli_port,
                                                    s.srv_seq++, s.cli_seq, 0x12, nullptr, 0);
                                } else {
                                    const uint8_t ok_rep[10] = {5, 0, 0, 1, 0, 0, 0, 0, 0, 0};
                                    tcp_send_all(s.client_sock, ok_rep, 10);
                                }
                            } else if (rcmd == RELAY_DATA) {
                                if (s.is_wg) {
                                    wg_send_tcp_seg(s.wg_peer_idx, s.srv_ip, s.cli_ip, s.srv_port, s.cli_port,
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
                                    send_relay_cell(RELAY_SENDME, 0, nullptr, 0);
                                }
                            } else if (rcmd == RELAY_END) {
                                if (s.is_wg) {
                                    wg_send_tcp_seg(s.wg_peer_idx, s.srv_ip, s.cli_ip, s.srv_port, s.cli_port,
                                                    s.srv_seq++, s.cli_seq, 0x11, nullptr, 0);
                                } else {
                                    g_tor.api->tcp_close(s.client_sock);
                                }
                                s.active = false;
                                s.client_sock = -1;
                            }
                        }
                    }
                }
            }
        }
    }

    // 2. Forward data from connected SOCKS5 clients into Tor circuit
    uint8_t buf[RelayPayloadMax];
    for (unsigned i = 0; i < MaxStreams; ++i) {
        StreamSlot &s = g_tor.streams[i];
        if (!s.active || !s.connected || s.is_wg) continue;
        int n = g_tor.api->tcp_recv(s.client_sock, buf, sizeof(buf), 1);
        if (n > 0) {
            if (!send_relay_cell(RELAY_DATA, s.stream_id, buf, (unsigned)n)) {
                g_tor.want_rebuild = true;
                break;
            }
        } else if (n == 0 || (n < 0 && n != PIXEL_EAGAIN)) {
            uint8_t reason = 6; // REASON_DONE
            send_relay_cell(RELAY_END, s.stream_id, &reason, 1);
            g_tor.api->tcp_close(s.client_sock);
            s.active = false;
            s.client_sock = -1;
        }
    }
}

static void tor_worker_task(void *) {
    g_tor.worker_alive = true;
    while (!g_tor.stopping) {
        if (!g_tor.running) {
            if (g_tor.or_tcp >= 0) close_or_conn();
            g_tor.api->msleep(200);
            continue;
        }

        if (g_tor.mode == MODE_SOCKS5) {
            set_state("connected", "Upstream SOCKS5 relay mode active", "");
            g_tor.api->msleep(250);
            continue;
        }

        if (!g_tor.api->net_is_up()) {
            set_state("waiting", "Waiting for network...", nullptr);
            g_tor.api->msleep(500);
            continue;
        }

        if (g_tor.hop_count < 3 || g_tor.want_rebuild) {
            g_tor.want_rebuild = false;
            if (!build_circuit()) {
                for (int w = 0; w < 50 && !g_tor.stopping && g_tor.running; ++w) g_tor.api->msleep(100);
                continue;
            }
        }

        pump_or_and_streams();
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
    if (strcmp(subpath, "/wg_profile") == 0) {
        uint8_t cpriv[32]{}, cpub[32]{};
        if (!g_tor.api->x25519_keygen(cpriv, cpub)) {
            int n = snprintf(out, cap, "{\"apiVersion\":1,\"ok\":false,\"error\":\"Keygen failed\"}");
            *out_len = n > 0 ? (unsigned)n : 0u;
            return 500;
        }
        wg_add_peer_pub(cpub);
        char cpriv_b64[64]{}, spub_b64[64]{};
        b64_encode(cpriv, 32, cpriv_b64);
        b64_encode(g_tor.wg_pub, 32, spub_b64);
        int n = snprintf(out, cap,
                 "{\"apiVersion\":1,\"ok\":true,\"privateKey\":\"%s\",\"serverPubKey\":\"%s\","
                 "\"wgPort\":%u,\"address\":\"10.66.0.2/32\",\"dns\":\"10.66.0.1\",\"allowedIps\":\"0.0.0.0/0\"}",
                 cpriv_b64, spub_b64, (unsigned)g_tor.wg_port);
        *out_len = n > 0 ? (unsigned)n : 0u;
        return 200;
    }

    if (strcmp(subpath, "/status") == 0 || strcmp(subpath, "/") == 0) {
        g_tor.api->mutex_lock(g_tor.mtx);
        char h0[48]{}, h1[48]{}, h2[48]{}, spub_b64[64]{};
        b64_encode(g_tor.wg_pub, 32, spub_b64);
        unsigned wpeers = 0, wact = 0;
        for (unsigned i = 0; i < MaxWgPeers; ++i) {
            if (g_wg_peers[i].used) { wpeers++; if (g_wg_peers[i].session_valid) wact++; }
        }
        if (g_tor.hop_count >= 1) snprintf(h0, sizeof(h0), "%s (%u.%u.%u.%u:%u)", g_tor.hops[0].node.nick, g_tor.hops[0].node.ip[0], g_tor.hops[0].node.ip[1], g_tor.hops[0].node.ip[2], g_tor.hops[0].node.ip[3], (unsigned)g_tor.hops[0].node.or_port);
        if (g_tor.hop_count >= 2) snprintf(h1, sizeof(h1), "%s (%u.%u.%u.%u:%u)", g_tor.hops[1].node.nick, g_tor.hops[1].node.ip[0], g_tor.hops[1].node.ip[1], g_tor.hops[1].node.ip[2], g_tor.hops[1].node.ip[3], (unsigned)g_tor.hops[1].node.or_port);
        if (g_tor.hop_count >= 3) snprintf(h2, sizeof(h2), "%s (%u.%u.%u.%u:%u)", g_tor.hops[2].node.nick, g_tor.hops[2].node.ip[0], g_tor.hops[2].node.ip[1], g_tor.hops[2].node.ip[2], g_tor.hops[2].node.ip[3], (unsigned)g_tor.hops[2].node.or_port);
        int n = snprintf(out, cap,
                 "{\"apiVersion\":1,\"running\":%s,\"mode\":\"%s\",\"state\":\"%s\","
                 "\"detail\":\"%s\",\"lastError\":\"%s\",\"socksPort\":%u,\"wgPort\":%u,"
                 "\"wgPubKey\":\"%s\",\"wgPeers\":%u,\"wgActive\":%u,"
                 "\"upstreamHost\":\"%s\",\"upstreamPort\":%u,\"hopCount\":%u,"
                 "\"hops\":[\"%s\",\"%s\",\"%s\"],\"bytesTx\":%llu,\"bytesRx\":%llu}",
                 g_tor.running ? "true" : "false",
                 g_tor.mode == MODE_SOCKS5 ? "socks5" : "direct",
                 g_tor.state_str, g_tor.detail, g_tor.last_error,
                 (unsigned)g_tor.socks_port, (unsigned)g_tor.wg_port,
                 spub_b64, wpeers, wact,
                 g_tor.upstream_host, (unsigned)g_tor.upstream_port,
                 g_tor.hop_count, h0, h1, h2,
                 (unsigned long long)(g_tor.bytes_tx + g_tor.wg_tx_bytes),
                 (unsigned long long)(g_tor.bytes_rx + g_tor.wg_rx_bytes));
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
    g_tor.wg_udp = -1;
    g_tor.wg_port = 51820;
    g_tor.next_stream_id = 1;
    snprintf(g_tor.mod_dir, sizeof(g_tor.mod_dir), "%s", mod_dir ? mod_dir : "/opt/modules/tor");
    g_tor.mtx = api->mutex_create();

    load_config();
    wg_load_or_create_keys();
    g_tor.running = g_tor.auto_start;
    set_state(g_tor.running ? "starting" : "stopped",
              g_tor.running ? "Tor + WireGuard VPN initialized" : "Tor stopped");

    api->register_command(mod, "tor", "Tor client control (status|start|stop|newnym|mode)", cmd_tor, nullptr);
    api->register_service(mod, "tor", "Tor 3-hop OR / WireGuard VPN / SOCKS5", svc_state, svc_ctrl, nullptr);
    api->register_http_route(mod, "/api/v1/ext/tor", http_tor, nullptr);
    api->register_widget(mod, "tor", "Tor Network", widget_tor, nullptr);

    api->task_spawn(tor_worker_task, nullptr, 32768, "mod-tor-or");
    api->task_spawn(socks_accept_task, nullptr, 16384, "mod-tor-socks");
    api->task_spawn(wg_worker_task, nullptr, 24576, "mod-tor-wg");
    api->log("INFO", "tor", "Tor C++ module loaded");
    return 0;
}

__attribute__((visibility("default")))
void pixel_module_deinit(PixelModuleHandle) {
    g_tor.stopping = true;
    g_tor.running = false;
    close_or_conn();
    if (g_tor.socks_listener >= 0) {
        g_tor.api->tcp_close(g_tor.socks_listener);
        g_tor.socks_listener = -1;
    }
    if (g_tor.wg_udp >= 0) {
        g_tor.api->udp_close(g_tor.wg_udp);
        g_tor.wg_udp = -1;
    }
    for (int i = 0; i < 40 && (g_tor.worker_alive || g_tor.socks_alive || g_tor.wg_alive); ++i) {
        g_tor.api->msleep(25);
    }
    if (g_tor.mtx) {
        g_tor.api->mutex_destroy(g_tor.mtx);
        g_tor.mtx = nullptr;
    }
}

} // extern "C"
