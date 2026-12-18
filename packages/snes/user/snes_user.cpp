/* SPDX-License-Identifier: GPL-3.0-or-later */
/* EL0 user-mode SNES emulator module for Pixel-OS (runs Snes9x 2002 libretro core in EL0) */
#include "user_runtime.h"
#include "libretro.h"
#include <stdarg.h>

extern "C" bool pixel_snes_core_ready(void);

/* ── Freestanding EL0 arena allocator & hardened libc shims for Snes9x ── */
namespace {

/* Snes9x 2002 allocates ~15.7 MiB in retro_init() (ROM/RAM/TileCache/APU/GFX/ZBuffers)
 * plus up to 6 MiB transient ROM load buffer and ~350 KiB save-state buffer. */
constexpr size_t kHeapSize = 24u * 1024u * 1024u;
alignas(16) uint8_t g_heap[kHeapSize];

struct BlockHdr {
    size_t size;
    uint32_t free;
    uint32_t magic;
    BlockHdr *next;
};
constexpr uint32_t kBlockMagic = 0x50584850u;
BlockHdr *g_heap_head = nullptr;

void heap_init() {
    if (g_heap_head) return;
    g_heap_head = reinterpret_cast<BlockHdr *>(g_heap);
    g_heap_head->size = kHeapSize - sizeof(BlockHdr);
    g_heap_head->free = 1;
    g_heap_head->magic = kBlockMagic;
    g_heap_head->next = nullptr;
}

bool ptr_in_heap(const void *ptr) {
    if (!ptr || !g_heap_head) return false;
    const uintptr_t p = reinterpret_cast<uintptr_t>(ptr);
    const uintptr_t lo = reinterpret_cast<uintptr_t>(g_heap) + sizeof(BlockHdr);
    const uintptr_t hi = reinterpret_cast<uintptr_t>(g_heap) + kHeapSize;
    return p >= lo && p < hi && (p & 15u) == 0;
}

void *el0_malloc(size_t sz) {
    heap_init();
    if (!sz) sz = 16;
    if (sz > kHeapSize - sizeof(BlockHdr) - 16u) return nullptr;
    sz = (sz + 15u) & ~size_t(15u);
    for (BlockHdr *b = g_heap_head; b; b = b->next) {
        if (!b->free || b->size < sz) continue;
        if (b->size >= sz + sizeof(BlockHdr) + 32u) {
            auto *split = reinterpret_cast<BlockHdr *>(
                reinterpret_cast<uint8_t *>(b + 1) + sz);
            split->size = b->size - sz - sizeof(BlockHdr);
            split->free = 1;
            split->magic = kBlockMagic;
            split->next = b->next;
            b->size = sz;
            b->next = split;
        }
        b->free = 0;
        return static_cast<void *>(b + 1);
    }
    return nullptr;
}

void el0_free(void *ptr) {
    if (!ptr_in_heap(ptr)) return;
    auto *b = reinterpret_cast<BlockHdr *>(ptr) - 1;
    if (b->magic != kBlockMagic || b->free) return;
    b->free = 1;
    for (BlockHdr *cur = g_heap_head; cur && cur->next; ) {
        if (cur->free && cur->next->free) {
            cur->size += sizeof(BlockHdr) + cur->next->size;
            cur->next = cur->next->next;
        } else {
            cur = cur->next;
        }
    }
}

void *el0_calloc(size_t n, size_t sz) {
    if (n && sz > (kHeapSize / n)) return nullptr;
    const size_t total = n * sz;
    void *p = el0_malloc(total);
    if (p) pxu_memset(p, 0, total);
    return p;
}

void *el0_realloc(void *ptr, size_t sz) {
    if (!ptr) return el0_malloc(sz);
    if (!sz) { el0_free(ptr); return nullptr; }
    if (!ptr_in_heap(ptr)) return nullptr;
    auto *b = reinterpret_cast<BlockHdr *>(ptr) - 1;
    if (b->magic != kBlockMagic || b->free) return nullptr;
    if (b->size >= sz) return ptr;
    void *np = el0_malloc(sz);
    if (!np) return nullptr;
    pxu_memcpy(np, ptr, b->size);
    el0_free(ptr);
    return np;
}

int to_lower(int c) { return (c >= 'A' && c <= 'Z') ? (c + 32) : c; }

void fmt_put(char *buf, size_t cap, size_t *pos, char ch) {
    if (*pos + 1 < cap) buf[*pos] = ch;
    ++(*pos);
}

void fmt_uint(char *buf, size_t cap, size_t *pos, uint64_t val,
              unsigned base, bool upper, int width, bool zero_pad, bool neg) {
    char tmp[24];
    unsigned n = 0;
    const char *digits = upper ? "0123456789ABCDEF" : "0123456789abcdef";
    if (val == 0) tmp[n++] = '0';
    while (val && n < sizeof(tmp)) {
        tmp[n++] = digits[val % base];
        val /= base;
    }
    const int total = static_cast<int>(n) + (neg ? 1 : 0);
    if (neg && zero_pad) fmt_put(buf, cap, pos, '-');
    for (int i = total; i < width; ++i) fmt_put(buf, cap, pos, zero_pad ? '0' : ' ');
    if (neg && !zero_pad) fmt_put(buf, cap, pos, '-');
    while (n) fmt_put(buf, cap, pos, tmp[--n]);
}

int mini_vsnprintf(char *buf, size_t cap, const char *fmt, va_list ap) {
    if (!fmt) {
        if (buf && cap) buf[0] = 0;
        return 0;
    }
    size_t pos = 0;
    for (; *fmt; ++fmt) {
        if (*fmt != '%') {
            fmt_put(buf, cap, &pos, *fmt);
            continue;
        }
        ++fmt;
        if (*fmt == '%') { fmt_put(buf, cap, &pos, '%'); continue; }
        bool zero_pad = false;
        if (*fmt == '0') { zero_pad = true; ++fmt; }
        int width = 0;
        while (*fmt >= '0' && *fmt <= '9') { width = width * 10 + (*fmt++ - '0'); }
        int prec = -1;
        if (*fmt == '.') {
            ++fmt;
            prec = 0;
            while (*fmt >= '0' && *fmt <= '9') { prec = prec * 10 + (*fmt++ - '0'); }
        }
        int longs = 0;
        while (*fmt == 'l') { ++longs; ++fmt; }
        if (*fmt == 'z') { longs = 2; ++fmt; }
        switch (*fmt) {
        case 's': {
            const char *s = va_arg(ap, const char *);
            if (!s) s = "(null)";
            for (int i = 0; s[i] && (prec < 0 || i < prec); ++i)
                fmt_put(buf, cap, &pos, s[i]);
            break;
        }
        case 'c': {
            char c = static_cast<char>(va_arg(ap, int));
            fmt_put(buf, cap, &pos, c);
            break;
        }
        case 'd':
        case 'i': {
            int64_t v = (longs >= 2) ? va_arg(ap, long long)
                      : (longs == 1) ? va_arg(ap, long)
                                     : va_arg(ap, int);
            const bool neg = v < 0;
            const uint64_t uv = neg ? static_cast<uint64_t>(-(v + 1)) + 1u
                                    : static_cast<uint64_t>(v);
            fmt_uint(buf, cap, &pos, uv, 10, false, width, zero_pad, neg);
            break;
        }
        case 'u': {
            uint64_t uv = (longs >= 2) ? va_arg(ap, unsigned long long)
                        : (longs == 1) ? va_arg(ap, unsigned long)
                                       : va_arg(ap, unsigned int);
            fmt_uint(buf, cap, &pos, uv, 10, false, width, zero_pad, false);
            break;
        }
        case 'x':
        case 'X': {
            uint64_t uv = (longs >= 2) ? va_arg(ap, unsigned long long)
                        : (longs == 1) ? va_arg(ap, unsigned long)
                                       : va_arg(ap, unsigned int);
            fmt_uint(buf, cap, &pos, uv, 16, *fmt == 'X', width, zero_pad, false);
            break;
        }
        case 'p': {
            uint64_t uv = reinterpret_cast<uintptr_t>(va_arg(ap, void *));
            fmt_put(buf, cap, &pos, '0');
            fmt_put(buf, cap, &pos, 'x');
            fmt_uint(buf, cap, &pos, uv, 16, false, width, zero_pad, false);
            break;
        }
        default:
            if (*fmt) fmt_put(buf, cap, &pos, *fmt);
            else --fmt;
            break;
        }
    }
    if (buf && cap) buf[pos < cap ? pos : cap - 1] = 0;
    return static_cast<int>(pos);
}

void swap_bytes(uint8_t *a, uint8_t *b, size_t size) {
    if (a == b) return;
    for (size_t i = 0; i < size; ++i) {
        const uint8_t t = a[i];
        a[i] = b[i];
        b[i] = t;
    }
}

void sift_down(uint8_t *arr, size_t start, size_t end, size_t size,
               int (*compar)(const void *, const void *)) {
    size_t root = start;
    while (root * 2 + 1 <= end) {
        size_t child = root * 2 + 1;
        size_t sw = root;
        if (compar(arr + sw * size, arr + child * size) < 0) sw = child;
        if (child + 1 <= end && compar(arr + sw * size, arr + (child + 1) * size) < 0)
            sw = child + 1;
        if (sw == root) return;
        swap_bytes(arr + root * size, arr + sw * size, size);
        root = sw;
    }
}

double fast_sin(double x) {
    if (!(x == x) || x > 1e9 || x < -1e9) return 0.0;
    constexpr double pi = 3.14159265358979323846;
    constexpr double two_pi = 6.28318530717958647692;
    constexpr double inv_two_pi = 0.15915494309189533577;
    const long long k = static_cast<long long>(x * inv_two_pi + (x >= 0.0 ? 0.5 : -0.5));
    x -= static_cast<double>(k) * two_pi;
    if (x > pi) x -= two_pi;
    else if (x < -pi) x += two_pi;
    const double x2 = x * x;
    return x * (1.0 + x2 * (-1.0 / 6.0 + x2 * (1.0 / 120.0 + x2 * (-1.0 / 5040.0
               + x2 * (1.0 / 362880.0 - x2 / 39916800.0)))));
}

static uint32_t g_phase = 0;

} // namespace

extern "C" {

void *malloc(size_t s) { return el0_malloc(s); }
void *calloc(size_t n, size_t s) { return el0_calloc(n, s); }
void *realloc(void *p, size_t s) { return el0_realloc(p, s); }
void free(void *p) { el0_free(p); }

void *memcpy(void *d, const void *s, size_t n) { return pxu_memcpy(d, s, n); }
void *memset(void *d, int c, size_t n) { return pxu_memset(d, c, n); }
void *memmove(void *d, const void *s, size_t n) {
    uint8_t *dst = static_cast<uint8_t *>(d);
    const uint8_t *src = static_cast<const uint8_t *>(s);
    if (dst < src) {
        for (size_t i = 0; i < n; ++i) dst[i] = src[i];
    } else if (dst > src) {
        for (size_t i = n; i > 0; --i) dst[i - 1] = src[i - 1];
    }
    return d;
}
int memcmp(const void *a, const void *b, size_t n) {
    const uint8_t *pa = static_cast<const uint8_t *>(a);
    const uint8_t *pb = static_cast<const uint8_t *>(b);
    for (size_t i = 0; i < n; ++i) {
        if (pa[i] != pb[i]) return static_cast<int>(pa[i]) - static_cast<int>(pb[i]);
    }
    return 0;
}
void *memchr(const void *s, int c, size_t n) {
    const uint8_t *p = static_cast<const uint8_t *>(s);
    for (size_t i = 0; i < n; ++i)
        if (p[i] == static_cast<uint8_t>(c)) return const_cast<uint8_t *>(p + i);
    return nullptr;
}
size_t strlen(const char *s) { return pxu_strlen(s); }
int strcmp(const char *a, const char *b) { return pxu_strcmp(a, b); }
int strncmp(const char *a, const char *b, size_t n) { return pxu_strncmp(a, b, n); }
int strcasecmp(const char *a, const char *b) {
    while (*a && to_lower(*a) == to_lower(*b)) { ++a; ++b; }
    return to_lower(*a) - to_lower(*b);
}
int strncasecmp(const char *a, const char *b, size_t n) {
    while (n && *a && to_lower(*a) == to_lower(*b)) { ++a; ++b; --n; }
    return n ? (to_lower(*a) - to_lower(*b)) : 0;
}
char *strcpy(char *d, const char *s) {
    char *r = d;
    while ((*d++ = *s++) != 0) {}
    return r;
}
char *strncpy(char *d, const char *s, size_t n) {
    size_t i = 0;
    for (; i < n && s[i]; ++i) d[i] = s[i];
    for (; i < n; ++i) d[i] = 0;
    return d;
}
char *strcat(char *d, const char *s) {
    char *p = d + strlen(d);
    strcpy(p, s);
    return d;
}
char *strchr(const char *s, int c) {
    for (; *s; ++s) if (*s == static_cast<char>(c)) return const_cast<char *>(s);
    return c == 0 ? const_cast<char *>(s) : nullptr;
}
char *strrchr(const char *s, int c) {
    const char *last = nullptr;
    for (; *s; ++s) if (*s == static_cast<char>(c)) last = s;
    return c == 0 ? const_cast<char *>(s) : const_cast<char *>(last);
}
char *strstr(const char *hay, const char *needle) {
    if (!*needle) return const_cast<char *>(hay);
    const size_t nl = strlen(needle);
    for (; *hay; ++hay) if (strncmp(hay, needle, nl) == 0) return const_cast<char *>(hay);
    return nullptr;
}
int atoi(const char *s) {
    if (!s) return 0;
    int sign = 1, v = 0;
    while (*s == ' ' || *s == '\t' || *s == '\n' || *s == '\r') ++s;
    if (*s == '-') { sign = -1; ++s; } else if (*s == '+') ++s;
    while (*s >= '0' && *s <= '9') { v = v * 10 + (*s++ - '0'); }
    return sign * v;
}
int abs(int x) { return x < 0 ? -x : x; }

int vsnprintf(char *buf, size_t cap, const char *fmt, va_list ap) {
    return mini_vsnprintf(buf, cap, fmt, ap);
}
int snprintf(char *buf, size_t cap, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    const int r = mini_vsnprintf(buf, cap, fmt, ap);
    va_end(ap);
    return r;
}
int sprintf(char *buf, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    const int r = mini_vsnprintf(buf, 1024, fmt, ap);
    va_end(ap);
    return r;
}
int sscanf(const char *src, const char *fmt, ...) {
    if (!src || !fmt || strcmp(fmt, "%x") != 0) return 0;
    while (*src == ' ' || *src == '\t') ++src;
    if (src[0] == '0' && (src[1] == 'x' || src[1] == 'X')) src += 2;
    unsigned value = 0, digits = 0;
    while (*src) {
        unsigned d;
        if (*src >= '0' && *src <= '9') d = static_cast<unsigned>(*src - '0');
        else if (*src >= 'a' && *src <= 'f') d = static_cast<unsigned>(*src - 'a' + 10);
        else if (*src >= 'A' && *src <= 'F') d = static_cast<unsigned>(*src - 'A' + 10);
        else break;
        value = (value << 4) | d;
        ++digits;
        ++src;
    }
    if (!digits) return 0;
    va_list ap;
    va_start(ap, fmt);
    unsigned *out = va_arg(ap, unsigned *);
    va_end(ap);
    if (!out) return 0;
    *out = value;
    return 1;
}
int printf(const char *, ...) { return 0; }
int puts(const char *) { return 0; }
void abort(void) { pxu_exit(-6); for (;;) {} }
void exit(int code) { pxu_exit(code); for (;;) {} }
void pixel_snes_progress(unsigned phase) { g_phase = phase; }

long time(long *t) {
    const long sec = static_cast<long>(pxu_clock_ms() / 1000u);
    if (t) *t = sec;
    return sec;
}

static uint32_t g_rng = 0x534e4553u;
void srand(unsigned seed) { g_rng = seed ? seed : 1u; }
int rand(void) {
    g_rng = g_rng * 1664525u + 1013904223u;
    return static_cast<int>((g_rng >> 16) & 0x7FFFu);
}

long strtol(const char *s, char **endptr, int base) {
    if (!s) { if (endptr) *endptr = nullptr; return 0; }
    const char *orig = s;
    while (*s == ' ' || *s == '\t' || *s == '\n' || *s == '\r') ++s;
    int sign = 1;
    if (*s == '-') { sign = -1; ++s; } else if (*s == '+') ++s;
    if (base == 0) {
        if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) { base = 16; s += 2; }
        else if (s[0] == '0') { base = 8; }
        else base = 10;
    } else if (base == 16 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        s += 2;
    }
    if (base < 2 || base > 36) {
        if (endptr) *endptr = const_cast<char *>(orig);
        return 0;
    }
    long v = 0;
    unsigned digits = 0;
    while (*s) {
        int d = -1;
        if (*s >= '0' && *s <= '9') d = *s - '0';
        else if (*s >= 'a' && *s <= 'z') d = *s - 'a' + 10;
        else if (*s >= 'A' && *s <= 'Z') d = *s - 'A' + 10;
        if (d < 0 || d >= base) break;
        v = v * base + d;
        ++s;
        ++digits;
    }
    if (endptr) *endptr = const_cast<char *>(digits ? s : orig);
    return sign * v;
}

void qsort(void *base, size_t nmemb, size_t size, int (*compar)(const void *, const void *)) {
    if (!base || !compar || nmemb < 2 || !size) return;
    uint8_t *arr = static_cast<uint8_t *>(base);
    for (size_t start = nmemb / 2; start > 0; --start)
        sift_down(arr, start - 1, nmemb - 1, size, compar);
    for (size_t end = nmemb - 1; end > 0; --end) {
        swap_bytes(arr, arr + end * size, size);
        sift_down(arr, 0, end - 1, size, compar);
    }
}

void *bsearch(const void *key, const void *base, size_t nmemb, size_t size,
              int (*compar)(const void *, const void *)) {
    if (!key || !base || !compar || !size) return nullptr;
    const uint8_t *arr = static_cast<const uint8_t *>(base);
    size_t lo = 0, hi = nmemb;
    while (lo < hi) {
        const size_t mid = lo + (hi - lo) / 2;
        const int c = compar(key, arr + mid * size);
        if (c == 0) return const_cast<uint8_t *>(arr + mid * size);
        if (c < 0) hi = mid; else lo = mid + 1;
    }
    return nullptr;
}

double sqrt(double x) {
    if (x <= 0.0 || !(x == x)) return 0.0;
    double r;
    __asm__("fsqrt %d0, %d1" : "=w"(r) : "w"(x));
    return r;
}
float sqrtf(float x) {
    if (x <= 0.0f || !(x == x)) return 0.0f;
    float r;
    __asm__("fsqrt %s0, %s1" : "=w"(r) : "w"(x));
    return r;
}
double sin(double x) { return fast_sin(x); }
double cos(double x) { return fast_sin(x + 1.57079632679489661923); }
double tan(double x) { const double c = cos(x); return (c > -1e-9 && c < 1e-9) ? 0.0 : (sin(x) / c); }
float sinf(float x) { return static_cast<float>(fast_sin(x)); }
float cosf(float x) { return static_cast<float>(cos(static_cast<double>(x))); }
float tanf(float x) { return static_cast<float>(tan(static_cast<double>(x))); }

} // extern "C"

/* ── EL0 SNES emulator runtime ── */
namespace {

static uint16_t g_framebuf[256 * 239];
static int16_t g_audio_buf[2048];
static uint32_t g_audio_len = 0;
static char g_resp_buf[PIXEL_USER_HTTP_MAX_RESP];
static uint32_t g_usb_buttons[2] = {0, 0};
static uint16_t g_http_buttons[2] = {0, 0};
static bool g_core_ready = false;
static bool g_running = false;
static bool g_paused = false;
static char g_rom_name[64] = {};
static char g_status[32] = "stopped";
static uint32_t g_frames = 0;

void json_append_string(char *dst, size_t cap, uint32_t *used, const char *s) {
    pxu_append(dst, cap, used, "\"");
    if (s) {
        for (; *s && *used + 8u < cap; ++s) {
            const unsigned char c = static_cast<unsigned char>(*s);
            char esc[8];
            if (c == '"' || c == '\\') {
                esc[0] = '\\'; esc[1] = static_cast<char>(c); esc[2] = 0;
            } else if (c < 0x20) {
                snprintf(esc, sizeof(esc), "\\u%04x", static_cast<unsigned>(c));
            } else {
                esc[0] = static_cast<char>(c); esc[1] = 0;
            }
            pxu_append(dst, cap, used, esc);
        }
    }
    pxu_append(dst, cap, used, "\"");
}

int query_hex(unsigned char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

const char *query_value(const char *q, const char *key, char *out, size_t cap) {
    if (!out || !cap) return nullptr;
    out[0] = 0;
    const size_t klen = pxu_strlen(key);
    while (q && *q) {
        const char *eq = strchr(q, '=');
        if (!eq) return nullptr;
        if (static_cast<size_t>(eq - q) == klen && memcmp(q, key, klen) == 0) {
            const char *p = eq + 1;
            size_t n = 0;
            while (*p && *p != '&') {
                unsigned char c = static_cast<unsigned char>(*p++);
                if (c == '+') {
                    c = ' ';
                } else if (c == '%') {
                    const int hi = query_hex(static_cast<unsigned char>(p[0]));
                    const int lo = p[0] ? query_hex(static_cast<unsigned char>(p[1])) : -1;
                    if (hi < 0 || lo < 0) return nullptr;
                    c = static_cast<unsigned char>((hi << 4) | lo);
                    p += 2;
                }
                if (!c || n + 1 >= cap) return nullptr;
                out[n++] = static_cast<char>(c);
            }
            out[n] = 0;
            return out;
        }
        q = strchr(q, '&');
        if (!q) break;
        ++q;
    }
    return nullptr;
}

bool has_rom_extension(const char *s) {
    const char *dot = strrchr(s, '.');
    if (!dot || pxu_strlen(dot) != 4) return false;
    const char a = static_cast<char>(dot[1] | 0x20);
    const char b = static_cast<char>(dot[2] | 0x20);
    const char c = static_cast<char>(dot[3] | 0x20);
    return (a == 's' && b == 'f' && c == 'c')
        || (a == 's' && b == 'm' && c == 'c')
        || (a == 'f' && b == 'i' && c == 'g');
}

bool safe_rom_name(const char *s) {
    if (!s || !*s || pxu_strlen(s) > 60 || strstr(s, "..")) return false;
    for (const unsigned char *p = reinterpret_cast<const unsigned char *>(s); *p; ++p) {
        if (*p < 0x20 || *p == 0x7f || *p == '/' || *p == '\\') return false;
    }
    return has_rom_extension(s);
}

bool vfs_read_all(const char *path, uint8_t *dst, size_t size) {
    size_t off = 0;
    while (off < size) {
        size_t chunk = size - off;
        if (chunk > PIXEL_USER_VFS_MAX_CHUNK) chunk = PIXEL_USER_VFS_MAX_CHUNK;
        struct PixelUserVfsIoReq io;
        pxu_memset(&io, 0, sizeof(io));
        pxu_strcopy(io.path, sizeof(io.path), path);
        io.offset = static_cast<uint32_t>(off);
        io.length = static_cast<uint32_t>(chunk);
        io.buffer_va = reinterpret_cast<uint64_t>(dst + off);
        const int64_t rd = pxu_vfs_read(&io);
        if (rd <= 0) return false;
        off += static_cast<size_t>(rd);
    }
    return true;
}

bool vfs_write_all(const char *path, const uint8_t *src, size_t size) {
    size_t off = 0;
    while (off < size) {
        size_t chunk = size - off;
        if (chunk > PIXEL_USER_VFS_MAX_CHUNK) chunk = PIXEL_USER_VFS_MAX_CHUNK;
        struct PixelUserVfsIoReq io;
        pxu_memset(&io, 0, sizeof(io));
        pxu_strcopy(io.path, sizeof(io.path), path);
        io.offset = static_cast<uint32_t>(off);
        io.length = static_cast<uint32_t>(chunk);
        io.flags = (off == 0) ? 1u : 0u; /* truncate on first chunk */
        io.buffer_va = reinterpret_cast<uint64_t>(src + off);
        const int64_t wr = pxu_vfs_write(&io);
        if (wr != static_cast<int64_t>(chunk)) return false;
        off += chunk;
    }
    return true;
}

void save_sram() {
    if (!g_running || !g_rom_name[0]) return;
    const size_t sram_size = retro_get_memory_size(RETRO_MEMORY_SAVE_RAM);
    const void *sram = retro_get_memory_data(RETRO_MEMORY_SAVE_RAM);
    if (!sram || !sram_size || sram_size > 256u * 1024u) return;
    char sram_path[120];
    snprintf(sram_path, sizeof(sram_path), "/opt/roms/snes/%s.srm", g_rom_name);
    (void)vfs_write_all(sram_path, static_cast<const uint8_t *>(sram), sram_size);
}

void load_sram() {
    if (!g_rom_name[0]) return;
    const size_t sram_size = retro_get_memory_size(RETRO_MEMORY_SAVE_RAM);
    void *sram = retro_get_memory_data(RETRO_MEMORY_SAVE_RAM);
    if (!sram || !sram_size || sram_size > 256u * 1024u) return;
    char sram_path[120];
    snprintf(sram_path, sizeof(sram_path), "/opt/roms/snes/%s.srm", g_rom_name);
    struct PixelUserVfsStatReq st;
    pxu_memset(&st, 0, sizeof(st));
    pxu_strcopy(st.path, sizeof(st.path), sram_path);
    if (pxu_vfs_stat(&st) == 0 && !st.is_dir && st.size == sram_size) {
        (void)vfs_read_all(sram_path, static_cast<uint8_t *>(sram), sram_size);
    }
}

void cb_video(const void *data, unsigned width, unsigned height, size_t pitch) {
    if (!data || !width || !height || pitch < static_cast<size_t>(width) * 2u) return;
    const uint8_t *src = static_cast<const uint8_t *>(data);
    const unsigned out_w = width > 256u ? 256u : width;
    const unsigned out_h = height > 239u ? 239u : height;
    if (out_w == width && out_h == height) {
        for (unsigned y = 0; y < out_h; ++y) {
            pxu_memcpy(g_framebuf + y * 256u, src + y * pitch, out_w * 2u);
        }
    } else {
        for (unsigned y = 0; y < out_h; ++y) {
            const unsigned sy = y * height / out_h;
            const uint16_t *row = reinterpret_cast<const uint16_t *>(src + sy * pitch);
            uint16_t *dst = g_framebuf + y * 256u;
            for (unsigned x = 0; x < out_w; ++x) {
                dst[x] = row[x * width / out_w];
            }
        }
    }
    struct PixelUserDisplayFrame frame;
    frame.struct_size = sizeof(frame);
    frame.width = out_w;
    frame.height = out_h;
    frame.stride = 256;
    frame.pixels_va = reinterpret_cast<uint64_t>(g_framebuf);
    (void)pxu_display_present(&frame);
}

void cb_audio_sample(int16_t left, int16_t right) {
    if (g_audio_len + 2u <= 2048u) {
        g_audio_buf[g_audio_len++] = left;
        g_audio_buf[g_audio_len++] = right;
    }
}

size_t cb_audio_batch(const int16_t *data, size_t frames) {
    if (!data || !frames) return 0;
    size_t sent_frames = 0;
    constexpr size_t max_chunk_frames = PIXEL_USER_VFS_MAX_CHUNK / 4u;
    while (sent_frames < frames) {
        size_t n = frames - sent_frames;
        if (n > max_chunk_frames) n = max_chunk_frames;
        (void)pxu_audio_write(data + sent_frames * 2u, static_cast<uint32_t>(n * 4u));
        sent_frames += n;
    }
    return frames;
}

void cb_input_poll(void) {
    (void)pxu_gamepad_read(0, &g_usb_buttons[0]);
    (void)pxu_gamepad_read(1, &g_usb_buttons[1]);
}

int16_t cb_input_state(unsigned port, unsigned device, unsigned index, unsigned id) {
    if (port > 1 || device != RETRO_DEVICE_JOYPAD || index != 0) return 0;
    const uint16_t mask = static_cast<uint16_t>(g_usb_buttons[port] | g_http_buttons[port]);
    if (id == RETRO_DEVICE_ID_JOYPAD_MASK) return static_cast<int16_t>(mask);
    return (id < 16u && (mask & (1u << id))) ? 1 : 0;
}

bool cb_environment(unsigned cmd, void *data) {
    if (cmd == RETRO_ENVIRONMENT_GET_VARIABLE_UPDATE && data) {
        *static_cast<bool *>(data) = false;
        return true;
    }
    if (cmd == RETRO_ENVIRONMENT_GET_OVERSCAN && data) {
        *static_cast<bool *>(data) = false;
        return true;
    }
    if (cmd == RETRO_ENVIRONMENT_GET_CAN_DUPE && data) {
        *static_cast<bool *>(data) = true;
        return true;
    }
    if (cmd == RETRO_ENVIRONMENT_GET_INPUT_BITMASKS) return true;
    if (cmd == RETRO_ENVIRONMENT_SET_PIXEL_FORMAT && data) {
        return *static_cast<const enum retro_pixel_format *>(data) == RETRO_PIXEL_FORMAT_RGB565;
    }
    if (cmd == RETRO_ENVIRONMENT_GET_VARIABLE && data) {
        static_cast<struct retro_variable *>(data)->value = nullptr;
        return false;
    }
    return false;
}

void stop_emulation() {
    if (g_running) {
        save_sram();
        retro_unload_game();
        g_running = false;
        g_paused = false;
        g_rom_name[0] = 0;
        (void)pxu_display_release();
    }
    pxu_strcopy(g_status, sizeof(g_status), "stopped");
}

bool load_rom_from_vfs(const char *rom_name) {
    if (!g_core_ready || !safe_rom_name(rom_name)) return false;
    char full[120];
    snprintf(full, sizeof(full), "/opt/roms/snes/%s", rom_name);

    struct PixelUserVfsStatReq st;
    pxu_memset(&st, 0, sizeof(st));
    pxu_strcopy(st.path, sizeof(st.path), full);
    if (pxu_vfs_stat(&st) != 0 || st.is_dir || st.size < 32768u || st.size > 6u * 1024u * 1024u) {
        pxu_strcopy(g_status, sizeof(g_status), "invalid_rom");
        return false;
    }

    uint8_t *rom = static_cast<uint8_t *>(el0_malloc(static_cast<size_t>(st.size)));
    if (!rom) {
        pxu_strcopy(g_status, sizeof(g_status), "out_of_memory");
        return false;
    }
    if (!vfs_read_all(full, rom, static_cast<size_t>(st.size))) {
        el0_free(rom);
        pxu_strcopy(g_status, sizeof(g_status), "read_failed");
        return false;
    }

    if (g_running) {
        save_sram();
        retro_unload_game();
        g_running = false;
        g_paused = false;
    }

    struct retro_game_info info;
    pxu_memset(&info, 0, sizeof(info));
    info.path = full;
    info.data = rom;
    info.size = static_cast<size_t>(st.size);
    const bool ok = retro_load_game(&info);
    el0_free(rom);
    if (!ok) {
        pxu_strcopy(g_status, sizeof(g_status), "unsupported_rom");
        return false;
    }
    g_running = true;
    g_paused = false;
    g_frames = 0;
    pxu_strcopy(g_rom_name, sizeof(g_rom_name), rom_name);
    load_sram();
    pxu_strcopy(g_status, sizeof(g_status), "playing");
    return true;
}

bool save_state_slot(char slot) {
    if (!g_running || !g_rom_name[0]) return false;
    const size_t n = retro_serialize_size();
    if (n == 0 || n > 4u * 1024u * 1024u) return false;
    uint8_t *buf = static_cast<uint8_t *>(el0_malloc(n));
    if (!buf) return false;
    bool ok = retro_serialize(buf, n);
    if (ok) {
        char path[120];
        snprintf(path, sizeof(path), "/opt/roms/snes/%s.state%c", g_rom_name, slot);
        ok = vfs_write_all(path, buf, n);
    }
    el0_free(buf);
    return ok;
}

bool load_state_slot(char slot) {
    if (!g_running || !g_rom_name[0]) return false;
    char path[120];
    snprintf(path, sizeof(path), "/opt/roms/snes/%s.state%c", g_rom_name, slot);
    struct PixelUserVfsStatReq st;
    pxu_memset(&st, 0, sizeof(st));
    pxu_strcopy(st.path, sizeof(st.path), path);
    if (pxu_vfs_stat(&st) != 0 || st.is_dir || st.size == 0 || st.size > 4u * 1024u * 1024u)
        return false;
    uint8_t *buf = static_cast<uint8_t *>(el0_malloc(static_cast<size_t>(st.size)));
    if (!buf) return false;
    const bool ok = vfs_read_all(path, buf, static_cast<size_t>(st.size))
                 && retro_unserialize(buf, static_cast<size_t>(st.size));
    el0_free(buf);
    return ok;
}

void send_http_response(uint32_t req_id, uint32_t status, const char *body, uint32_t body_len) {
    struct PixelUserHttpResponse resp;
    pxu_memset(&resp, 0, sizeof(resp));
    resp.struct_size = sizeof(resp);
    resp.request_id = req_id;
    resp.status_code = status;
    resp.body_len = body_len;
    resp.body_va = reinterpret_cast<uint64_t>(body);
    pxu_strcopy(resp.content_type, sizeof(resp.content_type), "application/json");
    (void)pxu_http_respond(&resp);
}

void handle_http(const struct PixelUserHttpRequest *req) {
    uint32_t used = 0;
    uint32_t status = 200;
    g_resp_buf[0] = 0;
    const char *sub = req->subpath;
    const char *method = req->method;

    if ((!pxu_strcmp(sub, "/ui") || !pxu_strcmp(sub, "/") || !pxu_strcmp(sub, "")) &&
        !pxu_strcmp(method, "GET")) {
        pxu_append(g_resp_buf, sizeof(g_resp_buf), &used,
                   "{\"apiVersion\":1,\"id\":\"snes\",\"view\":\"snes\",\"title\":\"SNES\","
                   "\"category\":\"games\",\"subtitle\":\"Browser game session and ROM library (EL0)\","
                   "\"isolated\":true,\"state\":");
        json_append_string(g_resp_buf, sizeof(g_resp_buf), &used, g_status);
        pxu_append(g_resp_buf, sizeof(g_resp_buf), &used, ",\"rom\":");
        json_append_string(g_resp_buf, sizeof(g_resp_buf), &used, g_rom_name);
        pxu_append(g_resp_buf, sizeof(g_resp_buf), &used, "}");
    } else if (!pxu_strcmp(sub, "/status")) {
        pxu_append(g_resp_buf, sizeof(g_resp_buf), &used,
                   "{\"ok\":true,\"isolated\":true,\"el\":0,\"coreReady\":");
        pxu_append(g_resp_buf, sizeof(g_resp_buf), &used, g_core_ready ? "true" : "false");
        pxu_append(g_resp_buf, sizeof(g_resp_buf), &used, ",\"state\":");
        json_append_string(g_resp_buf, sizeof(g_resp_buf), &used, g_status);
        pxu_append(g_resp_buf, sizeof(g_resp_buf), &used, ",\"rom\":");
        json_append_string(g_resp_buf, sizeof(g_resp_buf), &used, g_rom_name);
        pxu_append(g_resp_buf, sizeof(g_resp_buf), &used, ",\"frame\":");
        pxu_append_u64(g_resp_buf, sizeof(g_resp_buf), &used, g_frames);
        pxu_append(g_resp_buf, sizeof(g_resp_buf), &used, ",\"phase\":");
        pxu_append_u64(g_resp_buf, sizeof(g_resp_buf), &used, g_phase);
        pxu_append(g_resp_buf, sizeof(g_resp_buf), &used, "}");
    } else if (!pxu_strcmp(sub, "/roms") && !pxu_strcmp(method, "GET")) {
        pxu_append(g_resp_buf, sizeof(g_resp_buf), &used, "{\"ok\":true,\"isolated\":true,\"roms\":[");
        bool first = true;
        uint32_t start_idx = 0;
        for (unsigned page = 0; page < 4; ++page) {
            struct PixelUserVfsDirEntry entries[32];
            struct PixelUserVfsListReq lreq;
            pxu_memset(&lreq, 0, sizeof(lreq));
            pxu_strcopy(lreq.path, sizeof(lreq.path), "/opt/roms/snes");
            lreq.start_index = start_idx;
            lreq.max_entries = 32;
            lreq.entries_va = reinterpret_cast<uint64_t>(entries);
            const int64_t count = pxu_vfs_list(&lreq);
            if (count <= 0) break;
            for (int64_t i = 0; i < count; ++i) {
                if (entries[i].is_dir || !has_rom_extension(entries[i].name)) continue;
                if (used + 128u >= sizeof(g_resp_buf)) break;
                if (!first) pxu_append(g_resp_buf, sizeof(g_resp_buf), &used, ",");
                first = false;
                pxu_append(g_resp_buf, sizeof(g_resp_buf), &used, "{\"name\":");
                json_append_string(g_resp_buf, sizeof(g_resp_buf), &used, entries[i].name);
                pxu_append(g_resp_buf, sizeof(g_resp_buf), &used, ",\"size\":");
                pxu_append_u64(g_resp_buf, sizeof(g_resp_buf), &used, entries[i].size);
                pxu_append(g_resp_buf, sizeof(g_resp_buf), &used, "}");
            }
            if (lreq.next_index == 0 || lreq.next_index <= start_idx) break;
            start_idx = lreq.next_index;
        }
        pxu_append(g_resp_buf, sizeof(g_resp_buf), &used, "]}");
    } else if (!pxu_strcmp(sub, "/launch") && !pxu_strcmp(method, "POST")) {
        char name[64];
        if (!query_value(req->query, "rom", name, sizeof(name)) || !safe_rom_name(name)) {
            status = 400;
            pxu_append(g_resp_buf, sizeof(g_resp_buf), &used, "{\"ok\":false,\"error\":\"invalid_rom\"}");
        } else if (!load_rom_from_vfs(name)) {
            status = 400;
            pxu_append(g_resp_buf, sizeof(g_resp_buf), &used, "{\"ok\":false,\"error\":");
            json_append_string(g_resp_buf, sizeof(g_resp_buf), &used, g_status);
            pxu_append(g_resp_buf, sizeof(g_resp_buf), &used, "}");
        } else {
            pxu_append(g_resp_buf, sizeof(g_resp_buf), &used, "{\"ok\":true,\"state\":\"playing\",\"rom\":");
            json_append_string(g_resp_buf, sizeof(g_resp_buf), &used, g_rom_name);
            pxu_append(g_resp_buf, sizeof(g_resp_buf), &used, "}");
        }
    } else if (!pxu_strcmp(sub, "/stop") && !pxu_strcmp(method, "POST")) {
        stop_emulation();
        pxu_append(g_resp_buf, sizeof(g_resp_buf), &used, "{\"ok\":true,\"state\":\"stopped\"}");
    } else if (!pxu_strcmp(sub, "/pause") && !pxu_strcmp(method, "POST")) {
        if (!g_running) {
            status = 409;
            pxu_append(g_resp_buf, sizeof(g_resp_buf), &used, "{\"ok\":false,\"error\":\"not_running\"}");
        } else {
            g_paused = !g_paused;
            pxu_strcopy(g_status, sizeof(g_status), g_paused ? "paused" : "playing");
            pxu_append(g_resp_buf, sizeof(g_resp_buf), &used, "{\"ok\":true,\"state\":");
            json_append_string(g_resp_buf, sizeof(g_resp_buf), &used, g_status);
            pxu_append(g_resp_buf, sizeof(g_resp_buf), &used, "}");
        }
    } else if (!pxu_strcmp(sub, "/reset") && !pxu_strcmp(method, "POST")) {
        if (!g_running) {
            status = 409;
            pxu_append(g_resp_buf, sizeof(g_resp_buf), &used, "{\"ok\":false,\"error\":\"not_running\"}");
        } else {
            retro_reset();
            pxu_append(g_resp_buf, sizeof(g_resp_buf), &used, "{\"ok\":true}");
        }
    } else if (!pxu_strcmp(sub, "/input") && !pxu_strcmp(method, "POST")) {
        char val[16], player[8] = "0";
        (void)query_value(req->query, "player", player, sizeof(player));
        bool ok = (player[0] == '0' || player[0] == '1') && player[1] == 0
               && query_value(req->query, "buttons", val, sizeof(val)) != nullptr && val[0] != 0;
        unsigned v = 0;
        for (const char *p = val; ok && *p; ++p) {
            if (*p < '0' || *p > '9') { ok = false; break; }
            v = v * 10u + static_cast<unsigned>(*p - '0');
            if (v > 65535u) { ok = false; break; }
        }
        if (!ok) {
            status = 400;
            pxu_append(g_resp_buf, sizeof(g_resp_buf), &used, "{\"ok\":false,\"error\":\"bad_input\"}");
        } else {
            g_http_buttons[static_cast<unsigned>(player[0] - '0')] = static_cast<uint16_t>(v);
            pxu_append(g_resp_buf, sizeof(g_resp_buf), &used, "{\"ok\":true}");
        }
    } else if ((!pxu_strcmp(sub, "/save") || !pxu_strcmp(sub, "/load")) && !pxu_strcmp(method, "POST")) {
        char slot[8] = "";
        const bool has_slot = query_value(req->query, "slot", slot, sizeof(slot)) != nullptr;
        /* Legacy EL0 body-based ROM load when POST /load has no slot= parameter. */
        if (!pxu_strcmp(sub, "/load") && !has_slot && req->body_len > 0) {
            char name[64];
            if (req->body_len >= sizeof(name)) {
                status = 400;
                pxu_append(g_resp_buf, sizeof(g_resp_buf), &used, "{\"ok\":false,\"error\":\"rom_name_too_long\"}");
            } else {
                pxu_memcpy(name, req->body, req->body_len);
                name[req->body_len] = 0;
                if (!load_rom_from_vfs(name)) {
                    status = 400;
                    pxu_append(g_resp_buf, sizeof(g_resp_buf), &used, "{\"ok\":false,\"error\":\"rom_load_failed\"}");
                } else {
                    pxu_append(g_resp_buf, sizeof(g_resp_buf), &used, "{\"ok\":true,\"running\":true}");
                }
            }
        } else if (!g_running) {
            status = 409;
            pxu_append(g_resp_buf, sizeof(g_resp_buf), &used, "{\"ok\":false,\"error\":\"not_running\"}");
        } else {
            if (!has_slot) { slot[0] = '0'; slot[1] = 0; }
            if (slot[0] < '0' || slot[0] > '3' || slot[1] != 0) {
                status = 400;
                pxu_append(g_resp_buf, sizeof(g_resp_buf), &used, "{\"ok\":false,\"error\":\"bad_slot\"}");
            } else {
                const bool ok = !pxu_strcmp(sub, "/save") ? save_state_slot(slot[0])
                                                         : load_state_slot(slot[0]);
                if (!ok) {
                    status = 400;
                    pxu_append(g_resp_buf, sizeof(g_resp_buf), &used, "{\"ok\":false,\"error\":\"state_io_failed\"}");
                } else {
                    pxu_append(g_resp_buf, sizeof(g_resp_buf), &used, "{\"ok\":true}");
                }
            }
        }
    } else {
        status = 404;
        pxu_append(g_resp_buf, sizeof(g_resp_buf), &used, "{\"ok\":false,\"error\":\"not_found\"}");
    }

    send_http_response(req->request_id, status, g_resp_buf, used);
}

} // namespace

int pixel_user_main(void) {
    heap_init();
    retro_set_environment(cb_environment);
    retro_set_video_refresh(cb_video);
    retro_set_audio_sample(cb_audio_sample);
    retro_set_audio_sample_batch(cb_audio_batch);
    retro_set_input_poll(cb_input_poll);
    retro_set_input_state(cb_input_state);
    retro_init();
    g_core_ready = pixel_snes_core_ready();

    const char *msg = g_core_ready ? "snes EL0 emulator ready" : "snes EL0 core init failed";
    (void)pxu_log(msg, static_cast<uint32_t>(pxu_strlen(msg)));
    if (!g_core_ready) {
        pxu_strcopy(g_status, sizeof(g_status), "core_init_failed");
    }

    const char *prefix = "/api/v1/ext/snes";
    if (pxu_http_register(prefix, static_cast<uint32_t>(pxu_strlen(prefix))) < 0) return 1;

    struct PixelUserHttpRequest req;
    uint64_t next_frame_ms = pxu_clock_ms();
    for (;;) {
        if (pxu_http_poll(&req) == 0) {
            handle_http(&req);
        }
        if (g_running && !g_paused) {
            const uint64_t now = pxu_clock_ms();
            if (now >= next_frame_ms) {
                retro_run();
                ++g_frames;
                if (g_audio_len > 0) {
                    (void)pxu_audio_write(g_audio_buf, g_audio_len * 2u);
                    g_audio_len = 0;
                }
                next_frame_ms = (now - next_frame_ms > 100u) ? (now + 16u) : (next_frame_ms + 16u);
            }
        }
        pxu_yield();
    }
    return 0;
}
