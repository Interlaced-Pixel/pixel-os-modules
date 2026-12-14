/* SPDX-License-Identifier: GPL-3.0-or-later */
/* In-kernel SNES emulator module for Pixel-OS (Snes9x 2002 libretro core) */
#include <pixel_module_abi.h>
#include <libretro.h>
#include <stdio.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <math.h>

static const PixelHostApi *H;
static volatile bool StopRequested;

static double snes_sin(double x) {
    if (!(x == x) || x > 1e9 || x < -1e9) return 0.0;
    constexpr double pi = 3.14159265358979323846;
    constexpr double tau = 6.28318530717958647692;
    constexpr double inv_tau = 0.15915494309189533577;
    const long long k = static_cast<long long>(x * inv_tau + (x >= 0.0 ? 0.5 : -0.5));
    x -= static_cast<double>(k) * tau;
    if (x > pi) x -= tau;
    else if (x < -pi) x += tau;
    const double x2 = x * x;
    return x * (1.0 + x2 * (-1.0 / 6.0 + x2 * (1.0 / 120.0 + x2 * (-1.0 / 5040.0
               + x2 * (1.0 / 362880.0 - x2 / 39916800.0)))));
}
extern "C" double sin(double x) { return snes_sin(x); }
extern "C" double cos(double x) { return snes_sin(x + 1.57079632679489661923); }
extern "C" double tan(double x) { const double c = cos(x); return (c > -1e-9 && c < 1e-9) ? 0.0 : sin(x) / c; }
extern "C" double atan(double x) {
    if (!(x == x)) return 0.0;
    constexpr double pi2 = 1.57079632679489661923;
    const bool neg = x < 0.0;
    if (neg) x = -x;
    const bool inv = x > 1.0;
    if (inv) x = 1.0 / x;
    double a = x * (0.7853981633974483 + 0.273 * (1.0 - x));
    if (inv) a = pi2 - a;
    return neg ? -a : a;
}
extern "C" double sqrt(double x) {
    if (x <= 0.0 || !(x == x)) return 0.0;
    double r;
    __asm__("fsqrt %d0, %d1" : "=w"(r) : "w"(x));
    return r;
}
extern "C" float sinf(float x) { return static_cast<float>(sin(x)); }
extern "C" float cosf(float x) { return static_cast<float>(cos(x)); }
extern "C" float tanf(float x) { return static_cast<float>(tan(x)); }
extern "C" float sqrtf(float x) {
    if (x <= 0.0f || !(x == x)) return 0.0f;
    float r;
    __asm__("fsqrt %s0, %s1" : "=w"(r) : "w"(x));
    return r;
}
static unsigned RandomState = 0x534e4553u;
extern "C" void srand(unsigned seed) { RandomState = seed ? seed : 1u; }
extern "C" int rand(void) {
    RandomState ^= RandomState << 13;
    RandomState ^= RandomState >> 17;
    RandomState ^= RandomState << 5;
    return static_cast<int>(RandomState & 0x7fffffffu);
}
extern "C" char *strcat(char *dst, const char *src) {
    char *p = dst + strlen(dst);
    while ((*p++ = *src++)) {}
    return dst;
}
extern "C" void exit(int) { __atomic_store_n(&StopRequested, true, __ATOMIC_RELEASE); }

extern "C" int sscanf(const char *src, const char *fmt, ...) {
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
extern "C" int sprintf(char *dst, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    const int n = vsnprintf(dst, 4096, fmt, ap);
    va_end(ap);
    return n;
}
extern "C" int printf(const char *, ...) { return 0; }
extern "C" time_t time(time_t *result) {
    const time_t now = H ? static_cast<time_t>(H->uptime_sec()) : 0;
    if (result) *result = now;
    return now;
}
extern "C" long strtol(const char *s, char **endptr, int base) {
    if (!s) { if (endptr) *endptr = nullptr; return 0; }
    const char *orig = s;
    while (*s == ' ' || *s == '\t' || *s == '\n' || *s == '\r') ++s;
    const bool neg = *s == '-';
    if (*s == '-' || *s == '+') ++s;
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
    unsigned n = 0;
    for (;;) {
        unsigned d;
        if (*s >= '0' && *s <= '9') d = static_cast<unsigned>(*s - '0');
        else if (*s >= 'a' && *s <= 'z') d = static_cast<unsigned>(*s - 'a' + 10);
        else if (*s >= 'A' && *s <= 'Z') d = static_cast<unsigned>(*s - 'A' + 10);
        else break;
        if (d >= static_cast<unsigned>(base)) break;
        v = v * base + static_cast<long>(d);
        ++s;
        ++n;
    }
    if (endptr) *endptr = const_cast<char *>(n ? s : orig);
    return neg ? -v : v;
}

static void swap_bytes(uint8_t *a, uint8_t *b, size_t size) {
    if (a == b) return;
    for (size_t i = 0; i < size; ++i) {
        const uint8_t t = a[i];
        a[i] = b[i];
        b[i] = t;
    }
}
static void sift_down(uint8_t *arr, size_t start, size_t end, size_t size,
                      int (*compare)(const void *, const void *)) {
    size_t root = start;
    while (root * 2 + 1 <= end) {
        size_t child = root * 2 + 1;
        size_t sw = root;
        if (compare(arr + sw * size, arr + child * size) < 0) sw = child;
        if (child + 1 <= end && compare(arr + sw * size, arr + (child + 1) * size) < 0)
            sw = child + 1;
        if (sw == root) return;
        swap_bytes(arr + root * size, arr + sw * size, size);
        root = sw;
    }
}
extern "C" void qsort(void *base, size_t count, size_t size,
                      int (*compare)(const void *, const void *)) {
    if (!base || !compare || count < 2 || !size) return;
    auto *bytes = static_cast<uint8_t *>(base);
    for (size_t start = count / 2; start > 0; --start)
        sift_down(bytes, start - 1, count - 1, size, compare);
    for (size_t end = count - 1; end > 0; --end) {
        swap_bytes(bytes, bytes + end * size, size);
        sift_down(bytes, 0, end - 1, size, compare);
    }
}
extern "C" void *bsearch(const void *key, const void *base, size_t count, size_t size,
                         int (*compare)(const void *, const void *)) {
    if (!key || !base || !compare || !size) return nullptr;
    auto *bytes = static_cast<const uint8_t *>(base);
    size_t lo = 0, hi = count;
    while (lo < hi) {
        const size_t mid = lo + (hi - lo) / 2;
        const int c = compare(key, bytes + mid * size);
        if (!c) return const_cast<uint8_t *>(bytes + mid * size);
        if (c < 0) hi = mid; else lo = mid + 1;
    }
    return nullptr;
}

extern "C" {
unsigned retro_api_version(void);
void retro_set_environment(retro_environment_t);
void retro_set_video_refresh(retro_video_refresh_t);
void retro_set_audio_sample(retro_audio_sample_t);
void retro_set_audio_sample_batch(retro_audio_sample_batch_t);
void retro_set_input_poll(retro_input_poll_t);
void retro_set_input_state(retro_input_state_t);
void retro_init(void);
void retro_deinit(void);
bool retro_load_game(const struct retro_game_info *);
void retro_unload_game(void);
void retro_run(void);
bool pixel_snes_core_ready(void);
size_t retro_serialize_size(void);
bool retro_serialize(void *, size_t);
bool retro_unserialize(const void *, size_t);
void *retro_get_memory_data(unsigned);
size_t retro_get_memory_size(unsigned);
void retro_reset(void);
}

static PixelModuleHandle Owner;
static void *Lock;
static volatile bool Running;
static volatile bool CoreReady;
static volatile bool Paused;
static volatile unsigned CorePhase;
extern "C" void pixel_snes_progress(unsigned p) { __atomic_store_n(&CorePhase, p, __ATOMIC_RELEASE); }

static uint16_t Frame[256 * 239];
static unsigned FrameW = 256, FrameH = 224, FrameSeq;
static constexpr unsigned kAudioRingSamples = 32768u;
static int16_t Audio[kAudioRingSamples];
static volatile unsigned AudioRead, AudioWrite;
static volatile uint16_t Buttons[2];
static char CurrentRom[64];
static char Status[40] = "stopped";

static void set_status(const char *s) {
    if (!H || !Lock) {
        strncpy(Status, s, sizeof(Status) - 1);
        Status[sizeof(Status) - 1] = 0;
        return;
    }
    H->mutex_lock(Lock);
    strncpy(Status, s, sizeof(Status) - 1);
    Status[sizeof(Status) - 1] = 0;
    H->mutex_unlock(Lock);
}

static void snapshot_status(char *status_out, size_t status_cap,
                            char *rom_out, size_t rom_cap, unsigned *frame_out) {
    if (H && Lock) H->mutex_lock(Lock);
    if (status_out && status_cap) {
        strncpy(status_out, Status, status_cap - 1);
        status_out[status_cap - 1] = 0;
    }
    if (rom_out && rom_cap) {
        strncpy(rom_out, CurrentRom, rom_cap - 1);
        rom_out[rom_cap - 1] = 0;
    }
    if (frame_out) *frame_out = FrameSeq;
    if (H && Lock) H->mutex_unlock(Lock);
}

static bool env(unsigned cmd, void *data) {
    if (cmd == RETRO_ENVIRONMENT_GET_VARIABLE_UPDATE && data) { *static_cast<bool *>(data) = false; return true; }
    if (cmd == RETRO_ENVIRONMENT_GET_OVERSCAN && data) { *static_cast<bool *>(data) = false; return true; }
    if (cmd == RETRO_ENVIRONMENT_GET_CAN_DUPE && data) { *static_cast<bool *>(data) = true; return true; }
    if (cmd == RETRO_ENVIRONMENT_GET_INPUT_BITMASKS) return true;
    if (cmd == RETRO_ENVIRONMENT_SET_PIXEL_FORMAT && data)
        return *static_cast<enum retro_pixel_format *>(data) == RETRO_PIXEL_FORMAT_RGB565;
    if (cmd == RETRO_ENVIRONMENT_GET_VARIABLE && data) {
        static_cast<struct retro_variable *>(data)->value = nullptr;
        return false;
    }
    return false;
}

static void video(const void *pixels, unsigned w, unsigned h, size_t pitch) {
    if (!pixels || !w || !h || pitch < static_cast<size_t>(w) * 2u) return;
    const unsigned out_w = w > 256u ? 256u : w;
    const unsigned out_h = h > 239u ? 239u : h;
    const uint8_t *src = static_cast<const uint8_t *>(pixels);
    if (out_w == w && out_h == h) {
        for (unsigned y = 0; y < out_h; ++y)
            memcpy(Frame + y * 256u, src + y * pitch, out_w * 2u);
    } else {
        for (unsigned y = 0; y < out_h; ++y) {
            const unsigned sy = y * h / out_h;
            const uint16_t *row = reinterpret_cast<const uint16_t *>(src + sy * pitch);
            uint16_t *dst = Frame + y * 256u;
            for (unsigned x = 0; x < out_w; ++x)
                dst[x] = row[x * w / out_w];
        }
    }
    FrameW = out_w;
    FrameH = out_h;
    ++FrameSeq;
    if (H && H->abi_version >= 5 && H->display_present) {
        (void)H->display_present(Owner, Frame, out_w, out_h, 256u);
    }
}

static void audio_one(int16_t l, int16_t r) {
    const unsigned wr = __atomic_load_n(&AudioWrite, __ATOMIC_RELAXED);
    const unsigned next = (wr + 2u) & (kAudioRingSamples - 1u);
    if (next != __atomic_load_n(&AudioRead, __ATOMIC_ACQUIRE)) {
        Audio[wr] = l;
        Audio[(wr + 1u) & (kAudioRingSamples - 1u)] = r;
        __atomic_store_n(&AudioWrite, next, __ATOMIC_RELEASE);
    }
}

static size_t audio_batch(const int16_t *data, size_t frames) {
    if (!data) return 0;
    for (size_t i = 0; i < frames; ++i) audio_one(data[i * 2], data[i * 2 + 1]);
    return frames;
}

static void input_poll(void) {}
static int16_t input_state(unsigned port, unsigned device, unsigned, unsigned id) {
    if (device != RETRO_DEVICE_JOYPAD || port > 1) return 0;
    uint16_t b = __atomic_load_n(&Buttons[port], __ATOMIC_ACQUIRE);
    if (H && H->abi_version >= 5 && H->input_gamepad) {
        uint16_t usb = 0;
        if (H->input_gamepad(Owner, port, &usb)) b |= usb;
    }
    if (id == RETRO_DEVICE_ID_JOYPAD_MASK) return static_cast<int16_t>(b);
    return id < 16u && (b & (1u << id)) ? 1 : 0;
}

struct LoadJob { struct retro_game_info game; bool initialized; bool loaded; };
struct WorkDone { volatile bool done; };
static void work_done(void *arg) {
    __atomic_store_n(&static_cast<WorkDone *>(arg)->done, true, __ATOMIC_RELEASE);
}
static bool submit_and_poll(PixelWorkFn fn, void *arg) {
    if (!H || !H->work_submit) return false;
    WorkDone done{false};
    if (!H->work_submit(fn, arg, 2, work_done, &done)) return false;
    while (!__atomic_load_n(&done.done, __ATOMIC_ACQUIRE)) H->msleep(1);
    return true;
}

static void load_libretro(void *arg) {
    auto *job = static_cast<LoadJob *>(arg);
    retro_set_environment(env);
    retro_set_video_refresh(video);
    retro_set_audio_sample(audio_one);
    retro_set_audio_sample_batch(audio_batch);
    retro_set_input_poll(input_poll);
    retro_set_input_state(input_state);
    pixel_snes_progress(1); retro_init(); pixel_snes_progress(2);
    job->initialized = pixel_snes_core_ready();
    if (!job->initialized) return;
    pixel_snes_progress(3); job->loaded = retro_load_game(&job->game); pixel_snes_progress(8);
    if (!job->loaded) retro_deinit();
}
static void run_libretro(void *) {
    pixel_snes_progress(9); retro_run(); pixel_snes_progress(10);
}
static void unload_libretro(void *) { retro_unload_game(); retro_deinit(); }

static void emulation_task(void *) {
    char rom_name[64];
    snapshot_status(nullptr, 0, rom_name, sizeof(rom_name), nullptr);

    struct retro_game_info game{};
    PixelHostStat st{};
    char path[96];
    snprintf(path, sizeof(path), "/opt/roms/snes/%s", rom_name);
    if (!H->vfs_stat(path, &st) || st.is_dir || st.size < 32768 || st.size > 6 * 1024 * 1024) {
        set_status("invalid_rom");
        __atomic_store_n(&Running, false, __ATOMIC_RELEASE);
        return;
    }
    auto *rom = static_cast<uint8_t *>(H->alloc(static_cast<size_t>(st.size)));
    if (!rom) {
        set_status("out_of_memory");
        __atomic_store_n(&Running, false, __ATOMIC_RELEASE);
        return;
    }
    bool ok = false;
    const int n = H->vfs_read(path, 0, rom, static_cast<unsigned>(st.size), &ok);
    if (!ok || n != static_cast<int>(st.size)) {
        H->free(rom);
        set_status("read_failed");
        __atomic_store_n(&Running, false, __ATOMIC_RELEASE);
        return;
    }
    game.data = rom;
    game.size = static_cast<size_t>(st.size);
    game.path = nullptr;
    game.meta = nullptr;

    LoadJob load{game, false, false};
    if (!submit_and_poll(load_libretro, &load) || !load.loaded) {
        H->free(rom);
        set_status(load.initialized ? "unsupported_rom" : "core_init_failed");
        __atomic_store_n(&Running, false, __ATOMIC_RELEASE);
        return;
    }

    char sram_path[96];
    snprintf(sram_path, sizeof(sram_path), "/opt/roms/snes/%s.srm", rom_name);
    size_t sram_size = retro_get_memory_size(RETRO_MEMORY_SAVE_RAM);
    void *sram = retro_get_memory_data(RETRO_MEMORY_SAVE_RAM);
    PixelHostStat sram_stat{};
    if (sram && sram_size && sram_size <= 256u * 1024u &&
        H->vfs_stat(sram_path, &sram_stat) && !sram_stat.is_dir && sram_stat.size == sram_size) {
        bool sram_ok = false;
        const int sr = H->vfs_read(sram_path, 0, static_cast<uint8_t *>(sram),
                                   static_cast<unsigned>(sram_size), &sram_ok);
        if (!sram_ok || sr != static_cast<int>(sram_size))
            H->log("warn", "snes", "Ignoring incomplete SRAM save");
    }

    __atomic_store_n(&CoreReady, true, __ATOMIC_RELEASE);
    set_status("playing");

    unsigned last = H->uptime_ms();
    while (!__atomic_load_n(&StopRequested, __ATOMIC_ACQUIRE)) {
        if (__atomic_load_n(&Paused, __ATOMIC_ACQUIRE)) {
            H->msleep(10);
            last = H->uptime_ms();
            continue;
        }
        H->mutex_lock(Lock);
        const bool frame_ok = submit_and_poll(run_libretro, nullptr);
        H->mutex_unlock(Lock);
        if (!frame_ok) {
            set_status("worker_unavailable");
            __atomic_store_n(&StopRequested, true, __ATOMIC_RELEASE);
            break;
        }
        const unsigned now = H->uptime_ms();
        const unsigned elapsed = now - last;
        if (elapsed < 16u) H->msleep(16u - elapsed);
        else H->msleep(1);
        last = H->uptime_ms();
    }

    H->mutex_lock(Lock);
    __atomic_store_n(&CoreReady, false, __ATOMIC_RELEASE);
    sram_size = retro_get_memory_size(RETRO_MEMORY_SAVE_RAM);
    sram = retro_get_memory_data(RETRO_MEMORY_SAVE_RAM);
    uint8_t *sram_copy = nullptr;
    if (sram && sram_size && sram_size <= 256u * 1024u) {
        sram_copy = static_cast<uint8_t *>(H->alloc(sram_size));
        if (sram_copy) memcpy(sram_copy, sram, sram_size);
    }
    if (H->abi_version >= 5 && H->display_release) H->display_release(Owner);
    (void)submit_and_poll(unload_libretro, nullptr);
    H->mutex_unlock(Lock);

    if (sram_copy) {
        (void)H->vfs_write(sram_path, 0, sram_copy, static_cast<unsigned>(sram_size), true, false);
        H->free(sram_copy);
    }
    H->free(rom);
    __atomic_store_n(&Paused, false, __ATOMIC_RELEASE);
    set_status("stopped");
    __atomic_store_n(&Running, false, __ATOMIC_RELEASE);
}

static void append(char *out, unsigned cap, unsigned *used, const char *s) {
    if (*used >= cap) return;
    unsigned n = static_cast<unsigned>(strlen(s));
    if (n > cap - *used - 1) n = cap - *used - 1;
    memcpy(out + *used, s, n);
    *used += n;
    out[*used] = 0;
}
static void json_string(char *out, unsigned cap, unsigned *used, const char *s) {
    append(out, cap, used, "\"");
    for (; *s && *used + 8 < cap; ++s) {
        char b[8];
        const unsigned char c = static_cast<unsigned char>(*s);
        if (c == '"' || c == '\\') { b[0] = '\\'; b[1] = static_cast<char>(c); b[2] = 0; }
        else if (c < 32) { snprintf(b, sizeof(b), "\\u%04x", c); }
        else { b[0] = static_cast<char>(c); b[1] = 0; }
        append(out, cap, used, b);
    }
    append(out, cap, used, "\"");
}
static int query_hex(unsigned char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}
static const char *query_value(const char *q, const char *key, char *out, unsigned cap) {
    if (!out || !cap) return nullptr;
    out[0] = 0;
    const unsigned k = static_cast<unsigned>(strlen(key));
    while (q && *q) {
        const char *equals = strchr(q, '=');
        if (!equals) return nullptr;
        if (static_cast<unsigned>(equals - q) == k && !memcmp(q, key, k)) {
            const char *p = equals + 1;
            unsigned n = 0;
            while (*p && *p != '&') {
                unsigned char c = static_cast<unsigned char>(*p++);
                if (c == '+') c = ' ';
                else if (c == '%') {
                    const int high = query_hex(static_cast<unsigned char>(p[0]));
                    const int low = p[0] ? query_hex(static_cast<unsigned char>(p[1])) : -1;
                    if (high < 0 || low < 0) return nullptr;
                    c = static_cast<unsigned char>((high << 4) | low);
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
static const char *extension(const char *s) {
    const char *dot = nullptr;
    for (const char *p = s; *p; ++p) if (*p == '.') dot = p;
    return dot;
}
static bool has_rom_extension(const char *s) {
    const char *e = extension(s);
    if (!e || strlen(e) != 4) return false;
    const char a = static_cast<char>(e[1] | 0x20);
    const char b = static_cast<char>(e[2] | 0x20);
    const char c = static_cast<char>(e[3] | 0x20);
    return (a == 's' && b == 'f' && c == 'c')
        || (a == 's' && b == 'm' && c == 'c')
        || (a == 'f' && b == 'i' && c == 'g');
}
static bool safe_rom_name(const char *s) {
    if (!s || !*s || strlen(s) > 60 || strstr(s, "..") || strchr(s, '/')) return false;
    for (const unsigned char *p = reinterpret_cast<const unsigned char *>(s); *p; ++p)
        if (*p < 0x20 || *p == 0x7f || *p == '/' || *p == '\\') return false;
    return has_rom_extension(s);
}

static int route(void *, const char *method, const char *sub, const char *query,
                 const char *, unsigned, char *out, unsigned *out_len, const char **ctype) {
    if (!out || !out_len || *out_len < 32) return 500;
    *ctype = "application/json";
    out[0] = 0;
    unsigned used = 0, cap = *out_len;
    if ((!strcmp(sub, "/ui") || !strcmp(sub, "/") || !strcmp(sub, "")) && !strcmp(method, "GET")) {
        char st[40], rom[64];
        snapshot_status(st, sizeof(st), rom, sizeof(rom), nullptr);
        append(out, cap, &used,
               "{\"apiVersion\":1,\"id\":\"snes\",\"view\":\"snes\",\"title\":\"SNES\","
               "\"category\":\"games\",\"subtitle\":\"Browser game session and ROM library\",\"state\":");
        json_string(out, cap, &used, st);
        append(out, cap, &used, ",\"rom\":");
        json_string(out, cap, &used, rom);
        append(out, cap, &used, "}");
    } else if (!strcmp(sub, "/status")) {
        char st[40], rom[64];
        unsigned frame_seq = 0;
        snapshot_status(st, sizeof(st), rom, sizeof(rom), &frame_seq);
        append(out, cap, &used, "{\"ok\":true,\"state\":");
        json_string(out, cap, &used, st);
        append(out, cap, &used, ",\"rom\":");
        json_string(out, cap, &used, rom);
        append(out, cap, &used, ",\"frame\":");
        char b[24];
        snprintf(b, sizeof(b), "%u", frame_seq);
        append(out, cap, &used, b);
        append(out, cap, &used, ",\"phase\":");
        snprintf(b, sizeof(b), "%u", __atomic_load_n(&CorePhase, __ATOMIC_ACQUIRE));
        append(out, cap, &used, b);
        append(out, cap, &used, "}");
    } else if (!strcmp(sub, "/roms") && !strcmp(method, "GET")) {
        PixelHostDirEntry e[64]{};
        uint32_t next = 0;
        const int count = H->vfs_list("/opt/roms/snes", 0, e, 64, &next);
        append(out, cap, &used, "{\"ok\":true,\"roms\":[");
        bool first = true;
        for (int i = 0; i < count; ++i) {
            if (e[i].is_dir || !has_rom_extension(e[i].name)) continue;
            if (!first) append(out, cap, &used, ",");
            first = false;
            append(out, cap, &used, "{\"name\":");
            json_string(out, cap, &used, e[i].name);
            append(out, cap, &used, ",\"size\":");
            char b[24];
            snprintf(b, sizeof(b), "%llu", (unsigned long long)e[i].size);
            append(out, cap, &used, b);
            append(out, cap, &used, "}");
        }
        append(out, cap, &used, "]}");
    } else if (!strcmp(sub, "/launch") && !strcmp(method, "POST")) {
        char name[64];
        if (!query_value(query, "rom", name, sizeof(name)) || !safe_rom_name(name)) return 400;
        if (__atomic_exchange_n(&Running, true, __ATOMIC_ACQ_REL)) {
            char st[40], rom[64];
            snapshot_status(st, sizeof(st), rom, sizeof(rom), nullptr);
            append(out, cap, &used, "{\"ok\":true,\"state\":");
            json_string(out, cap, &used, st);
            append(out, cap, &used, ",\"rom\":");
            json_string(out, cap, &used, rom);
            append(out, cap, &used, "}");
            *out_len = used;
            return 200;
        }
        (void)H->vfs_mkdir("/opt/roms");
        (void)H->vfs_mkdir("/opt/roms/snes");
        H->mutex_lock(Lock);
        strncpy(CurrentRom, name, sizeof(CurrentRom) - 1);
        CurrentRom[sizeof(CurrentRom) - 1] = 0;
        strncpy(Status, "loading", sizeof(Status) - 1);
        Status[sizeof(Status) - 1] = 0;
        H->mutex_unlock(Lock);
        __atomic_store_n(&StopRequested, false, __ATOMIC_RELEASE);
        __atomic_store_n(&Paused, false, __ATOMIC_RELEASE);
        __atomic_store_n(&CoreReady, false, __ATOMIC_RELEASE);
        if (H->task_spawn(emulation_task, nullptr, 65536, "snes-core") != 0) {
            set_status("error");
            __atomic_store_n(&Running, false, __ATOMIC_RELEASE);
            return 500;
        }
        append(out, cap, &used, "{\"ok\":true,\"state\":\"loading\"}");
    } else if (!strcmp(sub, "/stop") && !strcmp(method, "POST")) {
        __atomic_store_n(&StopRequested, true, __ATOMIC_RELEASE);
        append(out, cap, &used, "{\"ok\":true}");
    } else if (!strcmp(sub, "/pause") && !strcmp(method, "POST")) {
        if (!__atomic_load_n(&CoreReady, __ATOMIC_ACQUIRE)) return 409;
        const bool next_paused = !__atomic_load_n(&Paused, __ATOMIC_ACQUIRE);
        __atomic_store_n(&Paused, next_paused, __ATOMIC_RELEASE);
        set_status(next_paused ? "paused" : "playing");
        append(out, cap, &used, "{\"ok\":true}");
    } else if (!strcmp(sub, "/reset") && !strcmp(method, "POST")) {
        H->mutex_lock(Lock);
        if (!__atomic_load_n(&CoreReady, __ATOMIC_ACQUIRE)) {
            H->mutex_unlock(Lock);
            return 409;
        }
        retro_reset();
        H->mutex_unlock(Lock);
        append(out, cap, &used, "{\"ok\":true}");
    } else if (!strcmp(sub, "/input") && !strcmp(method, "POST")) {
        char value[16], player[8] = "0";
        (void)query_value(query, "player", player, sizeof(player));
        if ((player[0] != '0' && player[0] != '1') || player[1] ||
            !query_value(query, "buttons", value, sizeof(value)) || !value[0])
            return 400;
        unsigned v = 0;
        for (const char *p = value; *p; ++p) {
            if (*p < '0' || *p > '9') return 400;
            v = v * 10u + static_cast<unsigned>(*p - '0');
            if (v > 65535u) return 400;
        }
        __atomic_store_n(&Buttons[static_cast<unsigned>(player[0] - '0')],
                         static_cast<uint16_t>(v), __ATOMIC_RELEASE);
        append(out, cap, &used, "{\"ok\":true}");
    } else if (!strcmp(sub, "/frame") && !strcmp(method, "GET")) {
        *ctype = "application/octet-stream";
        H->mutex_lock(Lock);
        const uint16_t fw = static_cast<uint16_t>(FrameW);
        const uint16_t fh = static_cast<uint16_t>(FrameH);
        const uint32_t seq = FrameSeq;
        const unsigned bytes = static_cast<unsigned>(fw) * static_cast<unsigned>(fh) * 2u;
        if (bytes + 8u > cap) {
            H->mutex_unlock(Lock);
            return 500;
        }
        memcpy(out, &fw, 2);
        memcpy(out + 2, &fh, 2);
        memcpy(out + 4, &seq, 4);
        for (unsigned y = 0; y < fh; ++y) {
            memcpy(out + 8u + y * fw * 2u, Frame + y * 256u, fw * 2u);
        }
        H->mutex_unlock(Lock);
        *out_len = bytes + 8u;
        return 200;
    } else if (!strcmp(sub, "/audio") && !strcmp(method, "GET")) {
        *ctype = "application/octet-stream";
        unsigned rd = __atomic_load_n(&AudioRead, __ATOMIC_RELAXED);
        const unsigned wr = __atomic_load_n(&AudioWrite, __ATOMIC_ACQUIRE);
        unsigned count = 0;
        while (rd != wr && count + 4u <= cap) {
            int16_t pair[2] = { Audio[rd], Audio[(rd + 1u) & (kAudioRingSamples - 1u)] };
            memcpy(out + count, pair, 4);
            count += 4u;
            rd = (rd + 2u) & (kAudioRingSamples - 1u);
        }
        __atomic_store_n(&AudioRead, rd, __ATOMIC_RELEASE);
        *out_len = count;
        return 200;
    } else if ((!strcmp(sub, "/save") || !strcmp(sub, "/load")) && !strcmp(method, "POST")) {
        if (!__atomic_load_n(&CoreReady, __ATOMIC_ACQUIRE)) return 409;
        char path[96], rom[64], slot[8] = "0";
        (void)query_value(query, "slot", slot, sizeof(slot));
        if (slot[0] < '0' || slot[0] > '3' || slot[1]) return 400;
        snapshot_status(nullptr, 0, rom, sizeof(rom), nullptr);
        if (!rom[0]) return 409;
        snprintf(path, sizeof(path), "/opt/roms/snes/%s.state%s", rom, slot);
        bool ok = false;
        if (!strcmp(sub, "/save")) {
            void *p = nullptr;
            size_t n = 0;
            H->mutex_lock(Lock);
            if (__atomic_load_n(&CoreReady, __ATOMIC_ACQUIRE)) {
                n = retro_serialize_size();
                if (n > 0 && n <= 4u * 1024u * 1024u) {
                    p = H->alloc(n);
                    if (p && !retro_serialize(p, n)) {
                        H->free(p);
                        p = nullptr;
                    }
                }
            }
            H->mutex_unlock(Lock);
            if (p) {
                ok = H->vfs_write(path, 0, static_cast<const uint8_t *>(p),
                                  static_cast<unsigned>(n), true, false) == static_cast<int>(n);
                H->free(p);
            }
        } else {
            PixelHostStat st{};
            if (H->vfs_stat(path, &st) && !st.is_dir && st.size > 0 && st.size <= 4u * 1024u * 1024u) {
                void *p = H->alloc(static_cast<size_t>(st.size));
                bool rd = false;
                const int n = p ? H->vfs_read(path, 0, static_cast<uint8_t *>(p),
                                              static_cast<unsigned>(st.size), &rd) : -1;
                if (p && rd && n == static_cast<int>(st.size)) {
                    H->mutex_lock(Lock);
                    if (__atomic_load_n(&CoreReady, __ATOMIC_ACQUIRE))
                        ok = retro_unserialize(p, static_cast<size_t>(st.size));
                    H->mutex_unlock(Lock);
                }
                if (p) H->free(p);
            }
        }
        if (!ok) return 400;
        append(out, cap, &used, "{\"ok\":true}");
    } else return 404;
    *out_len = used;
    return 200;
}

static const char *service_state(void *) { return Status; }
static int service_ctrl(void *, const char *op, char *out, unsigned cap) {
    if (!strcmp(op, "stop")) {
        __atomic_store_n(&StopRequested, true, __ATOMIC_RELEASE);
        snprintf(out, cap, "stop requested");
        return 1;
    }
    snprintf(out, cap, "supported: stop");
    return 1;
}
static int command(void *, const char *args, char *out, unsigned cap) {
    if (!args || !*args) {
        snprintf(out, cap, "SNES library: /opt/roms/snes; use WebUI to launch games");
        return 1;
    }
    if (!strcmp(args, "stop")) {
        __atomic_store_n(&StopRequested, true, __ATOMIC_RELEASE);
        snprintf(out, cap, "SNES stop requested");
        return 1;
    }
    snprintf(out, cap, "SNES available through WebUI; command: snes stop");
    return 1;
}

static const PixelModuleDesc Desc = {
    PIXEL_MODULE_ABI_VERSION, "snes", "0.1.24", "games",
    "SNES emulator with browser video/audio/input, HDMI, USB gamepad, and save states", ""
};
extern "C" const PixelModuleDesc *pixel_module_describe(void) { return &Desc; }
extern "C" int pixel_module_init(const PixelHostApi *api, PixelModuleHandle mod, const char *) {
    if (!api || api->abi_version < 4 || !api->vfs_read || !api->vfs_list ||
        !api->task_spawn || !api->work_submit || !api->mutex_create)
        return -1;
    H = api;
    Owner = mod;
    Lock = H->mutex_create();
    if (!Lock) return -1;
    (void)H->vfs_mkdir("/opt/roms");
    (void)H->vfs_mkdir("/opt/roms/snes");
    if (!H->register_http_route(mod, "/api/v1/ext/snes", route, nullptr) ||
        !H->register_command(mod, "snes", "SNES emulator controls", command, nullptr) ||
        !H->register_service(mod, "snes", "SNES emulation session", service_state, service_ctrl, nullptr))
        return -1;
    return 0;
}
extern "C" void pixel_module_deinit(PixelModuleHandle mod) {
    __atomic_store_n(&StopRequested, true, __ATOMIC_RELEASE);
    while (__atomic_load_n(&Running, __ATOMIC_ACQUIRE)) H->msleep(10);
    H->unregister_service(mod, "snes");
    H->unregister_command(mod, "snes");
    H->unregister_http_route(mod, "/api/v1/ext/snes");
    if (Lock) H->mutex_destroy(Lock);
    Lock = nullptr;
    H = nullptr;
}
