/* SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once
#include <stddef.h>
#include <stdint.h>
#include "pixel_user_abi.h"

#ifdef __cplusplus
extern "C" {
#endif

static inline int64_t pxu_svc0(uint32_t imm) {
    register int64_t x0 __asm__("x0") = 0;
    switch (imm) {
    case PixelUserYield: __asm__ volatile("svc #0" : "+r"(x0) :: "memory"); break;
    case PixelUserClockMs: __asm__ volatile("svc #6" : "+r"(x0) :: "memory"); break;
    case PixelUserDisplayRelease: __asm__ volatile("svc #16" : "+r"(x0) :: "memory"); break;
    default: return -38;
    }
    return x0;
}

static inline int64_t pxu_svc2(uint32_t imm, uint64_t a0, uint64_t a1) {
    register uint64_t x0 __asm__("x0") = a0;
    register uint64_t x1 __asm__("x1") = a1;
    switch (imm) {
    case PixelUserExit: __asm__ volatile("svc #1" : "+r"(x0) : "r"(x1) : "memory"); break;
    case PixelUserIpcSend: __asm__ volatile("svc #2" : "+r"(x0) : "r"(x1) : "memory"); break;
    case PixelUserTelemetryRead: __asm__ volatile("svc #3" : "+r"(x0) : "r"(x1) : "memory"); break;
    case PixelUserGetAbiInfo: __asm__ volatile("svc #4" : "+r"(x0) : "r"(x1) : "memory"); break;
    case PixelUserGamepadRead: __asm__ volatile("svc #5" : "+r"(x0) : "r"(x1) : "memory"); break;
    case PixelUserLog: __asm__ volatile("svc #7" : "+r"(x0) : "r"(x1) : "memory"); break;
    case PixelUserVfsStat: __asm__ volatile("svc #8" : "+r"(x0) : "r"(x1) : "memory"); break;
    case PixelUserVfsRead: __asm__ volatile("svc #9" : "+r"(x0) : "r"(x1) : "memory"); break;
    case PixelUserVfsWrite: __asm__ volatile("svc #10" : "+r"(x0) : "r"(x1) : "memory"); break;
    case PixelUserVfsList: __asm__ volatile("svc #11" : "+r"(x0) : "r"(x1) : "memory"); break;
    case PixelUserHttpRegister: __asm__ volatile("svc #12" : "+r"(x0) : "r"(x1) : "memory"); break;
    case PixelUserHttpPoll: __asm__ volatile("svc #13" : "+r"(x0) : "r"(x1) : "memory"); break;
    case PixelUserHttpRespond: __asm__ volatile("svc #14" : "+r"(x0) : "r"(x1) : "memory"); break;
    case PixelUserDisplayPresent: __asm__ volatile("svc #15" : "+r"(x0) : "r"(x1) : "memory"); break;
    case PixelUserAudioWrite: __asm__ volatile("svc #17" : "+r"(x0) : "r"(x1) : "memory"); break;
    case PixelUserIpcRecv: __asm__ volatile("svc #18" : "+r"(x0) : "r"(x1) : "memory"); break;
    default: return -38;
    }
    return (int64_t)x0;
}

static inline void pxu_yield(void) { (void)pxu_svc0(PixelUserYield); }
static inline void pxu_exit(int code) { (void)pxu_svc2(PixelUserExit, (uint64_t)(int64_t)code, 0); }
static inline uint64_t pxu_clock_ms(void) { return (uint64_t)pxu_svc0(PixelUserClockMs); }
static inline int64_t pxu_log(const char *msg, uint32_t len) {
    return pxu_svc2(PixelUserLog, (uint64_t)(uintptr_t)msg, len);
}
static inline int64_t pxu_ipc_send(const void *msg, uint32_t len) {
    return pxu_svc2(PixelUserIpcSend, (uint64_t)(uintptr_t)msg, len);
}
static inline int64_t pxu_ipc_recv(void *buf, uint32_t cap) {
    return pxu_svc2(PixelUserIpcRecv, (uint64_t)(uintptr_t)buf, cap);
}
static inline int64_t pxu_telemetry_read(struct PixelUserTelemetry *out) {
    return pxu_svc2(PixelUserTelemetryRead, (uint64_t)(uintptr_t)out, sizeof(*out));
}
static inline int64_t pxu_abi_info(struct PixelUserAbiInfo *out) {
    return pxu_svc2(PixelUserGetAbiInfo, (uint64_t)(uintptr_t)out, sizeof(*out));
}
static inline int64_t pxu_gamepad_read(uint32_t player, uint32_t *buttons) {
    struct PixelUserGamepadInput req;
    req.struct_size = sizeof(req);
    req.player = player;
    req.buttons = 0;
    req.reserved = 0;
    int64_t r = pxu_svc2(PixelUserGamepadRead, (uint64_t)(uintptr_t)&req, sizeof(req));
    if (r == 0 && buttons) *buttons = req.buttons;
    return r;
}
static inline int64_t pxu_vfs_stat(struct PixelUserVfsStatReq *req) {
    req->struct_size = sizeof(*req);
    return pxu_svc2(PixelUserVfsStat, (uint64_t)(uintptr_t)req, sizeof(*req));
}
static inline int64_t pxu_vfs_read(struct PixelUserVfsIoReq *req) {
    req->struct_size = sizeof(*req);
    return pxu_svc2(PixelUserVfsRead, (uint64_t)(uintptr_t)req, sizeof(*req));
}
static inline int64_t pxu_vfs_write(struct PixelUserVfsIoReq *req) {
    req->struct_size = sizeof(*req);
    return pxu_svc2(PixelUserVfsWrite, (uint64_t)(uintptr_t)req, sizeof(*req));
}
static inline int64_t pxu_vfs_list(struct PixelUserVfsListReq *req) {
    req->struct_size = sizeof(*req);
    return pxu_svc2(PixelUserVfsList, (uint64_t)(uintptr_t)req, sizeof(*req));
}
static inline int64_t pxu_http_register(const char *prefix, uint32_t len) {
    return pxu_svc2(PixelUserHttpRegister, (uint64_t)(uintptr_t)prefix, len);
}
static inline int64_t pxu_http_poll(struct PixelUserHttpRequest *req) {
    req->struct_size = sizeof(*req);
    return pxu_svc2(PixelUserHttpPoll, (uint64_t)(uintptr_t)req, sizeof(*req));
}
static inline int64_t pxu_http_respond(const struct PixelUserHttpResponse *resp) {
    return pxu_svc2(PixelUserHttpRespond, (uint64_t)(uintptr_t)resp, sizeof(*resp));
}
static inline int64_t pxu_display_present(const struct PixelUserDisplayFrame *frame) {
    return pxu_svc2(PixelUserDisplayPresent, (uint64_t)(uintptr_t)frame, sizeof(*frame));
}
static inline int64_t pxu_display_release(void) {
    return pxu_svc0(PixelUserDisplayRelease);
}
static inline int64_t pxu_audio_write(const int16_t *frames, uint32_t byte_len) {
    return pxu_svc2(PixelUserAudioWrite, (uint64_t)(uintptr_t)frames, byte_len);
}

/* Freestanding string/memory helpers for EL0 modules */
static inline size_t pxu_strlen(const char *s) {
    size_t n = 0;
    while (s && s[n]) ++n;
    return n;
}
static inline int pxu_strcmp(const char *a, const char *b) {
    while (*a && *a == *b) { ++a; ++b; }
    return (int)(unsigned char)*a - (int)(unsigned char)*b;
}
static inline int pxu_strncmp(const char *a, const char *b, size_t n) {
    while (n && *a && *a == *b) { ++a; ++b; --n; }
    return n ? (int)(unsigned char)*a - (int)(unsigned char)*b : 0;
}
static inline void *pxu_memcpy(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    for (size_t i = 0; i < n; ++i) d[i] = s[i];
    return dst;
}
static inline void *pxu_memset(void *dst, int c, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    for (size_t i = 0; i < n; ++i) d[i] = (uint8_t)c;
    return dst;
}
static inline void pxu_strcopy(char *dst, size_t cap, const char *src) {
    if (!cap) return;
    size_t i = 0;
    while (src && src[i] && i + 1 < cap) { dst[i] = src[i]; ++i; }
    dst[i] = 0;
}
static inline void pxu_append(char *dst, size_t cap, uint32_t *used, const char *src) {
    if (!dst || !used || *used >= cap || !src) return;
    while (*src && *used + 1 < cap) dst[(*used)++] = *src++;
    dst[*used] = 0;
}
static inline void pxu_append_u64(char *dst, size_t cap, uint32_t *used, uint64_t v) {
    char tmp[24];
    unsigned n = 0;
    if (!v) tmp[n++] = '0';
    while (v && n < sizeof(tmp)) { tmp[n++] = (char)('0' + (v % 10u)); v /= 10u; }
    while (n && *used + 1 < cap) dst[(*used)++] = tmp[--n];
    if (*used < cap) dst[*used] = 0;
}

int pixel_user_main(void);

#ifdef __cplusplus
}
#endif
