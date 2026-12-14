/* SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once
#include <stdint.h>

#define PIXEL_USER_ABI_VERSION 1u
#define PIXEL_USER_IPC_MAX_MESSAGE 128u
#define PIXEL_USER_MAX_PAGES 512u
#define PIXEL_USER_MAX_BUNDLE_SIZE (2u * 1024u * 1024u)
#define PIXEL_USER_MAX_PROCS 4u
#define PIXEL_USER_HTTP_MAX_BODY 2048u
#define PIXEL_USER_HTTP_MAX_RESP 4096u
#define PIXEL_USER_VFS_MAX_CHUNK 4096u
#define PIXEL_USER_LOG_MAX 128u

enum PixelUserSyscall {
    PixelUserYield = 0,
    PixelUserExit = 1,
    PixelUserIpcSend = 2,
    PixelUserTelemetryRead = 3,
    PixelUserGetAbiInfo = 4,
    PixelUserGamepadRead = 5,
    PixelUserClockMs = 6,
    PixelUserLog = 7,
    PixelUserVfsStat = 8,
    PixelUserVfsRead = 9,
    PixelUserVfsWrite = 10,
    PixelUserVfsList = 11,
    PixelUserHttpRegister = 12,
    PixelUserHttpPoll = 13,
    PixelUserHttpRespond = 14,
    PixelUserDisplayPresent = 15,
    PixelUserDisplayRelease = 16,
    PixelUserAudioWrite = 17,
    PixelUserIpcRecv = 18
};

enum PixelUserCapability {
    PixelUserCapIpcSend = 1u << 0,
    PixelUserCapTelemetryRead = 1u << 1,
    PixelUserCapGamepadRead = 1u << 2,
    PixelUserCapLog = 1u << 3,
    PixelUserCapVfsRead = 1u << 4,
    PixelUserCapVfsWrite = 1u << 5,
    PixelUserCapHttpRoute = 1u << 6,
    PixelUserCapDisplay = 1u << 7,
    PixelUserCapAudio = 1u << 8,
    PixelUserCapIpcRecv = 1u << 9
};

#define PIXEL_USER_CAP_ALL_MASK ( \
    (uint32_t)PixelUserCapIpcSend | \
    (uint32_t)PixelUserCapTelemetryRead | \
    (uint32_t)PixelUserCapGamepadRead | \
    (uint32_t)PixelUserCapLog | \
    (uint32_t)PixelUserCapVfsRead | \
    (uint32_t)PixelUserCapVfsWrite | \
    (uint32_t)PixelUserCapHttpRoute | \
    (uint32_t)PixelUserCapDisplay | \
    (uint32_t)PixelUserCapAudio | \
    (uint32_t)PixelUserCapIpcRecv)

struct PixelUserTelemetry {
    uint32_t uptime_seconds;
    uint32_t arm_clock_mhz;
    uint32_t temperature_millic;
    uint32_t flags; // bit 0: temperature valid, bit 1: throttling present
    uint64_t heap_free_bytes;
    uint64_t ram_total_bytes;
    uint32_t throttled_flags;
    uint32_t reserved;
};

struct PixelUserAbiInfo {
    uint32_t abi_version;
    uint32_t struct_size;
    uint32_t granted_capabilities;
    uint32_t reserved;
};

struct PixelUserGamepadInput {
    uint32_t struct_size;
    uint32_t player;
    uint32_t buttons;
    uint32_t reserved;
};

struct PixelUserVfsStatReq {
    uint32_t struct_size;
    uint32_t is_dir;
    uint64_t size;
    char path[128];
};

struct PixelUserVfsIoReq {
    uint32_t struct_size;
    uint32_t offset;
    uint32_t length;
    uint32_t flags; // write: bit 0 = truncate, bit 1 = append
    uint64_t buffer_va;
    char path[128];
};

struct PixelUserVfsDirEntry {
    char name[64];
    uint64_t size;
    uint32_t is_dir;
    uint32_t reserved;
};

struct PixelUserVfsListReq {
    uint32_t struct_size;
    uint32_t start_index;
    uint32_t max_entries;
    uint32_t next_index;
    uint64_t entries_va;
    char path[128];
};

struct PixelUserHttpRequest {
    uint32_t struct_size;
    uint32_t request_id;
    uint32_t body_len;
    uint32_t reserved;
    char method[8];
    char subpath[96];
    char query[160];
    char body[PIXEL_USER_HTTP_MAX_BODY];
};

struct PixelUserHttpResponse {
    uint32_t struct_size;
    uint32_t request_id;
    uint32_t status_code;
    uint32_t body_len;
    char content_type[48];
    uint64_t body_va;
};

struct PixelUserDisplayFrame {
    uint32_t struct_size;
    uint32_t width;
    uint32_t height;
    uint32_t stride;
    uint64_t pixels_va;
};

/* SVC immediate is the syscall number; x0/x1 carry arguments, x0 returns a
 * status. All user pointers are validated against the calling process's mapped
 * pages and copied into bounded EL1 buffers before any kernel service runs. */
