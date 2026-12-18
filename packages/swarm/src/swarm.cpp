/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "user_runtime.h"
#include "metainfo.h"
#include "resume_paths.h"
#include "resume.h"
#include "selection.h"
#include <string.h>

/* This is the PXUSR1 entrypoint. The native pixel_module_init and
 * pixel_module_describe callbacks are never called in EL1 for this package. */
namespace {
const char missing[] = "{\"apiVersion\":1,\"error\":\"not_found\",\"message\":\"Unknown Swarm endpoint\"}";
const char bad_magnet[] = "{\"apiVersion\":1,\"error\":\"invalid_magnet\",\"message\":\"A valid BitTorrent magnet URI is required\"}";
const char bad_metainfo[] = "{\"apiVersion\":1,\"error\":\"invalid_metainfo\",\"message\":\"Metainfo must be a supported torrent file no larger than 512 KiB\"}";
const char storage_error[] = "{\"apiVersion\":1,\"error\":\"storage_unavailable\",\"message\":\"Swarm storage could not persist this torrent\"}";
const char settings_error[] = "{\"apiVersion\":1,\"error\":\"invalid_settings\",\"message\":\"One or more settings are outside the supported limits\"}";
const char limit_error[] = "{\"apiVersion\":1,\"error\":\"torrent_limit\",\"message\":\"The active torrent limit has been reached\"}";
const char conflict_error[] = "{\"apiVersion\":1,\"error\":\"already_exists\",\"message\":\"This torrent is already present\"}";

constexpr unsigned MaxTorrents = 3;
struct SwarmSettings {
    char storage_root[80];
    uint16_t listen_port;
    uint8_t peer_encryption;
    uint8_t max_active_torrents;
    uint32_t download_limit_bps;
    uint32_t upload_limit_bps;
};
SwarmSettings settings = {{'/','v','a','r','/','l','i','b','/','s','w','a','r','m',0},
                          51413, 1, 3, 0, 0};
struct Torrent {
    bool used;
    bool has_metadata;
    bool resume_future;
    bool paused;
    uint8_t hash_kind, hash_length;
    uint8_t hash[32];
    char id[65];
    uint64_t resume_max_generation;
    uint8_t tracker_count;
    char trackers[SWARM_META_MAX_TRACKERS][SWARM_META_TRACKER_CAP];
    SwarmMetainfo metadata;
    SwarmResumeState resume;
};
Torrent torrents[MaxTorrents];
unsigned torrent_count;
SwarmMetainfo parsed_magnet;
SwarmMetainfo parsed_metainfo;
SwarmResumeState resume_state;
uint8_t resume_record[SWARM_RESUME_HEADER_SIZE + 32 + (SWARM_RESUME_MAX_PIECES / 8) +
                      ((SWARM_RESUME_MAX_FILES + 7u) / 8u) + 4];
uint8_t readback[PIXEL_USER_HTTP_MAX_BODY + 1];
uint8_t verify_chunk[PIXEL_USER_VFS_MAX_CHUNK];
uint8_t metainfo_data[SWARM_META_MAX_BYTES + 1];
uint8_t settings_data[2048];
uint8_t settings_output[2048];
char response_body[PIXEL_USER_HTTP_MAX_RESP];
unsigned resume_warnings;
bool body_has_magnet_key(const PixelUserHttpRequest &request)
{
    static const char key[] = "\"magnet\"";
    const size_t key_len = sizeof(key) - 1u;
    if (request.body_len > PIXEL_USER_HTTP_MAX_BODY) return false;
    for (size_t i = 0; i + key_len <= request.body_len; ++i)
        if (memcmp(request.body + i, key, key_len) == 0) return true;
    return false;
}
void respond(const PixelUserHttpRequest &request, unsigned status,
             const char *body, size_t length);
bool write_large_atomic(const char *temporary, const char *destination,
                        const uint8_t *data, size_t length);
bool read_file(const char *path, uint8_t *data, size_t capacity, size_t *length);

void make_id(const SwarmMetainfo &meta, char output[65])
{
    const unsigned n = meta.has_v1 ? 20 : 32;
    const uint8_t *hash = meta.has_v1 ? meta.v1_info_hash : meta.v2_info_hash;
    static const char hex[] = "0123456789abcdef";
    for (unsigned i = 0; i < n; ++i) {
        output[2 * i] = hex[hash[i] >> 4];
        output[2 * i + 1] = hex[hash[i] & 15];
    }
    output[2 * n] = 0;
}

void store_trackers(Torrent &torrent, const SwarmMetainfo &meta)
{
    torrent.tracker_count = meta.tracker_count;
    for (unsigned i = 0; i < meta.tracker_count; ++i)
        strcpy(torrent.trackers[i], meta.trackers[i]);
}

bool path_exists(const char *path, bool *is_dir = nullptr)
{
    PixelUserVfsStatReq req{};
    strcpy(req.path, path);
    if (pxu_vfs_stat(&req) < 0) return false;
    if (is_dir) *is_dir = req.is_dir != 0;
    return true;
}

bool torrents_root(char output[120])
{
    const size_t root_length = strlen(settings.storage_root);
    if (root_length + sizeof("/torrents") >= 120) return false;
    memcpy(output, settings.storage_root, root_length);
    memcpy(output + root_length, "/torrents", sizeof("/torrents"));
    return true;
}

bool torrent_directory(const char *id, char output[120])
{
    char root[120];
    if (!id || !torrents_root(root)) return false;
    const size_t root_length = strlen(root), id_length = strlen(id);
    if (root_length + 1u + id_length >= 120) return false;
    memcpy(output, root, root_length); output[root_length] = '/';
    memcpy(output + root_length + 1u, id, id_length + 1u);
    return true;
}

bool persist_resume(const char *directory, SwarmResumeState *state)
{
    char temporary[128], final_path[128];
    if (!SwarmResumeFormatPaths(directory, state->generation,
                                temporary, sizeof(temporary), final_path, sizeof(final_path)) ||
        path_exists(final_path)) return false;
    size_t record_length = 0;
    if (SwarmResumeEncode(state, resume_record, sizeof(resume_record), &record_length) != SwarmResumeOk ||
        !write_large_atomic(temporary, final_path, resume_record, record_length)) return false;
    return true;
}

bool clear_incomplete_directory(const char *directory)
{
    PixelUserVfsDirEntry entries[8]{};
    PixelUserVfsListReq request{};
    request.max_entries = 8;
    request.entries_va = reinterpret_cast<uintptr_t>(entries);
    pxu_strcopy(request.path, sizeof(request.path), directory);
    const int count = static_cast<int>(pxu_vfs_list(&request));
    if (count < 0 || count > 8) return false;
    for (int i = 0; i < count; ++i) {
        if (entries[i].is_dir) return false;
        const char *name = entries[i].name;
        uint64_t generation = 0; bool legacy = false;
        if (SwarmResumeFilenameParse(name, &generation, &legacy)) return false;
        if (strcmp(name, "magnet.uri.tmp") && strcmp(name, "magnet.uri") &&
            strcmp(name, "metainfo.torrent.tmp") && strcmp(name, "metainfo.torrent") &&
            strcmp(name, "resume.pxswarm.tmp") && strcmp(name, "r.tmp")) return false;
    }
    for (int i = 0; i < count; ++i) {
        char path[128];
        const size_t dir_len = strlen(directory), name_len = strlen(entries[i].name);
        if (dir_len + 1u + name_len >= sizeof(path)) return false;
        memcpy(path, directory, dir_len);
        path[dir_len] = '/';
        memcpy(path + dir_len + 1u, entries[i].name, name_len + 1u);
        if (pxu_vfs_remove(path) < 0) return false;
    }
    return pxu_vfs_remove(directory) == 0;
}

bool write_file(const char *path, const uint8_t *data, size_t length)
{
    size_t offset = 0;
    do {
        const unsigned chunk = static_cast<unsigned>(length - offset > PIXEL_USER_VFS_MAX_CHUNK
            ? PIXEL_USER_VFS_MAX_CHUNK : length - offset);
        PixelUserVfsIo64Req req{};
        req.offset = offset;
        req.length = chunk;
        req.flags = offset == 0 ? 1u : 0u;
        req.buffer_va = reinterpret_cast<uintptr_t>(data + offset);
        pxu_strcopy(req.path, sizeof(req.path), path);
        if (pxu_vfs_write64(&req) != chunk) return false;
        offset += chunk;
    } while (offset < length);
    return true;
}

bool read_file(const char *path, uint8_t *data, size_t capacity, size_t *length)
{
    *length = 0;
    while (*length < capacity) {
        PixelUserVfsIo64Req req{};
        req.offset = *length;
        req.length = static_cast<uint32_t>(capacity - *length > PIXEL_USER_VFS_MAX_CHUNK
            ? PIXEL_USER_VFS_MAX_CHUNK : capacity - *length);
        req.buffer_va = reinterpret_cast<uintptr_t>(data + *length);
        pxu_strcopy(req.path, sizeof(req.path), path);
        const int64_t got = pxu_vfs_read64(&req);
        if (got < 0) return false;
        *length += static_cast<size_t>(got);
        if (static_cast<unsigned>(got) < req.length) return true;
    }
    return false;
}

bool write_atomic(const char *temporary, const char *destination,
                  const uint8_t *data, size_t length)
{
    if (length > sizeof(readback) || !write_file(temporary, data, length)) return false;
    size_t read_length = 0;
    if (!read_file(temporary, readback, sizeof(readback), &read_length) || read_length != length ||
        memcmp(readback, data, length) != 0) return false;
    return pxu_vfs_rename(temporary, destination) == 0;
}

bool write_large_atomic(const char *temporary, const char *destination,
                        const uint8_t *data, size_t length)
{
    if (!length || length > SWARM_META_MAX_BYTES || !write_file(temporary, data, length)) return false;
    for (size_t offset = 0; offset < length;) {
        const unsigned chunk = static_cast<unsigned>(length - offset > sizeof(verify_chunk)
            ? sizeof(verify_chunk) : length - offset);
        PixelUserVfsIo64Req req{};
        req.offset = offset; req.length = chunk;
        req.buffer_va = reinterpret_cast<uintptr_t>(verify_chunk);
        pxu_strcopy(req.path, sizeof(req.path), temporary);
        if (pxu_vfs_read64(&req) != chunk || memcmp(verify_chunk, data + offset, chunk)) return false;
        offset += chunk;
    }
    return pxu_vfs_rename(temporary, destination) == 0;
}

bool parse_unsigned(const char *text, uint32_t maximum, uint32_t *value)
{
    if (!text || !*text || !value) return false;
    uint32_t parsed = 0;
    for (const char *p = text; *p; ++p) {
        if (*p < '0' || *p > '9') return false;
        const uint32_t digit = static_cast<uint32_t>(*p - '0');
        if (digit > maximum || parsed > (maximum - digit) / 10u) return false;
        parsed = parsed * 10u + digit;
    }
    *value = parsed; return true;
}

bool valid_storage_root(const char *value)
{
    static const char base[] = "/var/lib/swarm";
    const size_t base_length = sizeof(base) - 1;
    if (!strcmp(value, base)) return true;
    if (strncmp(value, base, base_length) || value[base_length] != '/' ||
        strlen(value) > 20 || !value[base_length + 1]) return false;
    for (const char *p = value + base_length + 1; *p; ++p)
        if (!((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') ||
              (*p >= '0' && *p <= '9') || *p == '_' || *p == '-')) return false;
    return true;
}

int apply_setting(SwarmSettings *candidate, const char *key, const char *value)
{
    uint32_t number = 0;
    if (!strcmp(key, "storage_root")) {
        if (!valid_storage_root(value)) return -1;
        strcpy(candidate->storage_root, value); return 1;
    }
    if (!strcmp(key, "listen_port")) {
        if (!parse_unsigned(value, 65535, &number) || !number) return -1;
        candidate->listen_port = static_cast<uint16_t>(number); return 1;
    }
    if (!strcmp(key, "peer_encryption")) {
        if (!strcmp(value, "disabled")) candidate->peer_encryption = 0;
        else if (!strcmp(value, "preferred")) candidate->peer_encryption = 1;
        else if (!strcmp(value, "required")) candidate->peer_encryption = 2;
        else return -1;
        return 1;
    }
    if (!strcmp(key, "download_limit_bps") || !strcmp(key, "upload_limit_bps")) {
        if (!parse_unsigned(value, 100000000, &number)) return -1;
        if (key[0] == 'd') candidate->download_limit_bps = number;
        else candidate->upload_limit_bps = number;
        return 1;
    }
    if (!strcmp(key, "max_active_torrents")) {
        if (!parse_unsigned(value, MaxTorrents, &number) || !number) return -1;
        candidate->max_active_torrents = static_cast<uint8_t>(number); return 1;
    }
    return 0;
}

const char *peer_encryption_name(unsigned value)
{
    return value == 0 ? "disabled" : value == 2 ? "required" : "preferred";
}

bool append_setting_output(size_t *used, const char *key, const char *value)
{
    const size_t a = strlen(key), b = strlen(value);
    if (*used + a + b + 2 >= sizeof(settings_output)) return false;
    memcpy(settings_output + *used, key, a); *used += a;
    settings_output[(*used)++] = '=';
    memcpy(settings_output + *used, value, b); *used += b;
    settings_output[(*used)++] = '\n';
    return true;
}

bool append_setting_number(size_t *used, const char *key, uint32_t value)
{
    char digits[10]; unsigned count = 0;
    do { digits[count++] = static_cast<char>('0' + value % 10u); value /= 10u; } while (value);
    char text[11]; unsigned at = 0;
    while (count) text[at++] = digits[--count];
    text[at] = 0;
    return append_setting_output(used, key, text);
}

bool persist_settings(const SwarmSettings &candidate)
{
    const char *path = "/var/lib/swarm/settings.conf";
    const char *temporary = "/var/lib/swarm/settings.conf.tmp";
    size_t old_length = 0;
    if (path_exists(path) && (!read_file(path, settings_data, sizeof(settings_data) - 1, &old_length) ||
                              old_length >= sizeof(settings_data))) return false;
    size_t used = 0;
    for (size_t start = 0; start < old_length;) {
        size_t end = start;
        while (end < old_length && settings_data[end] != '\n') ++end;
        size_t key_length = 0;
        while (start + key_length < end && settings_data[start + key_length] != '=') ++key_length;
        bool known = false;
        static const char *keys[] = {"storage_root", "listen_port", "peer_encryption",
            "download_limit_bps", "upload_limit_bps", "max_active_torrents"};
        for (const char *key : keys) {
            const size_t length = strlen(key);
            if (key_length == length && !memcmp(settings_data + start, key, length)) known = true;
        }
        const size_t line_end = end < old_length ? end + 1 : end;
        if (!known) {
            const size_t n = line_end - start;
            if (used + n >= sizeof(settings_output)) return false;
            memcpy(settings_output + used, settings_data + start, n); used += n;
        }
        start = line_end;
    }
    if (!append_setting_output(&used, "storage_root", candidate.storage_root) ||
        !append_setting_number(&used, "listen_port", candidate.listen_port) ||
        !append_setting_output(&used, "peer_encryption", peer_encryption_name(candidate.peer_encryption)) ||
        !append_setting_number(&used, "download_limit_bps", candidate.download_limit_bps) ||
        !append_setting_number(&used, "upload_limit_bps", candidate.upload_limit_bps) ||
        !append_setting_number(&used, "max_active_torrents", candidate.max_active_torrents)) return false;
    return write_large_atomic(temporary, path, settings_output, used);
}

void load_settings()
{
    const char *path = "/var/lib/swarm/settings.conf";
    if (!path_exists(path)) return;
    size_t length = 0;
    if (!read_file(path, settings_data, sizeof(settings_data) - 1, &length)) return;
    SwarmSettings candidate = settings;
    for (size_t start = 0; start < length;) {
        size_t end = start;
        while (end < length && settings_data[end] != '\n') ++end;
        size_t equal = start;
        while (equal < end && settings_data[equal] != '=') ++equal;
        if (equal < end) {
            size_t value_end = end;
            if (value_end > equal + 1 && settings_data[value_end - 1] == '\r') --value_end;
            char key[40], value[96];
            const size_t key_length = equal - start, value_length = value_end - equal - 1;
            if (key_length < sizeof(key) && value_length < sizeof(value)) {
                memcpy(key, settings_data + start, key_length); key[key_length] = 0;
                memcpy(value, settings_data + equal + 1, value_length); value[value_length] = 0;
                (void)apply_setting(&candidate, key, value);
            }
        }
        start = end < length ? end + 1 : end;
    }
    settings = candidate;
}

bool decode_form_component(const char *source, size_t length, char output[128])
{
    size_t used = 0;
    for (size_t i = 0; i < length; ++i) {
        unsigned char c = static_cast<unsigned char>(source[i]);
        if (c == '+') c = ' ';
        else if (c == '%') {
            if (i + 2 >= length) return false;
            auto hex = [](char h) -> int {
                if (h >= '0' && h <= '9') return h - '0';
                if (h >= 'a' && h <= 'f') return h - 'a' + 10;
                if (h >= 'A' && h <= 'F') return h - 'A' + 10;
                return -1;
            };
            const int hi = hex(source[i + 1]), lo = hex(source[i + 2]);
            if (hi < 0 || lo < 0) return false;
            c = static_cast<unsigned char>((hi << 4) | lo); i += 2;
        }
        if (!c || used + 1 >= 128) return false;
        output[used++] = static_cast<char>(c);
    }
    output[used] = 0;
    return true;
}

bool apply_settings_body(const PixelUserHttpRequest &request, bool form,
                         SwarmSettings *candidate)
{
    if (!request.body_len || request.body_len > sizeof(settings_data) - 1) return false;
    memcpy(settings_data, request.body, request.body_len);
    settings_data[request.body_len] = 0;
    bool changed = false;
    if (form) {
        size_t start = 0;
        while (start < request.body_len) {
            size_t end = start;
            while (end < request.body_len && settings_data[end] != '&') ++end;
            size_t equal = start;
            while (equal < end && settings_data[equal] != '=') ++equal;
            if (equal < end) {
                char key[128], value[128];
                if (!decode_form_component(reinterpret_cast<char *>(settings_data + start), equal - start, key) ||
                    !decode_form_component(reinterpret_cast<char *>(settings_data + equal + 1), end - equal - 1, value)) return false;
                const int result = apply_setting(candidate, key, value);
                if (result < 0) return false;
                changed |= result > 0;
            }
            start = end + 1;
        }
    } else {
        static const char *json_keys[] = {"storageRoot", "listenPort", "peerEncryption",
            "downloadLimitBps", "uploadLimitBps", "maxActiveTorrents"};
        static const char *config_keys[] = {"storage_root", "listen_port", "peer_encryption",
            "download_limit_bps", "upload_limit_bps", "max_active_torrents"};
        for (unsigned i = 0; i < 6; ++i) {
            char quoted[48];
            quoted[0] = '"'; strcpy(quoted + 1, json_keys[i]); strcat(quoted, "\"");
            const char *field = strstr(reinterpret_cast<char *>(settings_data), quoted);
            if (!field) continue;
            field += strlen(quoted);
            while (*field == ' ' || *field == '\t' || *field == '\r' || *field == '\n') ++field;
            if (*field++ != ':') return false;
            while (*field == ' ' || *field == '\t' || *field == '\r' || *field == '\n') ++field;
            char value[128]; size_t length = 0;
            if (*field == '"') {
                ++field;
                while (field[length] && field[length] != '"' && field[length] != '\\' && length + 1 < sizeof(value)) ++length;
                if (field[length] != '"') return false;
            } else {
                while (field[length] >= '0' && field[length] <= '9' && length + 1 < sizeof(value)) ++length;
                if (!length) return false;
            }
            memcpy(value, field, length); value[length] = 0;
            const int result = apply_setting(candidate, config_keys[i], value);
            if (result < 0) return false;
            changed |= result > 0;
        }
    }
    return changed;
}

int update_settings(const PixelUserHttpRequest &request, bool form)
{
    SwarmSettings candidate = settings;
    if (!apply_settings_body(request, form, &candidate)) return 0;
    if (strcmp(candidate.storage_root, settings.storage_root)) {
        if (torrent_count) return 0;
        bool is_dir = false;
        if (!path_exists(candidate.storage_root, &is_dir) && pxu_vfs_mkdir(candidate.storage_root) < 0) return -1;
        if (!path_exists(candidate.storage_root, &is_dir) || !is_dir) return -1;
        char root[120];
        const size_t n = strlen(candidate.storage_root);
        memcpy(root, candidate.storage_root, n);
        memcpy(root + n, "/torrents", sizeof("/torrents"));
        if (!path_exists(root, &is_dir) && pxu_vfs_mkdir(root) < 0) return -1;
        if (!path_exists(root, &is_dir) || !is_dir) return -1;
    }
    if (!persist_settings(candidate)) return -1;
    settings = candidate;
    return 1;
}

bool metainfo_hash(void *, unsigned kind, const uint8_t *data, uint32_t length,
                   uint8_t *digest, unsigned capacity)
{
    if ((!data && length) || !digest) return false;
    uint32_t handle = 0;
    if (kind == SwarmHashV1 && capacity == 20) {
        if (pxu_sha1_create(&handle) < 0) return false;
    } else if (kind == SwarmHashV2 && capacity == 32) {
        if (pxu_sha256_create(&handle) < 0) return false;
    } else return false;
    bool ok = true;
    for (uint32_t offset = 0; offset < length;) {
        const uint32_t chunk = length - offset > PIXEL_USER_HOST_IO_MAX
            ? PIXEL_USER_HOST_IO_MAX : length - offset;
        const int64_t rc = kind == SwarmHashV1
            ? pxu_sha1_update(handle, data + offset, chunk)
            : pxu_sha256_update(handle, data + offset, chunk);
        if (rc < 0) { ok = false; break; }
        offset += chunk;
    }
    if (ok) ok = (kind == SwarmHashV1
        ? pxu_sha1_digest(handle, digest)
        : pxu_sha256_digest(handle, digest)) == 0;
    const int64_t destroyed = kind == SwarmHashV1
        ? pxu_sha1_destroy(handle) : pxu_sha256_destroy(handle);
    return ok && destroyed == 0;
}

bool extract_magnet(const PixelUserHttpRequest &request, char uri[PIXEL_USER_HTTP_MAX_BODY + 1])
{
    if (!request.body_len || request.body_len > PIXEL_USER_HTTP_MAX_BODY) return false;
    char body[PIXEL_USER_HTTP_MAX_BODY + 1];
    memcpy(body, request.body, request.body_len);
    body[request.body_len] = 0;
    const char *start = body;
    if (strncmp(start, "magnet:", 7) != 0) {
        start = strstr(body, "\"magnet\"");
        if (!start) return false;
        start += 8;
        while (*start == ' ' || *start == '\t' || *start == ':') ++start;
        if (*start++ != '\"') return false;
    }
    size_t length = 0;
    while (start[length] && start[length] != '\"' && start[length] != '\r' && start[length] != '\n') ++length;
    if (!length || length > PIXEL_USER_HTTP_MAX_BODY) return false;
    memcpy(uri, start, length);
    uri[length] = 0;
    return true;
}

bool extract_metainfo_path(const PixelUserHttpRequest &request, char path[128])
{
    char body[PIXEL_USER_HTTP_MAX_BODY + 1];
    if (!request.body_len || request.body_len > PIXEL_USER_HTTP_MAX_BODY) return false;
    memcpy(body, request.body, request.body_len); body[request.body_len] = 0;
    const char *start = strstr(body, "\"metainfoPath\"");
    if (!start) return false;
    start += 14;
    while (*start == ' ' || *start == '\t' || *start == ':') ++start;
    if (*start++ != '"') return false;
    size_t length = 0;
    while (start[length] && start[length] != '"') ++length;
    if (!length || length >= 128) return false;
    memcpy(path, start, length); path[length] = 0;
    return !strncmp(path, "/tmp/", 5) || !strncmp(path, "/var/lib/swarm/", 15);
}

void respond_error(const PixelUserHttpRequest &request, unsigned code,
                   const char *body)
{
    respond(request, code, body, strlen(body));
}

bool add_magnet(const PixelUserHttpRequest &request)
{
    if (torrent_count >= settings.max_active_torrents) { respond_error(request, 429, limit_error); return false; }
    char uri[PIXEL_USER_HTTP_MAX_BODY + 1];
    if (!extract_magnet(request, uri) || SwarmParseMagnet(uri, &parsed_magnet) != SwarmMetaOk) {
        respond_error(request, 400, bad_magnet); return false;
    }
    char id[65]; make_id(parsed_magnet, id);
    for (unsigned i = 0; i < MaxTorrents; ++i) {
        if (torrents[i].used && !strcmp(torrents[i].id, id)) {
            respond_error(request, 409, conflict_error); return false;
        }
    }
    char directory[120], temp_magnet[128], final_magnet[128];
    if (!torrent_directory(id, directory)) { respond_error(request, 400, bad_metainfo); return false; }
    if (path_exists(directory) && !clear_incomplete_directory(directory)) {
        respond_error(request, 409, conflict_error); return false;
    }
    if (pxu_vfs_mkdir(directory) < 0) { respond_error(request, 507, storage_error); return false; }
    strcpy(temp_magnet, directory); strcat(temp_magnet, "/magnet.uri.tmp");
    strcpy(final_magnet, directory); strcat(final_magnet, "/magnet.uri");
    const size_t uri_length = strlen(uri);
    if (!write_atomic(temp_magnet, final_magnet, reinterpret_cast<const uint8_t *>(uri), uri_length)) {
        respond_error(request, 507, storage_error); return false;
    }
    memset(&resume_state, 0, sizeof(resume_state));
    resume_state.hash_kind = parsed_magnet.has_v1 ? SwarmHashV1 : SwarmHashV2;
    resume_state.hash_length = parsed_magnet.has_v1 ? 20 : 32;
    memcpy(resume_state.info_hash, parsed_magnet.has_v1 ? parsed_magnet.v1_info_hash : parsed_magnet.v2_info_hash,
           resume_state.hash_length);
    resume_state.generation = 1;
    if (!persist_resume(directory, &resume_state)) {
        (void)pxu_vfs_remove(final_magnet);
        respond_error(request, 507, storage_error); return false;
    }
    unsigned slot = 0;
    while (slot < MaxTorrents && torrents[slot].used) ++slot;
    if (slot == MaxTorrents) { respond_error(request, 429, limit_error); return false; }
    Torrent &torrent = torrents[slot];
    torrent = {};
    torrent.used = true;
    torrent.hash_kind = resume_state.hash_kind;
    torrent.hash_length = resume_state.hash_length;
    torrent.resume_max_generation = resume_state.generation;
    torrent.resume = resume_state;
    memcpy(torrent.hash, resume_state.info_hash, torrent.hash_length);
    strcpy(torrent.id, id);
    store_trackers(torrent, parsed_magnet);
    ++torrent_count;
    const size_t id_length = strlen(id);
    static const char prefix[] = "{\"apiVersion\":1,\"id\":\"";
    static const char suffix[] = "\",\"state\":\"metadata_pending\"}";
    const size_t prefix_length = sizeof(prefix) - 1, suffix_length = sizeof(suffix) - 1;
    memcpy(response_body, prefix, prefix_length);
    memcpy(response_body + prefix_length, id, id_length);
    memcpy(response_body + prefix_length + id_length, suffix, suffix_length);
    respond(request, 202, response_body, prefix_length + id_length + suffix_length);
    return true;
}

bool add_metainfo(const PixelUserHttpRequest &request)
{
    if (torrent_count >= settings.max_active_torrents) { respond_error(request, 429, limit_error); return false; }
    char source_path[128];
    if (!extract_metainfo_path(request, source_path)) {
        respond_error(request, 400, bad_metainfo); return false;
    }
    PixelUserVfsStatReq source_stat{};
    strcpy(source_stat.path, source_path);
    if (pxu_vfs_stat(&source_stat) < 0 || source_stat.is_dir || !source_stat.size ||
        source_stat.size > SWARM_META_MAX_BYTES) {
        respond_error(request, 400, bad_metainfo); return false;
    }
    size_t metainfo_length = 0;
    if (!read_file(source_path, metainfo_data, sizeof(metainfo_data), &metainfo_length) ||
        metainfo_length != source_stat.size) {
        respond_error(request, 400, bad_metainfo); return false;
    }
    const SwarmMetaError parsed = SwarmParseMetainfo(metainfo_data, metainfo_length,
                                                      metainfo_hash, nullptr, &parsed_metainfo);
    if (parsed != SwarmMetaOk) {
        respond_error(request, parsed == SwarmMetaUnsupported ? 501 : 400, bad_metainfo);
        return false;
    }
    char id[65]; make_id(parsed_metainfo, id);
    for (unsigned i = 0; i < MaxTorrents; ++i)
        if (torrents[i].used && !strcmp(torrents[i].id, id)) {
            respond_error(request, 409, conflict_error); return false;
        }
    char directory[120], temp_meta[128], final_meta[128];
    if (!torrent_directory(id, directory)) { respond_error(request, 400, bad_metainfo); return false; }
    if (path_exists(directory) && !clear_incomplete_directory(directory)) {
        respond_error(request, 409, conflict_error); return false;
    }
    if (pxu_vfs_mkdir(directory) < 0) { respond_error(request, 507, storage_error); return false; }
    strcpy(temp_meta, directory); strcat(temp_meta, "/metainfo.torrent.tmp");
    strcpy(final_meta, directory); strcat(final_meta, "/metainfo.torrent");
    if (!write_large_atomic(temp_meta, final_meta, metainfo_data, metainfo_length)) {
        respond_error(request, 507, storage_error); return false;
    }
    memset(&resume_state, 0, sizeof(resume_state));
    resume_state.hash_kind = parsed_metainfo.has_v1 ? SwarmHashV1 : SwarmHashV2;
    resume_state.hash_length = parsed_metainfo.has_v1 ? 20 : 32;
    memcpy(resume_state.info_hash,
           parsed_metainfo.has_v1 ? parsed_metainfo.v1_info_hash : parsed_metainfo.v2_info_hash,
           resume_state.hash_length);
    resume_state.generation = 1;
    resume_state.piece_count = parsed_metainfo.piece_count;
    resume_state.file_count = parsed_metainfo.file_count;
    for (unsigned i = 0; i < parsed_metainfo.file_count; ++i)
        if (parsed_metainfo.files[i].selected) resume_state.file_selected[i / 8] |= uint8_t(1u << (i % 8));
    if (!persist_resume(directory, &resume_state)) {
        (void)pxu_vfs_remove(final_meta);
        respond_error(request, 507, storage_error); return false;
    }
    unsigned slot = 0;
    while (slot < MaxTorrents && torrents[slot].used) ++slot;
    if (slot == MaxTorrents) { respond_error(request, 429, limit_error); return false; }
    Torrent &torrent = torrents[slot];
    torrent = {};
    torrent.used = true;
    torrent.has_metadata = true;
    torrent.hash_kind = resume_state.hash_kind;
    torrent.hash_length = resume_state.hash_length;
    torrent.resume_max_generation = resume_state.generation;
    torrent.resume = resume_state;
    memcpy(torrent.hash, resume_state.info_hash, resume_state.hash_length);
    strcpy(torrent.id, id);
    torrent.metadata = parsed_metainfo;
    torrent.metadata.v1_piece_hashes = nullptr;
    store_trackers(torrent, parsed_metainfo);
    ++torrent_count;
    static const char prefix[] = "{\"apiVersion\":1,\"id\":\"";
    static const char suffix[] = "\",\"state\":\"metadata_ready\"}";
    const size_t prefix_length = sizeof(prefix) - 1, suffix_length = sizeof(suffix) - 1;
    const size_t id_length = strlen(id);
    memcpy(response_body, prefix, prefix_length);
    memcpy(response_body + prefix_length, id, id_length);
    memcpy(response_body + prefix_length + id_length, suffix, suffix_length);
    respond(request, 202, response_body, prefix_length + id_length + suffix_length);
    return true;
}

void load_torrents()
{
    PixelUserVfsDirEntry entries[32]{};
    PixelUserVfsListReq request{};
    request.max_entries = 32;
    request.entries_va = reinterpret_cast<uintptr_t>(entries);
    char root[120];
    if (!torrents_root(root)) return;
    pxu_strcopy(request.path, sizeof(request.path), root);
    const int count = static_cast<int>(pxu_vfs_list(&request));
    if (count <= 0) return;
    for (int i = 0; i < count && torrent_count < MaxTorrents; ++i) {
        if (!entries[i].is_dir) continue;
        const size_t id_length = strlen(entries[i].name);
        if (id_length != 40 && id_length != 64) continue;
        bool valid_id = true;
        for (size_t j = 0; j < id_length; ++j)
            if (!((entries[i].name[j] >= '0' && entries[i].name[j] <= '9') ||
                  (entries[i].name[j] >= 'a' && entries[i].name[j] <= 'f'))) valid_id = false;
        if (!valid_id) continue;
        char directory[120], magnet_path[128], metainfo_path[128];
        if (!torrent_directory(entries[i].name, directory)) continue;
        strcpy(magnet_path, directory); strcat(magnet_path, "/magnet.uri");
        strcpy(metainfo_path, directory); strcat(metainfo_path, "/metainfo.torrent");
        const bool has_metainfo = path_exists(metainfo_path);
        uint8_t hash_kind = 0, hash_length = 0;
        const uint8_t *hash = nullptr;
        size_t metainfo_length = 0;
        if (has_metainfo) {
            if (!read_file(metainfo_path, metainfo_data, sizeof(metainfo_data), &metainfo_length) ||
                SwarmParseMetainfo(metainfo_data, metainfo_length, metainfo_hash, nullptr, &parsed_metainfo) != SwarmMetaOk) continue;
            hash_kind = parsed_metainfo.has_v1 ? SwarmHashV1 : SwarmHashV2;
            hash_length = parsed_metainfo.has_v1 ? 20 : 32;
            hash = parsed_metainfo.has_v1 ? parsed_metainfo.v1_info_hash : parsed_metainfo.v2_info_hash;
        } else {
            size_t magnet_length = 0;
            if (!read_file(magnet_path, readback, PIXEL_USER_HTTP_MAX_BODY + 1, &magnet_length) ||
                !magnet_length || magnet_length > PIXEL_USER_HTTP_MAX_BODY) continue;
            readback[magnet_length] = 0;
            if (SwarmParseMagnet(reinterpret_cast<const char *>(readback), &parsed_magnet) != SwarmMetaOk) continue;
            hash_kind = parsed_magnet.has_v1 ? SwarmHashV1 : SwarmHashV2;
            hash_length = parsed_magnet.has_v1 ? 20 : 32;
            hash = parsed_magnet.has_v1 ? parsed_magnet.v1_info_hash : parsed_magnet.v2_info_hash;
        }
        char computed_id[65];
        if (has_metainfo) make_id(parsed_metainfo, computed_id);
        else make_id(parsed_magnet, computed_id);
        if (strcmp(computed_id, entries[i].name)) continue;
        PixelUserVfsDirEntry resume_entries[32]{};
        PixelUserVfsListReq resume_list{};
        resume_list.max_entries = 32;
        resume_list.entries_va = reinterpret_cast<uintptr_t>(resume_entries);
        pxu_strcopy(resume_list.path, sizeof(resume_list.path), directory);
        const int resume_count = static_cast<int>(pxu_vfs_list(&resume_list));
        if (resume_count < 0) { ++resume_warnings; continue; }
        bool found_resume = false, have_resume = false, future_resume = false;
        uint64_t max_generation = 0;
        SwarmResumeState best_resume{};
        for (int ri = 0; ri < resume_count; ++ri) {
            uint64_t named_generation = 0; bool legacy = false;
            if (!SwarmResumeFilenameParse(resume_entries[ri].name, &named_generation, &legacy)) continue;
            found_resume = true;
            if (!legacy && named_generation > max_generation) max_generation = named_generation;
            char candidate_path[128];
            strcpy(candidate_path, directory); strcat(candidate_path, "/"); strcat(candidate_path, resume_entries[ri].name);
            size_t resume_length = 0;
            if (!read_file(candidate_path, resume_record, sizeof(resume_record), &resume_length)) {
                ++resume_warnings; continue;
            }
            const SwarmResumeResult decoded = SwarmResumeDecode(resume_record, resume_length,
                hash_kind, hash, hash_length, &resume_state);
            if (decoded == SwarmResumeUnsupported) { future_resume = true; ++resume_warnings; continue; }
            if (decoded != SwarmResumeOk) { ++resume_warnings; continue; }
            const uint64_t generation = legacy ? resume_state.generation : named_generation;
            if (!legacy && generation != resume_state.generation) { ++resume_warnings; continue; }
            if (generation > max_generation) max_generation = generation;
            if (!have_resume || resume_state.generation > best_resume.generation) {
                best_resume = resume_state;
                have_resume = true;
            }
        }
        if (!found_resume) { (void)clear_incomplete_directory(directory); continue; }
        if (!have_resume) { ++resume_warnings; continue; }
        resume_state = best_resume;
        if (has_metainfo && (resume_state.piece_count != parsed_metainfo.piece_count ||
                             resume_state.file_count != parsed_metainfo.file_count)) {
            ++resume_warnings; continue;
        }
        if (has_metainfo) {
            for (unsigned fi = 0; fi < parsed_metainfo.file_count; ++fi)
                parsed_metainfo.files[fi].selected = (resume_state.file_selected[fi / 8] >> (fi % 8)) & 1u;
        }
        unsigned slot = 0;
        while (slot < MaxTorrents && torrents[slot].used) ++slot;
        if (slot == MaxTorrents) break;
        Torrent &torrent = torrents[slot];
        torrent = {};
        torrent.used = true;
        torrent.hash_kind = hash_kind;
        torrent.hash_length = hash_length;
        torrent.resume_future = future_resume;
        torrent.resume_max_generation = max_generation;
        torrent.resume = resume_state;
        memcpy(torrent.hash, hash, hash_length);
        strcpy(torrent.id, computed_id);
        if (has_metainfo) {
            torrent.has_metadata = true;
            torrent.metadata = parsed_metainfo;
            torrent.metadata.v1_piece_hashes = nullptr;
            store_trackers(torrent, parsed_metainfo);
        } else {
            store_trackers(torrent, parsed_magnet);
        }
        ++torrent_count;
    }
}

void list_torrents(const PixelUserHttpRequest &request)
{
    size_t used = 0;
    const char *head = "{\"apiVersion\":1,\"torrents\":[";
    memcpy(response_body, head, strlen(head)); used = strlen(head);
    bool first = true;
    for (unsigned i = 0; i < MaxTorrents; ++i) {
        if (!torrents[i].used) continue;
        const char *prefix = first ? "{\"id\":\"" : ",{\"id\":\"";
        const size_t prefix_len = strlen(prefix), id_len = strlen(torrents[i].id);
        memcpy(response_body + used, prefix, prefix_len); used += prefix_len;
        memcpy(response_body + used, torrents[i].id, id_len); used += id_len;
        const char *suffix = torrents[i].has_metadata
            ? "\",\"state\":\"metadata_ready\"}"
            : "\",\"state\":\"metadata_pending\"}";
        const size_t suffix_len = strlen(suffix); memcpy(response_body + used, suffix, suffix_len); used += suffix_len;
        first = false;
    }
    const char *tail = "]}"; memcpy(response_body + used, tail, 2); used += 2;
    respond(request, 200, response_body, used);
}

void append_u64(uint64_t value, size_t *used)
{
    char digits[20]; unsigned count = 0;
    do { digits[count++] = static_cast<char>('0' + value % 10u); value /= 10u; } while (value);
    while (count) response_body[(*used)++] = digits[--count];
}

void append_json_string(const char *value, size_t *used)
{
    response_body[(*used)++] = '"';
    for (size_t i = 0; value[i]; ++i) {
        if (value[i] == '"' || value[i] == '\\') response_body[(*used)++] = '\\';
        response_body[(*used)++] = value[i];
    }
    response_body[(*used)++] = '"';
}

void append_tracker_host(const char *url, size_t *used)
{
    const char *scheme = strstr(url, "://");
    if (!scheme) { append_json_string("invalid", used); return; }
    const char *authority = scheme + 3;
    const char *end = authority;
    while (*end && *end != '/' && *end != '?' && *end != '#') ++end;
    const char *host = authority;
    for (const char *p = authority; p < end; ++p) if (*p == '@') host = p + 1;
    response_body[(*used)++] = '"';
    for (const char *p = url; p < scheme + 3; ++p) response_body[(*used)++] = *p;
    for (const char *p = host; p < end; ++p) {
        if (*p == '"' || *p == '\\') response_body[(*used)++] = '\\';
        response_body[(*used)++] = *p;
    }
    response_body[(*used)++] = '"';
}

void torrent_details(const PixelUserHttpRequest &request)
{
    const char *id = request.subpath + 10;
    Torrent *torrent = nullptr;
    for (unsigned i = 0; i < MaxTorrents; ++i)
        if (torrents[i].used && !strcmp(torrents[i].id, id)) torrent = &torrents[i];
    if (!torrent) { respond_error(request, 404, missing); return; }
    size_t used = 0;
    const char *prefix = "{\"apiVersion\":1,\"id\":";
    memcpy(response_body + used, prefix, strlen(prefix)); used += strlen(prefix);
    append_json_string(torrent->id, &used);
    const char *state = torrent->has_metadata
        ? ",\"state\":\"metadata_ready\",\"pieceLength\":"
        : ",\"state\":\"metadata_pending\",\"pieceLength\":0";
    memcpy(response_body + used, state, strlen(state)); used += strlen(state);
    if (torrent->has_metadata) append_u64(torrent->metadata.piece_length, &used);
    const uint64_t total = torrent->has_metadata ? torrent->metadata.total_length : 0;
    const char *files_key = ",\"totalLength\":";
    memcpy(response_body + used, files_key, strlen(files_key)); used += strlen(files_key);
    append_u64(total, &used);
    const char *count_key = ",\"fileCount\":";
    memcpy(response_body + used, count_key, strlen(count_key)); used += strlen(count_key);
    append_u64(torrent->has_metadata ? torrent->metadata.file_count : 0, &used);
    const char *tracker_key = ",\"trackerCount\":";
    memcpy(response_body + used, tracker_key, strlen(tracker_key)); used += strlen(tracker_key);
    append_u64(torrent->tracker_count, &used);
    const char *tracker_list = ",\"trackers\":[";
    memcpy(response_body + used, tracker_list, strlen(tracker_list)); used += strlen(tracker_list);
    for (unsigned i = 0; i < torrent->tracker_count && i < 2; ++i) {
        if (i) response_body[used++] = ',';
        append_tracker_host(torrent->trackers[i], &used);
    }
    const char *file_list = "],\"files\":[";
    memcpy(response_body + used, file_list, strlen(file_list)); used += strlen(file_list);
    if (torrent->has_metadata) {
        const char *offset_value = strstr(request.query, "offset=");
        unsigned offset = 0;
        if (offset_value) {
            offset_value += 7;
            while (*offset_value >= '0' && *offset_value <= '9') {
                if (offset > 1000) { offset = 129; break; }
                offset = offset * 10u + static_cast<unsigned>(*offset_value++ - '0');
            }
        }
        if (offset > torrent->metadata.file_count) offset = torrent->metadata.file_count;
        const unsigned end = offset + 4 < torrent->metadata.file_count ? offset + 4 : torrent->metadata.file_count;
        for (unsigned i = offset; i < end; ++i) {
            if (i != offset) response_body[used++] = ',';
            response_body[used++] = '{';
            const char *index_key = "\"index\":";
            memcpy(response_body + used, index_key, strlen(index_key)); used += strlen(index_key);
            append_u64(i, &used);
            const char *path_key = ",\"path\":";
            memcpy(response_body + used, path_key, strlen(path_key)); used += strlen(path_key);
            append_json_string(torrent->metadata.files[i].path, &used);
            const char *length_key = ",\"length\":";
            memcpy(response_body + used, length_key, strlen(length_key)); used += strlen(length_key);
            append_u64(torrent->metadata.files[i].length, &used);
            const char *selected_key = torrent->metadata.files[i].selected
                ? ",\"selected\":true}" : ",\"selected\":false}";
            memcpy(response_body + used, selected_key, strlen(selected_key)); used += strlen(selected_key);
        }
    }
    const char *tail = "]}";
    memcpy(response_body + used, tail, 2); used += 2;
    respond(request, 200, response_body, used);
}

void prune_resume_generations(Torrent &torrent, const char *directory)
{
    PixelUserVfsDirEntry entries[32]{};
    PixelUserVfsListReq request{};
    request.max_entries = 32;
    request.entries_va = reinterpret_cast<uintptr_t>(entries);
    pxu_strcopy(request.path, sizeof(request.path), directory);
    const int count = static_cast<int>(pxu_vfs_list(&request));
    if (count < 0) return;
    for (int i = 0; i < count; ++i) {
        uint64_t named_generation = 0; bool legacy = false;
        if (!SwarmResumeFilenameParse(entries[i].name, &named_generation, &legacy)) continue;
        char path[128]; strcpy(path, directory); strcat(path, "/"); strcat(path, entries[i].name);
        size_t length = 0;
        if (!read_file(path, resume_record, sizeof(resume_record), &length)) continue;
        if (SwarmResumeDecode(resume_record, length, torrent.hash_kind, torrent.hash,
                              torrent.hash_length, &resume_state) != SwarmResumeOk) continue;
        const uint64_t generation = legacy ? resume_state.generation : named_generation;
        if (generation < torrent.resume.generation && torrent.resume.generation - generation > 1)
            (void)pxu_vfs_remove(path);
    }
    resume_state = torrent.resume;
}

void patch_torrent(const PixelUserHttpRequest &request)
{
    const char *id = request.subpath + 10;
    Torrent *torrent = nullptr;
    for (unsigned i = 0; i < MaxTorrents; ++i)
        if (torrents[i].used && !strcmp(torrents[i].id, id)) torrent = &torrents[i];
    if (!torrent) { respond_error(request, 404, missing); return; }
    if (!torrent->has_metadata) { respond_error(request, 409, bad_metainfo); return; }
    if (torrent->resume_future) { respond_error(request, 409, bad_metainfo); return; }
    uint8_t selection[(SWARM_META_MAX_FILES + 7u) / 8u];
    if (!SwarmParseFileSelection(reinterpret_cast<const uint8_t *>(request.body), request.body_len,
                                 torrent->metadata.file_count, selection, sizeof(selection))) {
        respond_error(request, 400, bad_metainfo); return;
    }
    const unsigned bitmap_length = (torrent->metadata.file_count + 7u) / 8u;
    if (!memcmp(selection, torrent->resume.file_selected, bitmap_length)) {
        const char unchanged[] = "{\"apiVersion\":1,\"fileSelectionUpdated\":false}";
        respond(request, 200, unchanged, sizeof(unchanged) - 1); return;
    }
    if (torrent->resume_max_generation == UINT64_MAX) {
        respond_error(request, 507, storage_error); return;
    }
    resume_state = torrent->resume;
    memcpy(resume_state.file_selected, selection, sizeof(selection));
    resume_state.generation = torrent->resume_max_generation + 1;
    char directory[120]; if (!torrent_directory(torrent->id, directory)) { respond_error(request, 507, storage_error); return; }
    if (!persist_resume(directory, &resume_state)) {
        respond_error(request, 507, storage_error); return;
    }
    torrent->resume = resume_state;
    torrent->resume_max_generation = resume_state.generation;
    for (unsigned i = 0; i < torrent->metadata.file_count; ++i)
        torrent->metadata.files[i].selected = (selection[i / 8] >> (i % 8)) & 1u;
    prune_resume_generations(*torrent, directory);
    const char updated[] = "{\"apiVersion\":1,\"fileSelectionUpdated\":true}";
    respond(request, 200, updated, sizeof(updated) - 1);
}

void respond(const PixelUserHttpRequest &request, unsigned status,
             const char *body, size_t length)
{
    PixelUserHttpResponse response{};
    response.struct_size = sizeof(response);
    response.request_id = request.request_id;
    response.status_code = status;
    response.body_len = static_cast<uint32_t>(length);
    strcpy(response.content_type, "application/json; charset=utf-8");
    response.body_va = reinterpret_cast<uintptr_t>(body);
    (void)pxu_http_respond(&response);
}

void append_number(unsigned value, size_t *used)
{
    char digits[10]; unsigned count = 0;
    do { digits[count++] = static_cast<char>('0' + value % 10u); value /= 10u; } while (value);
    while (count) response_body[(*used)++] = digits[--count];
}

size_t make_status(bool storage_available)
{
    size_t used = 0;
    const char *prefix = storage_available
        ? "{\"apiVersion\":1,\"state\":\"degraded\",\"engine\":\"not-ready\",\"storageAvailable\":true,\"activeTorrents\":"
        : "{\"apiVersion\":1,\"state\":\"degraded\",\"engine\":\"not-ready\",\"storageAvailable\":false,\"activeTorrents\":";
    const size_t prefix_length = strlen(prefix); memcpy(response_body, prefix, prefix_length); used += prefix_length;
    append_number(torrent_count, &used);
    const char *warning_key = ",\"resumeWarnings\":";
    memcpy(response_body + used, warning_key, strlen(warning_key)); used += strlen(warning_key);
    append_number(resume_warnings, &used);
    const char *list_key = ",\"torrents\":[";
    memcpy(response_body + used, list_key, strlen(list_key)); used += strlen(list_key);
    bool first = true;
    for (unsigned i = 0; i < MaxTorrents; ++i) {
        if (!torrents[i].used) continue;
        const char *item_prefix = first ? "{\"id\":\"" : ",{\"id\":\"";
        const size_t item_prefix_length = strlen(item_prefix), id_length = strlen(torrents[i].id);
        memcpy(response_body + used, item_prefix, item_prefix_length); used += item_prefix_length;
        memcpy(response_body + used, torrents[i].id, id_length); used += id_length;
        const char *item_suffix = torrents[i].has_metadata
            ? "\",\"state\":\"metadata_ready\"}"
            : "\",\"state\":\"metadata_pending\"}";
        memcpy(response_body + used, item_suffix, strlen(item_suffix)); used += strlen(item_suffix);
        first = false;
    }
    memcpy(response_body + used, "]}", 2); used += 2;
    return used;
}

size_t make_dashboard(bool storage_available)
{
    size_t used = 0;
    const char *prefix = "{\"title\":\"Swarm\",\"category\":\"Network\",\"subtitle\":\"Isolated BitTorrent service\",\"tabs\":[{\"id\":\"overview\",\"label\":\"Overview\",\"stats\":[";
    memcpy(response_body, prefix, strlen(prefix)); used = strlen(prefix);
    const char *engine = "{\"label\":\"Transfer engine\",\"value\":\"Not ready\",\"tone\":\"warn\"},{\"label\":\"Active torrents\",\"value\":\"";
    memcpy(response_body + used, engine, strlen(engine)); used += strlen(engine);
    append_number(torrent_count, &used);
    const char *storage = storage_available
        ? "\"},{\"label\":\"Storage\",\"value\":\"Available\",\"tone\":\"ok\"},{\"label\":\"Peers\",\"value\":\"0\"},{\"label\":\"Resume warnings\",\"value\":\""
        : "\"},{\"label\":\"Storage\",\"value\":\"Unavailable\",\"tone\":\"err\"},{\"label\":\"Peers\",\"value\":\"0\"},{\"label\":\"Resume warnings\",\"value\":\"";
    memcpy(response_body + used, storage, strlen(storage)); used += strlen(storage);
    append_number(resume_warnings, &used);
    const char *tail = "\"}]},{\"id\":\"settings\",\"label\":\"Settings\",\"stats\":[],\"fields\":[";
    memcpy(response_body + used, tail, strlen(tail)); used += strlen(tail);
    const char *field_prefix = "{\"key\":\"storage_root\",\"label\":\"Storage root\",\"type\":\"text\",\"value\":\"";
    memcpy(response_body + used, field_prefix, strlen(field_prefix)); used += strlen(field_prefix);
    const size_t root_len = strlen(settings.storage_root);
    memcpy(response_body + used, settings.storage_root, root_len); used += root_len;
    const char *fields = "\"},{\"key\":\"listen_port\",\"label\":\"Listen port\",\"type\":\"text\",\"value\":\"";
    memcpy(response_body + used, fields, strlen(fields)); used += strlen(fields);
    append_number(settings.listen_port, &used);
    const char *encryption = "\"},{\"key\":\"peer_encryption\",\"label\":\"Peer encryption\",\"type\":\"select\",\"value\":\"";
    memcpy(response_body + used, encryption, strlen(encryption)); used += strlen(encryption);
    const char *enc = peer_encryption_name(settings.peer_encryption);
    memcpy(response_body + used, enc, strlen(enc)); used += strlen(enc);
    const char *rate_fields = "\",\"options\":[\"disabled\",\"preferred\",\"required\"]},{\"key\":\"download_limit_bps\",\"label\":\"Download limit (B/s)\",\"type\":\"text\",\"value\":\"";
    memcpy(response_body + used, rate_fields, strlen(rate_fields)); used += strlen(rate_fields);
    append_number(settings.download_limit_bps, &used);
    const char *upload = "\"},{\"key\":\"upload_limit_bps\",\"label\":\"Upload limit (B/s)\",\"type\":\"text\",\"value\":\"";
    memcpy(response_body + used, upload, strlen(upload)); used += strlen(upload);
    append_number(settings.upload_limit_bps, &used);
    const char *active = "\"},{\"key\":\"max_active_torrents\",\"label\":\"Max active torrents\",\"type\":\"text\",\"value\":\"";
    memcpy(response_body + used, active, strlen(active)); used += strlen(active);
    append_number(settings.max_active_torrents, &used);
    const char *end = "\"}]}]}";
    memcpy(response_body + used, end, strlen(end)); used += strlen(end);
    return used;
}

size_t make_settings()
{
    size_t used = 0;
    const char *prefix = "{\"apiVersion\":1,\"storageRoot\":\"";
    memcpy(response_body + used, prefix, strlen(prefix)); used += strlen(prefix);
    const size_t root_len = strlen(settings.storage_root);
    memcpy(response_body + used, settings.storage_root, root_len); used += root_len;
    const char *port = "\",\"listenPort\":";
    memcpy(response_body + used, port, strlen(port)); used += strlen(port);
    append_number(settings.listen_port, &used);
    const char *enc_key = ",\"peerEncryption\":\"";
    memcpy(response_body + used, enc_key, strlen(enc_key)); used += strlen(enc_key);
    const char *enc = peer_encryption_name(settings.peer_encryption);
    memcpy(response_body + used, enc, strlen(enc)); used += strlen(enc);
    const char *download = "\",\"downloadLimitBps\":";
    memcpy(response_body + used, download, strlen(download)); used += strlen(download);
    append_number(settings.download_limit_bps, &used);
    const char *upload = ",\"uploadLimitBps\":";
    memcpy(response_body + used, upload, strlen(upload)); used += strlen(upload);
    append_number(settings.upload_limit_bps, &used);
    const char *active = ",\"maxActiveTorrents\":";
    memcpy(response_body + used, active, strlen(active)); used += strlen(active);
    append_number(settings.max_active_torrents, &used);
    response_body[used++] = '}';
    return used;
}

void handle(const PixelUserHttpRequest &request)
{
    if (!strcmp(request.method, "GET") && !strcmp(request.subpath, "/status")) {
        char root[120]; bool root_dir = false, torrents_dir = false;
        const bool storage_available = torrents_root(root) && path_exists(settings.storage_root, &root_dir) && root_dir &&
            path_exists(root, &torrents_dir) && torrents_dir;
        respond(request, 200, response_body, make_status(storage_available));
    } else if (!strcmp(request.method, "GET") && !strcmp(request.subpath, "/ui")) {
        char root[120]; bool root_dir = false, torrents_dir = false;
        const bool storage_available = torrents_root(root) && path_exists(settings.storage_root, &root_dir) && root_dir &&
            path_exists(root, &torrents_dir) && torrents_dir;
        respond(request, 200, response_body, make_dashboard(storage_available));
    } else if (!strcmp(request.method, "POST") && !strcmp(request.subpath, "/ui")) {
        const int result = update_settings(request, true);
        if (result <= 0) { respond_error(request, result < 0 ? 507 : 400, result < 0 ? storage_error : settings_error); return; }
        const char updated[] = "{\"apiVersion\":1,\"result\":\"Settings saved\"}";
        respond(request, 200, updated, sizeof(updated) - 1);
    } else if (!strcmp(request.method, "GET") && !strcmp(request.subpath, "/torrents")) {
        list_torrents(request);
    } else if (!strcmp(request.method, "GET") && !strncmp(request.subpath, "/torrents/", 10)) {
        torrent_details(request);
    } else if (!strcmp(request.method, "PATCH") && !strncmp(request.subpath, "/torrents/", 10)) {
        patch_torrent(request);
    } else if (!strcmp(request.method, "GET") && !strcmp(request.subpath, "/settings")) {
        respond(request, 200, response_body, make_settings());
    } else if (!strcmp(request.method, "PATCH") && !strcmp(request.subpath, "/settings")) {
        const int result = update_settings(request, false);
        if (result <= 0) { respond_error(request, result < 0 ? 507 : 400, result < 0 ? storage_error : settings_error); return; }
        respond(request, 200, response_body, make_settings());
    } else if (!strcmp(request.method, "POST") && !strcmp(request.subpath, "/torrents")) {
        if (request.body_len >= 7 && !strncmp(request.body, "magnet:", 7))
            (void)add_magnet(request);
        else if (body_has_magnet_key(request))
            (void)add_magnet(request);
        else
            (void)add_metainfo(request);
    } else {
        respond(request, 404, missing, sizeof(missing) - 1);
    }
}
}

extern "C" int pixel_user_main(void)
{
    static const char route[] = "/api/v1/ext/swarm";
    bool is_dir = false;
    const bool base_ready = (path_exists("/var/lib/swarm", &is_dir) && is_dir) ||
        (pxu_vfs_mkdir("/var/lib/swarm") >= 0 && path_exists("/var/lib/swarm", &is_dir) && is_dir);
    if (base_ready) load_settings();
    char root[120];
    if (base_ready && torrents_root(root)) {
        const bool storage_ready =
            ((path_exists(settings.storage_root, &is_dir) && is_dir) ||
             (pxu_vfs_mkdir(settings.storage_root) >= 0 && path_exists(settings.storage_root, &is_dir) && is_dir)) &&
            ((path_exists(root, &is_dir) && is_dir) ||
             (pxu_vfs_mkdir(root) >= 0 && path_exists(root, &is_dir) && is_dir));
        if (storage_ready) load_torrents();
    }
    if (pxu_http_register(route, sizeof(route) - 1) < 0) return 1;
    for (;;) {
        PixelUserHttpRequest request{};
        const int64_t result = pxu_http_poll(&request);
        if (result == 0) handle(request);
        else if (result != -11) return 2;
        pxu_yield();
    }
}
