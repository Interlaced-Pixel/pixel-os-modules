/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef PIXEL_MODULE_ABI_H
#define PIXEL_MODULE_ABI_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define PIXEL_MODULE_ABI_VERSION 5u
#define PIXEL_EAGAIN (-2)

#ifdef __cplusplus
extern "C" {
#endif

typedef void *PixelModuleHandle;

typedef struct PixelModuleDesc {
    uint32_t abi_version;
    const char *id;
    const char *version;
    const char *category;
    const char *description;
    const char *depends;
} PixelModuleDesc;

typedef struct PixelHostTelemetry {
    uint64_t ram_total_bytes;
    uint64_t heap_free_bytes;
    uint32_t arm_clock_hz;
    uint32_t core_clock_hz;
    uint32_t temp_milli_c;
    uint32_t throttled_flags;
    bool has_temp;
    bool has_throttle;
    uint64_t rx_bytes;
    uint64_t tx_bytes;
    char net_interface[16];
    char net_ip[32];
} PixelHostTelemetry;

typedef struct PixelHostNetInfo {
    bool running;
    bool is_ethernet;
    uint8_t ip[4];
    uint8_t netmask[4];
    uint8_t gateway[4];
    uint8_t dns[4];
    uint8_t mac[6];
    char iface[16];
    char ip_str[20];
    char gateway_str[20];
    char ssid[36];
    uint32_t link_mbps;
} PixelHostNetInfo;

typedef struct PixelHostStat {
    uint64_t size;
    bool is_dir;
    bool read_only;
    char fstype[16];
} PixelHostStat;

typedef struct PixelHostDirEntry {
    char name[64];
    uint64_t size;
    bool is_dir;
    bool read_only;
} PixelHostDirEntry;

typedef struct PixelHostServiceInfo {
    uint32_t pid;
    char name[24];
    char state[16];
    uint32_t restarts;
    uint32_t errors;
    char detail[64];
    bool controllable;
} PixelHostServiceInfo;

typedef struct PixelHostMountInfo {
    char path[16];
    char fstype[16];
    char backing[32];
    bool read_only;
    bool mounted;
} PixelHostMountInfo;

typedef int (*PixelModCmdFn)(void *user, const char *cmdline, char *out, unsigned cap);
typedef const char *(*PixelModSvcStateFn)(void *user);
typedef int (*PixelModSvcCtrlFn)(void *user, const char *op, char *out, unsigned cap);
typedef int (*PixelModHttpFn)(void *user, const char *method, const char *subpath,
                              const char *query, const char *body, unsigned body_len,
                              char *out, unsigned *out_len, const char **content_type);
typedef int (*PixelModWidgetFn)(void *user, char *out_json, unsigned cap);
typedef void (*PixelTaskFn)(void *arg);
typedef void (*PixelWorkFn)(void *arg);

typedef struct PixelHostApi {
    uint32_t abi_version;

    /* OS & Telemetry */
    void (*log)(const char *level, const char *source, const char *message);
    uint32_t (*uptime_sec)(void);
    uint64_t (*uptime_ms)(void);
    uint64_t (*release_seq)(void);
    const char *(*board_name)(void);
    const char *(*hostname)(void);
    int (*read_telemetry)(PixelHostTelemetry *out);
    int (*list_services)(PixelHostServiceInfo *out, unsigned max_count);
    int (*list_mounts)(PixelHostMountInfo *out, unsigned max_count);
    int (*exec_shell)(const char *cmd, char *out, unsigned cap);

    /* Heap allocation */
    void *(*alloc)(size_t bytes);
    void *(*zalloc)(size_t bytes);
    void (*free)(void *ptr);

    /* Virtual Filesystem */
    int (*vfs_read)(const char *path, uint32_t offset, uint8_t *buf, unsigned wanted, bool *ok);
    int (*vfs_write)(const char *path, uint32_t offset, const uint8_t *buf, unsigned len,
                     bool create_truncate, bool append);
    bool (*vfs_stat)(const char *path, PixelHostStat *st);
    bool (*vfs_mkdir)(const char *path);
    bool (*vfs_remove)(const char *path);
    int (*vfs_list)(const char *path, uint32_t skip, PixelHostDirEntry *entries,
                    unsigned max_entries, uint32_t *out_next);

    /* Networking & BearSSL TLS */
    bool (*net_is_up)(void);
    bool (*net_info)(PixelHostNetInfo *out);
    bool (*dns_resolve)(const char *host, uint8_t ip4_out[4]);
    int (*tcp_connect)(const uint8_t ip4[4], uint16_t port, unsigned timeout_ms);
    int (*tcp_listen)(uint16_t port, unsigned backlog);
    int (*tcp_accept)(int listener, uint8_t peer_ip4[4], uint16_t *peer_port);
    int (*tcp_send)(int sock, const void *buf, unsigned len, int nonblock);
    int (*tcp_recv)(int sock, void *buf, unsigned len, int nonblock);
    void (*tcp_set_timeout)(int sock, unsigned rx_ms, unsigned tx_ms);
    void (*tcp_close)(int sock);
    int (*tls_connect)(int tcp_sock, const char *sni_host, bool verify_cert);
    int (*tls_send)(int tls, const void *buf, unsigned len);
    int (*tls_recv)(int tls, void *buf, unsigned len, int nonblock);
    void (*tls_close)(int tls);

    /* Cooperative tasks & mutexes */
    int (*task_spawn)(PixelTaskFn entry, void *arg, unsigned stack_bytes, const char *name);
    void (*msleep)(unsigned ms);
    void (*yield)(void);
    void *(*mutex_create)(void);
    void (*mutex_lock)(void *mtx);
    void (*mutex_unlock)(void *mtx);
    void (*mutex_destroy)(void *mtx);

    /* Hardware TRNG & WolfCrypt primitives */
    bool (*random_bytes)(void *out, unsigned len);
    void (*sha256)(const void *data, unsigned len, uint8_t out32[32]);
    void (*sha1)(const void *data, unsigned len, uint8_t out20[20]);
    void *(*sha1_new)(void);
    void (*sha1_update)(void *ctx, const void *data, unsigned len);
    void (*sha1_clone_digest)(void *ctx, uint8_t out20[20]);
    void (*sha1_free)(void *ctx);
    bool (*hmac_sha256)(const void *key, unsigned key_len, const void *data, unsigned data_len,
                        uint8_t out32[32]);
    bool (*hkdf_sha256)(const void *ikm, unsigned ikm_len, const void *salt, unsigned salt_len,
                        const void *info, unsigned info_len, void *out, unsigned out_len);
    bool (*aes_gcm_encrypt)(const uint8_t key[32], const uint8_t *iv, unsigned iv_len,
                            const void *aad, unsigned aad_len, const void *pt, unsigned len,
                            void *ct, uint8_t tag[16]);
    bool (*aes_gcm_decrypt)(const uint8_t key[32], const uint8_t *iv, unsigned iv_len,
                            const void *aad, unsigned aad_len, const void *ct, unsigned len,
                            const uint8_t tag[16], void *pt);
    void *(*aes_ctr_new)(const uint8_t *key, unsigned key_bits, const uint8_t iv[16]);
    bool (*aes_ctr_crypt)(void *ctx, const void *in, void *out, unsigned len);
    void (*aes_ctr_free)(void *ctx);
    bool (*x25519_keygen)(uint8_t priv[32], uint8_t pub[32]);
    bool (*x25519_shared)(const uint8_t priv[32], const uint8_t peer_pub[32], uint8_t secret[32]);

    /* OS Extension Hooks: how the OS uses modules */
    bool (*register_command)(PixelModuleHandle mod, const char *name, const char *help,
                             PixelModCmdFn fn, void *user);
    void (*unregister_command)(PixelModuleHandle mod, const char *name);
    bool (*register_service)(PixelModuleHandle mod, const char *name, const char *detail,
                             PixelModSvcStateFn state_fn, PixelModSvcCtrlFn ctrl_fn, void *user);
    void (*unregister_service)(PixelModuleHandle mod, const char *name);
    bool (*register_http_route)(PixelModuleHandle mod, const char *prefix,
                                PixelModHttpFn fn, void *user);
    void (*unregister_http_route)(PixelModuleHandle mod, const char *prefix);
    bool (*register_widget)(PixelModuleHandle mod, const char *id, const char *title,
                            PixelModWidgetFn fn, void *user);
    void (*unregister_widget)(PixelModuleHandle mod, const char *id);

    /* UDP sockets (WireGuard / IKEv2 / DNS / datagrams) */
    int (*udp_bind)(uint16_t port);
    int (*udp_sendto)(int sock, const void *buf, unsigned len, const uint8_t ip4[4], uint16_t port);
    int (*udp_recvfrom)(int sock, void *buf, unsigned cap, uint8_t ip4_out[4], uint16_t *port_out, int nonblock);
    void (*udp_close)(int sock);

    /* NIST P-256 ECDH (IKEv2 Group 19) */
    bool (*ecdh_p256_keygen)(uint8_t priv[32], uint8_t pub65[65]);
    bool (*ecdh_p256_shared)(const uint8_t priv[32], const uint8_t peer_pub65[65], uint8_t secret32[32]);

    /* SMP pure-CPU worker offload (ABI v4) */
    bool (*work_submit)(PixelWorkFn fn, void *arg, unsigned qos,
                        void (*on_done)(void *), void *done_arg);
    bool (*work_wait)(PixelWorkFn fn, void *arg, unsigned qos);

    /* HDMI RGB565 presentation (ABI v5). The host retains ownership of the display. */
    bool (*display_present)(PixelModuleHandle mod, const uint16_t *pixels,
                            uint32_t width, uint32_t height, uint32_t stride_pixels);
    void (*display_release)(PixelModuleHandle mod);
    bool (*input_gamepad)(PixelModuleHandle mod, uint32_t player, uint16_t *buttons);
} PixelHostApi;

/* Every C/C++ module must export these three C-linkage entrypoints. */
__attribute__((visibility("default")))
const PixelModuleDesc *pixel_module_describe(void);

__attribute__((visibility("default")))
int pixel_module_init(const PixelHostApi *api, PixelModuleHandle mod, const char *mod_dir);

__attribute__((visibility("default")))
void pixel_module_deinit(PixelModuleHandle mod);

#ifdef __cplusplus
}
#endif

#endif
