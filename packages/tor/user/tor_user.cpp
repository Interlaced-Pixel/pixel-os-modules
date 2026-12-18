/* SPDX-License-Identifier: GPL-3.0-or-later */
/* EL0 compatibility host for the existing Tor client. Only copied syscall
 * requests cross into EL1; callbacks and worker state remain in this process. */
#include "../../../../modules/sdk/pixel_module_abi.h"
#include "../../../../modules/sdk/user_runtime.h"
#include <stdarg.h>
#include <string.h>

extern "C" int tor_legacy_init(const PixelHostApi *, PixelModuleHandle, const char *);
extern "C" void tor_legacy_deinit(PixelModuleHandle);

namespace {
constexpr unsigned FiberCount = 4;
constexpr unsigned FiberStackBytes = 32768;
struct FiberContext { uintptr_t x19_x30[12]; uintptr_t sp; };
struct Fiber {
    FiberContext context;
    alignas(16) uint8_t stack[FiberStackBytes];
    PixelTaskFn entry;
    void *arg;
    uint64_t wake_ms;
    bool used, done, sleeping;
};
struct UserMutex { bool used, locked; };
Fiber fibers[FiberCount];
FiberContext mainContext;
UserMutex mutexes[8];
int currentFiber = -1;
unsigned nextFiber;
PixelModHttpFn httpCallback;
void *httpUser;
PixelModuleHandle moduleHandle = reinterpret_cast<void *>(1);
PixelUserHostRequest hostRequest;
PixelUserHttpRequest httpRequest;
PixelUserHttpResponse httpResponse;
char httpOutput[PIXEL_USER_HTTP_MAX_RESP + 1];
alignas(16) uint8_t heap[160 * 1024];
struct HeapBlock { size_t size; HeapBlock *next; bool free; };
HeapBlock *heapHead;

extern "C" void pxu_fiber_switch(FiberContext *, const FiberContext *);
__asm__(
    ".text\n"
    ".align 4\n"
    ".global pxu_fiber_switch\n"
    "pxu_fiber_switch:\n"
    "stp x19, x20, [x0, #0]\n"
    "stp x21, x22, [x0, #16]\n"
    "stp x23, x24, [x0, #32]\n"
    "stp x25, x26, [x0, #48]\n"
    "stp x27, x28, [x0, #64]\n"
    "stp x29, x30, [x0, #80]\n"
    "mov x2, sp\n"
    "str x2, [x0, #96]\n"
    "ldr x2, [x1, #96]\n"
    "mov sp, x2\n"
    "ldp x19, x20, [x1, #0]\n"
    "ldp x21, x22, [x1, #16]\n"
    "ldp x23, x24, [x1, #32]\n"
    "ldp x25, x26, [x1, #48]\n"
    "ldp x27, x28, [x1, #64]\n"
    "ldp x29, x30, [x1, #80]\n"
    "ret\n");

static int callHost(PixelUserHostOperation op) {
    hostRequest = {};
    hostRequest.operation = op;
    return static_cast<int>(pxu_host_call(&hostRequest));
}
static void *heapAlloc(size_t size) {
    if (!size || size > sizeof(heap) - sizeof(HeapBlock)) return nullptr;
    if (!heapHead) { heapHead = reinterpret_cast<HeapBlock *>(heap); heapHead->size = sizeof(heap) - sizeof(*heapHead); heapHead->next = nullptr; heapHead->free = true; }
    size = (size + 15u) & ~size_t(15u);
    for (HeapBlock *b = heapHead; b; b = b->next) if (b->free && b->size >= size) {
        if (b->size >= size + sizeof(HeapBlock) + 16) {
            auto *n = reinterpret_cast<HeapBlock *>(reinterpret_cast<uint8_t *>(b + 1) + size);
            n->size = b->size - size - sizeof(*n); n->next = b->next; n->free = true;
            b->next = n; b->size = size;
        }
        b->free = false; return b + 1;
    }
    return nullptr;
}
static void heapFree(void *p) {
    if (!p || reinterpret_cast<uint8_t *>(p) < heap + sizeof(HeapBlock) || reinterpret_cast<uint8_t *>(p) >= heap + sizeof(heap)) return;
    auto *b = static_cast<HeapBlock *>(p) - 1; b->free = true;
    for (HeapBlock *it = heapHead; it && it->next;) {
        if (it->free && it->next->free) { it->size += sizeof(HeapBlock) + it->next->size; it->next = it->next->next; }
        else it = it->next;
    }
}
static int nextReady() {
    const uint64_t now = pxu_clock_ms();
    for (unsigned n = 0; n < FiberCount; ++n) {
        const unsigned i = (nextFiber + n) % FiberCount;
        Fiber &f = fibers[i];
        if (f.used && !f.done && (!f.sleeping || now >= f.wake_ms)) {
            f.sleeping = false; nextFiber = (i + 1) % FiberCount; return static_cast<int>(i);
        }
    }
    return -1;
}
static void fiberTrampoline() {
    const int id = currentFiber;
    if (id >= 0 && fibers[id].entry) fibers[id].entry(fibers[id].arg);
    if (id >= 0) fibers[id].done = true;
    for (;;) {
        const int next = nextReady();
        if (next < 0 || next == id) {
            if (next < 0) { currentFiber = -1; pxu_fiber_switch(&fibers[id].context, &mainContext); currentFiber = id; }
            else pxu_yield();
            continue;
        }
        const int old = currentFiber; currentFiber = next;
        pxu_fiber_switch(&fibers[old].context, &fibers[next].context);
        currentFiber = old;
    }
}
static void fiberYield() {
    if (currentFiber < 0) { pxu_yield(); return; }
    Fiber &self = fibers[currentFiber];
    const int next = nextReady();
    if (next < 0) {
        const int old = currentFiber; currentFiber = -1;
        pxu_fiber_switch(&self.context, &mainContext);
        currentFiber = old;
        return;
    }
    if (next == currentFiber) { pxu_yield(); return; }
    const int old = currentFiber; currentFiber = next;
    pxu_fiber_switch(&self.context, &fibers[next].context);
    currentFiber = old;
}
static int taskSpawn(PixelTaskFn entry, void *arg, unsigned bytes, const char *) {
    if (!entry || bytes > FiberStackBytes) return -1;
    for (unsigned n = 0; n < FiberCount; ++n) {
        const unsigned i = (nextFiber + n) % FiberCount;
        Fiber &f = fibers[i];
        if (f.used && !f.done) continue;
        f = {}; f.used = true; f.entry = entry; f.arg = arg;
        const uintptr_t top = (reinterpret_cast<uintptr_t>(f.stack) + sizeof(f.stack)) & ~uintptr_t(15);
        f.context.sp = top;
        f.context.x19_x30[11] = reinterpret_cast<uintptr_t>(&fiberTrampoline);
        nextFiber = (i + 1) % FiberCount;
        return 0;
    }
    return -1;
}
static void fiberSleep(unsigned ms) {
    if (currentFiber < 0) { pxu_yield(); return; }
    fibers[currentFiber].sleeping = true;
    fibers[currentFiber].wake_ms = pxu_clock_ms() + ms;
    fiberYield();
}
static bool netUp() { callHost(PixelUserHostNetIsUp); return hostRequest.value0 != 0; }
static bool dnsResolve(const char *host, uint8_t out[4]) {
    hostRequest = {}; pxu_strcopy(hostRequest.text, sizeof(hostRequest.text), host); hostRequest.operation = PixelUserHostDnsResolve;
    if (pxu_host_call(&hostRequest) < 0) return false;
    memcpy(out, hostRequest.address, 4);
    return true;
}
static int tcpConnect(const uint8_t ip[4], uint16_t port, unsigned timeout) {
    hostRequest = {}; hostRequest.operation = PixelUserHostTcpConnect; memcpy(hostRequest.address, ip, 4); hostRequest.port = port; hostRequest.value0 = timeout;
    return pxu_host_call(&hostRequest) < 0 ? -1 : hostRequest.result;
}
static int tcpListen(uint16_t port, unsigned backlog) { hostRequest = {}; hostRequest.operation = PixelUserHostTcpListen; hostRequest.port = port; hostRequest.value0 = backlog; return pxu_host_call(&hostRequest) < 0 ? -1 : hostRequest.result; }
static int tcpAccept(int h, uint8_t ip[4], uint16_t *port) { hostRequest = {}; hostRequest.operation = PixelUserHostTcpAccept; hostRequest.value0 = h; int r = pxu_host_call(&hostRequest); if (r < 0) return r; if (ip) memcpy(ip, hostRequest.peer_address, 4); if (port) *port = hostRequest.peer_port; return hostRequest.result; }
static int tcpIo(PixelUserHostOperation op, int h, void *buf, unsigned len, int nonblock) { if (len > PIXEL_USER_HOST_IO_MAX) return -1; hostRequest = {}; hostRequest.operation = op; hostRequest.value0 = h; hostRequest.length = len; hostRequest.flags = nonblock ? 1u : 0u; if (op == PixelUserHostTcpSend && len) memcpy(hostRequest.payload, buf, len); int r = pxu_host_call(&hostRequest); if (r < 0) return r; if (op == PixelUserHostTcpRecv && hostRequest.result > 0) { if (static_cast<unsigned>(hostRequest.result) > len || hostRequest.length != static_cast<unsigned>(hostRequest.result)) return -1; memcpy(buf, hostRequest.payload, hostRequest.length); } return hostRequest.result; }
static int tcpSend(int h, const void *b, unsigned n, int nb) { return tcpIo(PixelUserHostTcpSend, h, const_cast<void *>(b), n, nb); }
static int tcpRecv(int h, void *b, unsigned n, int nb) { return tcpIo(PixelUserHostTcpRecv, h, b, n, nb); }
static void tcpTimeout(int h, unsigned rx, unsigned tx) { hostRequest = {}; hostRequest.operation = PixelUserHostTcpSetTimeout; hostRequest.value0 = h; hostRequest.value1 = rx; hostRequest.value2 = tx; (void)pxu_host_call(&hostRequest); }
static void tcpClose(int h) { hostRequest = {}; hostRequest.operation = PixelUserHostTcpClose; hostRequest.value0 = h; (void)pxu_host_call(&hostRequest); }
static int tlsConnect(int h, const char *sni, bool verify) { hostRequest = {}; hostRequest.operation = PixelUserHostTlsConnect; hostRequest.value0 = h; hostRequest.flags = verify; pxu_strcopy(hostRequest.text, sizeof(hostRequest.text), sni); return pxu_host_call(&hostRequest) < 0 ? -1 : hostRequest.result; }
static int tlsIo(PixelUserHostOperation op, int h, void *buf, unsigned len, int nb) { if (len > PIXEL_USER_HOST_IO_MAX) return -1; hostRequest = {}; hostRequest.operation = op; hostRequest.value0 = h; hostRequest.length = len; hostRequest.flags = nb ? 1u : 0u; if (op == PixelUserHostTlsSend && len) memcpy(hostRequest.payload, buf, len); int r = pxu_host_call(&hostRequest); if (r < 0) return r; if (op == PixelUserHostTlsRecv && hostRequest.result > 0) { if (static_cast<unsigned>(hostRequest.result) > len || hostRequest.length != static_cast<unsigned>(hostRequest.result)) return -1; memcpy(buf, hostRequest.payload, hostRequest.length); } return hostRequest.result; }
static int tlsSend(int h, const void *b, unsigned n) { return tlsIo(PixelUserHostTlsSend, h, const_cast<void *>(b), n, 0); }
static int tlsRecv(int h, void *b, unsigned n, int nb) { return tlsIo(PixelUserHostTlsRecv, h, b, n, nb); }
static void tlsClose(int h) { hostRequest = {}; hostRequest.operation = PixelUserHostTlsClose; hostRequest.value0 = h; (void)pxu_host_call(&hostRequest); }
static int udpBind(uint16_t port) { hostRequest = {}; hostRequest.operation = PixelUserHostUdpBind; hostRequest.port = port; return pxu_host_call(&hostRequest) < 0 ? -1 : hostRequest.result; }
static int udpSend(int h, const void *b, unsigned n, const uint8_t ip[4], uint16_t port) { if (n > PIXEL_USER_HOST_IO_MAX) return -1; hostRequest = {}; hostRequest.operation = PixelUserHostUdpSendTo; hostRequest.value0 = h; hostRequest.length = n; hostRequest.port = port; memcpy(hostRequest.address, ip, 4); memcpy(hostRequest.payload, b, n); int r = pxu_host_call(&hostRequest); return r < 0 ? r : hostRequest.result; }
static int udpRecv(int h, void *b, unsigned cap, uint8_t ip[4], uint16_t *port, int nb) { if (cap > PIXEL_USER_HOST_IO_MAX) return -1; hostRequest = {}; hostRequest.operation = PixelUserHostUdpRecvFrom; hostRequest.value0 = h; hostRequest.length = cap; hostRequest.flags = nb ? 1u : 0u; int r = pxu_host_call(&hostRequest); if (r < 0) return r; if (hostRequest.result <= 0) return hostRequest.result; if (static_cast<unsigned>(hostRequest.result) > cap || hostRequest.length != static_cast<unsigned>(hostRequest.result)) return -1; memcpy(b, hostRequest.payload, hostRequest.length); if (ip) memcpy(ip, hostRequest.peer_address, 4); if (port) *port = hostRequest.peer_port; return hostRequest.result; }
static void udpClose(int h) { hostRequest = {}; hostRequest.operation = PixelUserHostUdpClose; hostRequest.value0 = h; (void)pxu_host_call(&hostRequest); }

static void logMessage(const char *level, const char *source, const char *message) { char line[128]; unsigned n=0; pxu_append(line,sizeof(line),&n,level); pxu_append(line,sizeof(line),&n," "); pxu_append(line,sizeof(line),&n,source); pxu_append(line,sizeof(line),&n,": "); pxu_append(line,sizeof(line),&n,message); (void)pxu_log(line,n); }
static uint32_t uptimeSec() { return static_cast<uint32_t>(pxu_clock_ms()/1000); }
static uint64_t uptimeMs() { return pxu_clock_ms(); }
static void *apiAlloc(size_t n) { return heapAlloc(n); }
static void apiFree(void *p) { heapFree(p); }
static bool randomBytes(void *out, unsigned n) { if (n > PIXEL_USER_HOST_IO_MAX) return false; hostRequest = {}; hostRequest.operation = PixelUserHostRandom; hostRequest.length=n; int r=pxu_host_call(&hostRequest); if (r<0) return false; memcpy(out,hostRequest.payload,n); return true; }
static bool hmac256(const void *key,unsigned kn,const void *data,unsigned n,uint8_t out[32]) { if(!kn||kn>PIXEL_USER_HOST_IO_MAX||n>PIXEL_USER_HOST_IO_MAX)return false; hostRequest={}; hostRequest.operation=PixelUserHostHmacSha256; hostRequest.length=n; if(kn<=sizeof(hostRequest.key)){hostRequest.value0=kn; memcpy(hostRequest.key,key,kn);}else{hostRequest.value0=0; hostRequest.aux_length=kn; memcpy(hostRequest.payload2,key,kn);} memcpy(hostRequest.payload,data,n); if(pxu_host_call(&hostRequest)<0)return false; memcpy(out,hostRequest.payload2,32); return true; }
static bool hkdf256(const void *ikm,unsigned in,const void *salt,unsigned sn,const void *info,unsigned fn,void *out,unsigned on) { if(in>PIXEL_USER_HOST_IO_MAX||sn>PIXEL_USER_HOST_IO_MAX||fn>sizeof(hostRequest.text)||on>sizeof(hostRequest.crypto_out))return false; hostRequest={}; hostRequest.operation=PixelUserHostHkdfSha256; hostRequest.length=in; hostRequest.aux_length=sn; hostRequest.value0=fn; hostRequest.value1=on; memcpy(hostRequest.payload,ikm,in); memcpy(hostRequest.payload2,salt,sn); memcpy(hostRequest.text,info,fn); if(pxu_host_call(&hostRequest)<0)return false; memcpy(out,hostRequest.payload,on); return true; }
static bool gcm(bool enc,const uint8_t key[32],const uint8_t *iv,unsigned ivn,const void *aad,unsigned an,const void *in,unsigned n,void *out,uint8_t tag[16]) { if(ivn>16||an>PIXEL_USER_HOST_IO_MAX||n>PIXEL_USER_HOST_IO_MAX)return false; hostRequest={}; hostRequest.operation=enc?PixelUserHostAesGcmEncrypt:PixelUserHostAesGcmDecrypt; hostRequest.length=n; hostRequest.aux_length=ivn; hostRequest.value0=an; memcpy(hostRequest.key,key,32); memcpy(hostRequest.iv,iv,ivn); memcpy(hostRequest.payload,in,n); memcpy(hostRequest.payload2,aad,an); memcpy(hostRequest.tag,tag,16); if(pxu_host_call(&hostRequest)<0)return false; memcpy(out,hostRequest.payload,n); memcpy(tag,hostRequest.tag,16); return true; }
static bool gcmEncrypt(const uint8_t k[32],const uint8_t *iv,unsigned ivn,const void *a,unsigned an,const void *p,unsigned n,void *c,uint8_t t[16]) { return gcm(true,k,iv,ivn,a,an,p,n,c,t); }
static bool gcmDecrypt(const uint8_t k[32],const uint8_t *iv,unsigned ivn,const void *a,unsigned an,const void *c,unsigned n,const uint8_t t[16],void *p) { uint8_t tag[16]; memcpy(tag,t,16); return gcm(false,k,iv,ivn,a,an,c,n,p,tag); }
static void *sha1New() { hostRequest={}; hostRequest.operation=PixelUserHostSha1Create; return pxu_host_call(&hostRequest)<0?nullptr:reinterpret_cast<void *>(static_cast<uintptr_t>(hostRequest.result)); }
static void sha1Update(void *ctx,const void *data,unsigned n) { if(n>PIXEL_USER_HOST_IO_MAX)return; hostRequest={}; hostRequest.operation=PixelUserHostSha1Update; hostRequest.value0=reinterpret_cast<uintptr_t>(ctx); hostRequest.length=n; memcpy(hostRequest.payload,data,n); (void)pxu_host_call(&hostRequest); }
static void sha1Digest(void *ctx,uint8_t out[20]) { hostRequest={}; hostRequest.operation=PixelUserHostSha1Digest; hostRequest.value0=reinterpret_cast<uintptr_t>(ctx); if(pxu_host_call(&hostRequest)>=0)memcpy(out,hostRequest.payload,20); }
static void sha1Free(void *ctx) { hostRequest={}; hostRequest.operation=PixelUserHostSha1Destroy; hostRequest.value0=reinterpret_cast<uintptr_t>(ctx); (void)pxu_host_call(&hostRequest); }
static void *aesCtrNew(const uint8_t *key,unsigned bits,const uint8_t iv[16]) { if(bits!=128&&bits!=256)return nullptr; hostRequest={}; hostRequest.operation=PixelUserHostAesCtrCreate; hostRequest.value0=bits; memcpy(hostRequest.key,key,bits/8); memcpy(hostRequest.iv,iv,16); return pxu_host_call(&hostRequest)<0?nullptr:reinterpret_cast<void *>(static_cast<uintptr_t>(hostRequest.result)); }
static bool aesCtr(void *ctx,const void *in,void *out,unsigned n) { if(n>PIXEL_USER_HOST_IO_MAX)return false; hostRequest={}; hostRequest.operation=PixelUserHostAesCtrCrypt; hostRequest.value0=reinterpret_cast<uintptr_t>(ctx); hostRequest.length=n; memcpy(hostRequest.payload,in,n); if(pxu_host_call(&hostRequest)<0)return false; memcpy(out,hostRequest.payload,n); return true; }
static void aesCtrFree(void *ctx) { hostRequest={}; hostRequest.operation=PixelUserHostAesCtrDestroy; hostRequest.value0=reinterpret_cast<uintptr_t>(ctx); (void)pxu_host_call(&hostRequest); }
static bool xKeygen(uint8_t priv[32],uint8_t pub[32]) { hostRequest={}; hostRequest.operation=PixelUserHostX25519Keygen; if(pxu_host_call(&hostRequest)<0)return false; memcpy(priv,hostRequest.payload,32); memcpy(pub,hostRequest.payload+32,32); return true; }
static bool xShared(const uint8_t priv[32],const uint8_t peer[32],uint8_t out[32]) { hostRequest={}; hostRequest.operation=PixelUserHostX25519Shared; hostRequest.length=64; memcpy(hostRequest.payload,priv,32); memcpy(hostRequest.payload+32,peer,32); if(pxu_host_call(&hostRequest)<0)return false; memcpy(out,hostRequest.payload,32); return true; }
static bool pKeygen(uint8_t priv[32],uint8_t pub[65]) { hostRequest={}; hostRequest.operation=PixelUserHostP256Keygen; if(pxu_host_call(&hostRequest)<0)return false; memcpy(priv,hostRequest.payload,32); memcpy(pub,hostRequest.payload+32,65); return true; }
static bool pShared(const uint8_t priv[32],const uint8_t peer[65],uint8_t out[32]) { hostRequest={}; hostRequest.operation=PixelUserHostP256Shared; hostRequest.length=97; memcpy(hostRequest.payload,priv,32); memcpy(hostRequest.payload+32,peer,65); if(pxu_host_call(&hostRequest)<0)return false; memcpy(out,hostRequest.payload,32); return true; }

static int vfsIo(bool write,const char *path,uint32_t offset,uint8_t *buf,unsigned n,bool trunc,bool append) {
    if(n>PIXEL_USER_VFS_MAX_CHUNK)return -1;
    PixelUserVfsIoReq req{}; req.offset=offset; req.length=n; req.flags=(trunc?1u:0u)|(append?2u:0u); req.buffer_va=reinterpret_cast<uintptr_t>(buf); pxu_strcopy(req.path,sizeof(req.path),path);
    return static_cast<int>(write?pxu_vfs_write(&req):pxu_vfs_read(&req));
}
static int vfsRead(const char *p,uint32_t o,uint8_t *b,unsigned n,bool *ok) { int r=vfsIo(false,p,o,b,n,false,false); if(ok)*ok=r>=0; return r; }
static int vfsWrite(const char *p,uint32_t o,const uint8_t *b,unsigned n,bool trunc,bool append) { return vfsIo(true,p,o,const_cast<uint8_t *>(b),n,trunc,append); }
static bool regCommand(PixelModuleHandle,const char *,const char *,PixelModCmdFn,void *) { return true; }
static bool regService(PixelModuleHandle,const char *,const char *,PixelModSvcStateFn,PixelModSvcCtrlFn,void *) { return true; }
static bool regHttp(PixelModuleHandle,const char *prefix,PixelModHttpFn fn,void *user) { httpCallback=fn; httpUser=user; return pxu_http_register(prefix,static_cast<uint32_t>(pxu_strlen(prefix)))==0; }
static bool regWidget(PixelModuleHandle,const char *,const char *,PixelModWidgetFn,void *) { return true; }
static int taskSpawnAdapter(PixelTaskFn f,void *a,unsigned n,const char *name) { return taskSpawn(f,a,n,name); }
static void sleepAdapter(unsigned ms) { fiberSleep(ms); }
static void yieldAdapter() { fiberYield(); }
static void *mutexCreate() { for(auto &m:mutexes)if(!m.used){m={true,false};return &m;}return nullptr; }
static void mutexLock(void *p) { auto *m=static_cast<UserMutex *>(p); if(!m)return; while(m->locked)fiberYield(); m->locked=true; }
static void mutexUnlock(void *p) { auto *m=static_cast<UserMutex *>(p); if(m)m->locked=false; }
static void mutexDestroy(void *p) { auto *m=static_cast<UserMutex *>(p); if(m)*m={}; }
static bool workWait(PixelWorkFn fn,void *arg,unsigned) { if(!fn)return false; fn(arg); return true; }

static PixelHostApi api;
static void initApi() {
    PixelHostApi a{}; a.abi_version=PIXEL_MODULE_ABI_VERSION; a.log=logMessage;
    a.uptime_sec=uptimeSec; a.uptime_ms=uptimeMs; a.alloc=apiAlloc; a.zalloc=[](size_t n)->void*{void*p=heapAlloc(n);if(p)memset(p,0,n);return p;}; a.free=apiFree;
    a.vfs_read=vfsRead; a.vfs_write=vfsWrite; a.net_is_up=netUp; a.dns_resolve=dnsResolve;
    a.tcp_connect=tcpConnect; a.tcp_listen=tcpListen; a.tcp_accept=tcpAccept; a.tcp_send=tcpSend; a.tcp_recv=tcpRecv; a.tcp_set_timeout=tcpTimeout; a.tcp_close=tcpClose;
    a.tls_connect=tlsConnect; a.tls_send=tlsSend; a.tls_recv=tlsRecv; a.tls_close=tlsClose;
    a.udp_bind=udpBind; a.udp_sendto=udpSend; a.udp_recvfrom=udpRecv; a.udp_close=udpClose;
    a.task_spawn=taskSpawnAdapter; a.msleep=sleepAdapter; a.yield=yieldAdapter; a.mutex_create=mutexCreate; a.mutex_lock=mutexLock; a.mutex_unlock=mutexUnlock; a.mutex_destroy=mutexDestroy;
    a.random_bytes=randomBytes; a.sha1_new=sha1New; a.sha1_update=sha1Update; a.sha1_clone_digest=sha1Digest; a.sha1_free=sha1Free;
    a.hmac_sha256=hmac256; a.hkdf_sha256=hkdf256; a.aes_gcm_encrypt=gcmEncrypt; a.aes_gcm_decrypt=gcmDecrypt;
    a.aes_ctr_new=aesCtrNew; a.aes_ctr_crypt=aesCtr; a.aes_ctr_free=aesCtrFree; a.x25519_keygen=xKeygen; a.x25519_shared=xShared; a.ecdh_p256_keygen=pKeygen; a.ecdh_p256_shared=pShared;
    a.register_command=regCommand; a.register_service=regService; a.register_http_route=regHttp; a.register_widget=regWidget; a.work_wait=workWait;
    api=a;
}
}

extern "C" int pixel_user_main(void) {
    initApi();
    if (tor_legacy_init(&api,moduleHandle,"/opt/modules/tor")!=0) return -1;
    for (;;) {
        memset(&httpRequest,0,sizeof(httpRequest));
        const int64_t poll_result = pxu_http_poll(&httpRequest);
        if (poll_result < 0 && poll_result != -11) return -2;
        if (poll_result==0 && httpCallback) {
            memset(httpOutput,0,sizeof(httpOutput)); unsigned n=PIXEL_USER_HTTP_MAX_RESP; const char *ctype="application/json";
            int status=httpCallback(httpUser,httpRequest.method,httpRequest.subpath,httpRequest.query,httpRequest.body,httpRequest.body_len,httpOutput,&n,&ctype);
            if(n>PIXEL_USER_HTTP_MAX_RESP)n=PIXEL_USER_HTTP_MAX_RESP;
            httpResponse={}; httpResponse.struct_size=sizeof(httpResponse); httpResponse.request_id=httpRequest.request_id; httpResponse.status_code=status; httpResponse.body_len=n; httpResponse.body_va=reinterpret_cast<uintptr_t>(httpOutput); pxu_strcopy(httpResponse.content_type,sizeof(httpResponse.content_type),ctype);
            (void)pxu_http_respond(&httpResponse);
        }
        const int next=nextReady();
        if(next>=0){currentFiber=next;pxu_fiber_switch(&mainContext,&fibers[next].context);currentFiber=-1;}
        else pxu_yield();
    }
}

/* Minimal freestanding C runtime used by tor.cpp. */
extern "C" void *memcpy(void *d,const void *s,size_t n){auto *a=static_cast<unsigned char*>(d);auto*b=static_cast<const unsigned char*>(s);for(size_t i=0;i<n;i++)a[i]=b[i];return d;}
extern "C" void *memmove(void *d,const void *s,size_t n){auto*a=static_cast<unsigned char*>(d);auto*b=static_cast<const unsigned char*>(s);if(a<b)for(size_t i=0;i<n;i++)a[i]=b[i];else for(size_t i=n;i;i--)a[i-1]=b[i-1];return d;}
extern "C" void *memset(void *d,int c,size_t n){auto*a=static_cast<unsigned char*>(d);for(size_t i=0;i<n;i++)a[i]=static_cast<unsigned char>(c);return d;}
extern "C" int memcmp(const void*a,const void*b,size_t n){auto*x=static_cast<const unsigned char*>(a);auto*y=static_cast<const unsigned char*>(b);for(size_t i=0;i<n;i++)if(x[i]!=y[i])return x[i]<y[i]?-1:1;return 0;}
extern "C" size_t strlen(const char*s){size_t n=0;while(s&&s[n])n++;return n;}
extern "C" int strcmp(const char*a,const char*b){while(*a&&*a==*b){a++;b++;}return (unsigned char)*a-(unsigned char)*b;}
extern "C" int strncmp(const char*a,const char*b,size_t n){while(n&&*a&&*a==*b){a++;b++;n--;}return n?(unsigned char)*a-(unsigned char)*b:0;}
extern "C" char *strncpy(char*d,const char*s,size_t n){size_t i=0;for(;i<n&&s[i];i++)d[i]=s[i];for(;i<n;i++)d[i]=0;return d;}
extern "C" char *strcpy(char*d,const char*s){size_t i=0;do{d[i]=s[i];}while(s[i++]);return d;}
extern "C" char *strchr(const char*s,int c){for(;*s;s++)if(*s==c)return const_cast<char*>(s);return c==0?const_cast<char*>(s):nullptr;}
extern "C" char *strstr(const char*h,const char*n){if(!*n)return const_cast<char*>(h);for(;*h;h++)if(*h==*n&&strncmp(h,n,strlen(n))==0)return const_cast<char*>(h);return nullptr;}
extern "C" int atoi(const char*s){int v=0,sign=1;if(*s=='-'){sign=-1;s++;}for(;*s>='0'&&*s<='9';s++)v=v*10+*s-'0';return v*sign;}
extern "C" unsigned long strtoul(const char*s,char**end,int base){while(*s==' '||*s=='\t'||*s=='\n')s++;if(!base){base=10;if(s[0]=='0'&&(s[1]=='x'||s[1]=='X')){base=16;s+=2;}else if(s[0]=='0')base=8;}unsigned long v=0;const char*p=s;for(;;p++){unsigned d;if(*p>='0'&&*p<='9')d=*p-'0';else if(*p>='a'&&*p<='f')d=*p-'a'+10;else if(*p>='A'&&*p<='F')d=*p-'A'+10;else break;if(d>=static_cast<unsigned>(base))break;v=v*static_cast<unsigned>(base)+d;}if(end)*end=const_cast<char*>(p==s?s:p);return v;}
extern "C" void *malloc(size_t n){return heapAlloc(n);}
extern "C" void free(void*p){heapFree(p);}
extern "C" void *calloc(size_t n,size_t s){if(s&&n>SIZE_MAX/s)return nullptr;size_t z=n*s;void*p=heapAlloc(z);if(p)memset(p,0,z);return p;}
extern "C" void *realloc(void*p,size_t n){if(!p)return heapAlloc(n);if(!n){heapFree(p);return nullptr;}auto*b=static_cast<HeapBlock*>(p)-1;if(b->size>=n)return p;void*q=heapAlloc(n);if(q){memcpy(q,p,b->size);heapFree(p);}return q;}
extern "C" int vsnprintf(char *out,size_t cap,const char *fmt,va_list ap){size_t n=0;auto put=[&](char c){if(cap&&n+1<cap)out[n]=c;n++;};while(*fmt){if(*fmt!='%'){put(*fmt++);continue;}fmt++;if(*fmt=='%'){put('%');fmt++;continue;}bool zero=false;if(*fmt=='0'){zero=true;fmt++;}unsigned width=0;while(*fmt>='0'&&*fmt<='9'){width=width*10+*fmt-'0';fmt++;}bool ll=false;if(*fmt=='l'){fmt++;if(*fmt=='l'){ll=true;fmt++;}}char spec=*fmt?*fmt++:0;char tmp[32];unsigned k=0;bool neg=false;uint64_t v=0;if(spec=='s'){const char*s=va_arg(ap,const char*);if(!s)s="(null)";while(*s)put(*s++);continue;}if(spec=='c'){put((char)va_arg(ap,int));continue;}if(spec=='d'||spec=='i'){int64_t x=ll?va_arg(ap,long long):va_arg(ap,int);if(x<0){neg=true;v=(uint64_t)(-x);}else v=(uint64_t)x;}else if(spec=='u')v=ll?va_arg(ap,unsigned long long):va_arg(ap,unsigned);else if(spec=='x'||spec=='X'){v=ll?va_arg(ap,unsigned long long):va_arg(ap,unsigned);do{unsigned d=v&15;tmp[k++]=(char)(d<10?'0'+d:(spec=='X'?'A':'a')+d-10);v>>=4;}while(v&&k<sizeof(tmp));}else{put('%');if(spec)put(spec);continue;}if(spec=='u'||spec=='d'||spec=='i'){do{tmp[k++]=(char)('0'+v%10);v/=10;}while(v&&k<sizeof(tmp));}unsigned total=k+(neg?1u:0u);while(total++<width)put(zero?'0':' ');if(neg)put('-');while(k)put(tmp[--k]);}if(cap)out[n<cap?n:cap-1]=0;return (int)n;}
extern "C" int snprintf(char*out,size_t cap,const char*fmt,...){va_list ap;va_start(ap,fmt);int n=vsnprintf(out,cap,fmt,ap);va_end(ap);return n;}
