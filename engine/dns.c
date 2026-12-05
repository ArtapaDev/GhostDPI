/*
 * GhostDPI engine - DNS over HTTPS.
 *
 * Many ISPs intercept or poison plain DNS queries on port 53, returning empty or
 * false answers for blocked names. The engine catches outgoing UDP queries on port 53 and
 * answers them through DNS-over-HTTPS (RFC 8484) over WinHTTP's encrypted, kept-alive
 * connections, so no blocked name stays unresolvable. If every server fails, the original
 * query goes out untouched: DNS never stops working because of the engine.
 *
 * Copyright (c) 2026 Artapa.
 */
#include <string.h>
#include "dns.h"          /* brings in windows.h, which winhttp.h needs first */
#include <winhttp.h>

#define MAX_SERVERS 3

typedef struct {
    const char *name;
    size_t count;
    const wchar_t *hosts[MAX_SERVERS];
    const wchar_t *paths[MAX_SERVERS];
} doh_profile;

/* Addressed by IP with verified IP TLS certificates: reaching them needs no DNS lookup.
 * The first profile is the default. */
static const doh_profile PROFILES[] = {
    { "cloudflare",         2, { L"1.1.1.1",       L"1.0.0.1",         NULL },
                               { L"/dns-query",    L"/dns-query",      NULL } },
    { "standard",           3, { L"1.1.1.1",       L"8.8.8.8",         L"9.9.9.9" },
                               { L"/dns-query",    L"/dns-query",      L"/dns-query" } },
    { "adblock",            2, { L"94.140.14.14",  L"94.140.15.15",    NULL },
                               { L"/dns-query",    L"/dns-query",      NULL } },
    { "google",             2, { L"8.8.8.8",       L"8.8.4.4",         NULL },
                               { L"/dns-query",    L"/dns-query",      NULL } },
    { "quad9",              2, { L"9.9.9.9",       L"149.112.112.112", NULL },
                               { L"/dns-query",    L"/dns-query",      NULL } },
    { "cloudflare-sec",     2, { L"1.1.1.2",       L"1.0.0.2",         NULL },
                               { L"/dns-query",    L"/dns-query",      NULL } },
    { "adguard-unfiltered", 2, { L"94.140.14.140", L"94.140.14.141",   NULL },
                               { L"/dns-query",    L"/dns-query",      NULL } },
    { "dnssb",              2, { L"45.11.45.11",   L"185.222.222.222", NULL },
                               { L"/dns-query",    L"/dns-query",      NULL } },
};
#define PROFILE_COUNT (sizeof PROFILES / sizeof PROFILES[0])

/* Queries wait on the network, so a few threads are plenty; cache hits, local names and
 * duplicate concurrent queries avoid the worker pool altogether. */
#ifndef DNS_THREADS_MAX
#define DNS_THREADS_MAX 8
#endif

#define DNS_UDP_MIN         512
#define DNS_UDP_MAX         1400
#define DNS_CACHE_SLOTS     256
#define DNS_CACHE_MAX_TTL_S 60
#define INFLIGHT_SLOTS      16

typedef struct {
    HINTERNET session;
    HINTERNET connect[MAX_SERVERS];
    volatile LONG refs;
} doh_pool;

typedef struct {
    char name[256];
    UINT16 qtype, qclass;
    UINT8 qflags;
    UINT16 rlen;
    ULONGLONG expires_ms;
    UINT8 resp[DNS_UDP_MAX];
} dns_cache_entry;

typedef struct {
    char name[256];
    UINT16 qtype, qclass;
    UINT8 qflags;
    int done, ok, waiters;
    DWORD err;
    size_t alen;
    UINT8 answer[4096];
} doh_inflight;

static const doh_profile *g_profile = &PROFILES[0];
static SRWLOCK g_http_lock = SRWLOCK_INIT;
static doh_pool *g_http;
static volatile LONG g_preferred;   /* index of the server that answered last */
static PTP_POOL g_pool;
static TP_CALLBACK_ENVIRON g_env;
static int g_env_init;
static volatile LONG g_stopping;
static volatile LONG g_inflight;
static HANDLE g_idle;

/* Separate 1-byte flags keep unused cache/inflight .bss pages uncommitted until filled. */
static SRWLOCK g_cache_lock = SRWLOCK_INIT;
static UINT8 g_cache_used[DNS_CACHE_SLOTS];
static dns_cache_entry g_cache[DNS_CACHE_SLOTS];

static SRWLOCK g_coalesce_lock = SRWLOCK_INIT;
static CONDITION_VARIABLE g_coalesce_cv = CONDITION_VARIABLE_INIT;
static UINT8 g_inflight_used[INFLIGHT_SLOTS];
static doh_inflight g_inflight_tbl[INFLIGHT_SLOTS];
static volatile LONG g_doh_calls;

static SRWLOCK g_err_lock = SRWLOCK_INIT;
static LONG g_doh_fails;
static ULONGLONG g_doh_log_ms;
static LONG g_dns_send_fails;
static ULONGLONG g_dns_send_log_ms;

typedef struct {
    HANDLE handle;
    WINDIVERT_ADDRESS addr;
    UINT len;
    UINT8 pkt[1];
} dns_job;

static const doh_profile *find_profile(const char *name)
{
    size_t i;
    if (!name || !name[0])
        return &PROFILES[0];
    if (_stricmp(name, "adguard") == 0)
        name = "adblock";
    for (i = 0; i < PROFILE_COUNT; i++)
        if (_stricmp(PROFILES[i].name, name) == 0)
            return &PROFILES[i];
    return NULL;
}

int dns_profile_valid(const char *name)
{
    return find_profile(name) != NULL;
}

const char *dns_active_profile(void)
{
    return g_profile ? g_profile->name : PROFILES[0].name;
}

static void dns_release(void)
{
    if (InterlockedDecrement(&g_inflight) == 0 && g_idle)
        SetEvent(g_idle);
}

static doh_pool *doh_pool_create(const doh_profile *prof)
{
    DWORD http2 = WINHTTP_PROTOCOL_FLAG_HTTP2;
#ifdef WINHTTP_OPTION_HTTP2_KEEPALIVE
    DWORD keepalive_ms = 30000;
#endif
#ifdef WINHTTP_OPTION_FAILED_CONNECTION_RETRIES
    WINHTTP_FAILED_CONNECTION_RETRIES retries;
#endif
    doh_pool *p;
    size_t i;

    p = (doh_pool *)calloc(1, sizeof *p);
    if (!p)
        return NULL;
    p->refs = 1;
    p->session = WinHttpOpen(L"GhostDPI", WINHTTP_ACCESS_TYPE_NO_PROXY,
                             WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!p->session) {
        free(p);
        return NULL;
    }
    WinHttpSetTimeouts(p->session, 1500, 1500, 1500, 1500);
    WinHttpSetOption(p->session, WINHTTP_OPTION_ENABLE_HTTP_PROTOCOL, &http2, sizeof http2);
#ifdef WINHTTP_OPTION_HTTP2_KEEPALIVE
    /* Keep idle HTTP/2 tunnels alive across ISP CGNAT timeouts (best-effort on older Windows). */
    WinHttpSetOption(p->session, WINHTTP_OPTION_HTTP2_KEEPALIVE, &keepalive_ms, sizeof keepalive_ms);
#endif
#ifdef WINHTTP_OPTION_FAILED_CONNECTION_RETRIES
    retries.dwMaxRetries = 2;
    retries.dwAllowedRetryConditions =
        WINHTTP_CONNECTION_RETRY_CONDITION_STALE_CONNECTION |
        WINHTTP_CONNECTION_RETRY_CONDITION_SSL_HANDSHAKE |
        WINHTTP_CONNECTION_RETRY_CONDITION_408;
    WinHttpSetOption(p->session, WINHTTP_OPTION_FAILED_CONNECTION_RETRIES, &retries, sizeof retries);
#endif
    for (i = 0; i < prof->count; i++)
        p->connect[i] = WinHttpConnect(p->session, prof->hosts[i], INTERNET_DEFAULT_HTTPS_PORT, 0);
    return p;
}

static doh_pool *doh_pool_acquire(void)
{
    doh_pool *p;
    AcquireSRWLockShared(&g_http_lock);
    p = g_http;
    if (p)
        InterlockedIncrement(&p->refs);
    ReleaseSRWLockShared(&g_http_lock);
    return p;
}

static void doh_pool_release(doh_pool *p)
{
    size_t i;
    if (!p)
        return;
    if (InterlockedDecrement(&p->refs) == 0) {
        for (i = 0; i < MAX_SERVERS; i++)
            if (p->connect[i])
                WinHttpCloseHandle(p->connect[i]);
        if (p->session)
            WinHttpCloseHandle(p->session);
        free(p);
    }
}

void dns_cache_clear(void)
{
    AcquireSRWLockExclusive(&g_cache_lock);
    memset(g_cache_used, 0, sizeof g_cache_used);
    ReleaseSRWLockExclusive(&g_cache_lock);
}

LONG dns_doh_call_count(void)
{
    return InterlockedCompareExchange(&g_doh_calls, 0, 0);
}

void dns_reset_connections(void)
{
    doh_pool *np, *old;

    dns_cache_clear();
    if (g_stopping || !g_profile)
        return;
    np = doh_pool_create(g_profile);
    if (!np)
        return;
    AcquireSRWLockExclusive(&g_http_lock);
    old = g_http;
    g_http = np;
    ReleaseSRWLockExclusive(&g_http_lock);
    InterlockedExchange(&g_preferred, 0);
    doh_pool_release(old);
}

int dns_init(void)
{
    const doh_profile *prof = find_profile(g_opts.dns_profile);
    doh_pool *p;

    g_profile = prof ? prof : &PROFILES[0];
    g_preferred = 0;
    g_stopping = 0;
    g_inflight = 1;
    InterlockedExchange(&g_doh_calls, 0);
    g_doh_fails = 0;
    g_doh_log_ms = 0;
    g_dns_send_fails = 0;
    g_dns_send_log_ms = 0;
    dns_cache_clear();
    AcquireSRWLockExclusive(&g_coalesce_lock);
    memset(g_inflight_used, 0, sizeof g_inflight_used);
    ReleaseSRWLockExclusive(&g_coalesce_lock);

    g_idle = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!g_idle)
        return 0;

    p = doh_pool_create(g_profile);
    if (!p) {
        CloseHandle(g_idle);
        g_idle = NULL;
        g_inflight = 0;
        return 0;
    }
    AcquireSRWLockExclusive(&g_http_lock);
    g_http = p;
    ReleaseSRWLockExclusive(&g_http_lock);

    InitializeThreadpoolEnvironment(&g_env);
    g_env_init = 1;
    g_pool = CreateThreadpool(NULL);
    if (g_pool) {
        SetThreadpoolThreadMaximum(g_pool, DNS_THREADS_MAX);
        SetThreadpoolThreadMinimum(g_pool, 1);
        SetThreadpoolCallbackPool(&g_env, g_pool);
    }
    return 1;
}

int dns_submit(PTP_SIMPLE_CALLBACK fn, void *ctx)
{
#ifdef GHOST_SHARED_POOL                /* comparison builds only: the shared Windows pool */
    return TrySubmitThreadpoolCallback(fn, ctx, NULL) ? 1 : 0;
#else
    return TrySubmitThreadpoolCallback(fn, ctx, g_pool ? &g_env : NULL) ? 1 : 0;
#endif
}

void dns_shutdown(void)
{
    doh_pool *old;

    InterlockedExchange(&g_stopping, 1);
    AcquireSRWLockExclusive(&g_coalesce_lock);
    WakeAllConditionVariable(&g_coalesce_cv);
    ReleaseSRWLockExclusive(&g_coalesce_lock);
    if (g_idle) {
        dns_release();
        if (WaitForSingleObject(g_idle, 8000) != WAIT_OBJECT_0)
            return;
        CloseHandle(g_idle);
        g_idle = NULL;
    }
    if (g_pool) {
        CloseThreadpool(g_pool);
        g_pool = NULL;
    }
    if (g_env_init) {
        DestroyThreadpoolEnvironment(&g_env);
        g_env_init = 0;
    }
    dns_cache_clear();
    AcquireSRWLockExclusive(&g_http_lock);
    old = g_http;
    g_http = NULL;
    ReleaseSRWLockExclusive(&g_http_lock);
    doh_pool_release(old);
}

static int is_retryable_winhttp_err(DWORD err)
{
    return err == ERROR_WINHTTP_CONNECTION_ERROR ||
           err == ERROR_WINHTTP_INVALID_SERVER_RESPONSE ||
           err == ERROR_WINHTTP_CANNOT_CONNECT ||
           err == ERROR_WINHTTP_SECURE_FAILURE;
}

static int doh_query_one(doh_pool *pool, size_t s, const UINT8 *query, size_t qlen,
                         UINT8 *resp, size_t cap, size_t *rlen, DWORD *last_err)
{
    static const wchar_t headers[] =
        L"Content-Type: application/dns-message\r\nAccept: application/dns-message\r\n";
    int attempt;

    if (!pool || s >= g_profile->count || !pool->connect[s])
        return 0;

    for (attempt = 0; attempt < 2 && !g_stopping; attempt++) {
        HINTERNET req;
        DWORD status = 0, size = sizeof status, got = 0, err = 0;
        size_t total = 0;
        int ok = 0;

        req = WinHttpOpenRequest(pool->connect[s], L"POST", g_profile->paths[s], NULL,
                                 WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                                 WINHTTP_FLAG_SECURE);
        if (!req) {
            err = GetLastError();
            if (last_err) *last_err = err;
            return 0;
        }
        if (WinHttpSendRequest(req, headers, (DWORD)-1L, (LPVOID)query, (DWORD)qlen, (DWORD)qlen, 0) &&
            WinHttpReceiveResponse(req, NULL) &&
            WinHttpQueryHeaders(req, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                WINHTTP_HEADER_NAME_BY_INDEX, &status, &size, WINHTTP_NO_HEADER_INDEX) &&
            status == 200) {
            BOOL read_ok = TRUE;
            for (;;) {
                if (total >= cap) {
                    UINT8 extra = 0;
                    DWORD more = 0;
                    if (!WinHttpReadData(req, &extra, 1, &more) || more > 0)
                        read_ok = FALSE;
                    break;
                }
                got = 0;
                if (!WinHttpReadData(req, resp + total, (DWORD)(cap - total), &got)) {
                    read_ok = FALSE;
                    err = GetLastError();
                    break;
                }
                if (got == 0)
                    break;
                total += got;
            }
            ok = read_ok && total >= 12;
        } else {
            err = GetLastError();
        }
        WinHttpCloseHandle(req);
        if (ok) {
            *rlen = total;
            return 1;
        }
        if (last_err && err)
            *last_err = err;
        if (!is_retryable_winhttp_err(err))
            break;
    }
    *rlen = 0;
    return 0;
}

static int doh_query_ex(const UINT8 *query, size_t qlen, UINT8 *resp, size_t cap,
                        size_t *rlen, DWORD *last_err)
{
    LONG first = g_preferred;
    size_t count = g_profile ? g_profile->count : 0;
    doh_pool *pool = doh_pool_acquire();
    size_t k;
    int ok = 0;

    if (last_err) *last_err = 0;
    if (!pool)
        return 0;
    for (k = 0; k < count; k++) {
        size_t s = ((size_t)first + k) % count;
        if (g_stopping)
            break;
        if (doh_query_one(pool, s, query, qlen, resp, cap, rlen, last_err)) {
            if ((LONG)s != first) InterlockedExchange(&g_preferred, (LONG)s);
            ok = 1;
            break;
        }
    }
    doh_pool_release(pool);
    return ok;
}

int doh_query(const UINT8 *query, size_t qlen, UINT8 *resp, size_t cap, size_t *rlen)
{
    return doh_query_ex(query, qlen, resp, cap, rlen, NULL);
}

int dns_question_name(const UINT8 *m, size_t len, char *name, size_t cap)
{
    size_t i = 12, o = 0;

    if (len < 17 || cap < 2) return 0;
    if ((m[2] & 0xF8) != 0) return 0;          /* QR=0 and OPCODE=0: a standard query */
    if (m[4] != 0 || m[5] != 1) return 0;      /* exactly one question */

    while (i < len && m[i] != 0) {
        size_t l = m[i++], k;
        if (l > 63 || i + l > len) return 0;   /* also rejects compression pointers */
        if (o != 0) { if (o + 1 >= cap) return 0; name[o++] = '.'; }
        for (k = 0; k < l; k++) {
            char c = (char)m[i + k];
            if (o + 1 >= cap) return 0;
            name[o++] = (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c;
        }
        i += l;
    }
    if (i + 5 > len) return 0;                 /* root label + type + class */
    name[o] = 0;
    return 1;
}

static int ends_with(const char *s, const char *suffix)
{
    size_t a = strlen(s), b = strlen(suffix);
    return a >= b && strcmp(s + a - b, suffix) == 0;
}

int dns_name_is_public(const char *name)
{
    static const char *const local_suffixes[] = {
        ".local", ".lan", ".home", ".home.arpa", ".internal", ".localdomain", ".localhost",
        ".corp", ".intranet", ".private", ".in-addr.arpa", ".ip6.arpa", ".ts.net",
        ".tailscale.net", ".test", ".invalid",
    };
    size_t i;

    if (name[0] == 0 || strchr(name, '.') == NULL)
        return 0;                              /* single-label names belong to the LAN */
    for (i = 0; i < sizeof local_suffixes / sizeof local_suffixes[0]; i++)
        if (ends_with(name, local_suffixes[i]) || strcmp(name, local_suffixes[i] + 1) == 0)
            return 0;
    return 1;
}

UINT dns_build_reply(UINT8 *out, UINT cap, const UINT8 *pkt, UINT len,
                     const UINT8 *answer, UINT alen)
{
    PWINDIVERT_IPHDR ip = NULL;
    PWINDIVERT_IPV6HDR ip6 = NULL;
    PWINDIVERT_UDPHDR udp = NULL;
    PVOID data = NULL;
    UINT dlen = 0, hdr, total;

    if (!WinDivertHelperParsePacket(pkt, len, &ip, &ip6, NULL, NULL, NULL, NULL, &udp,
                                    &data, &dlen, NULL, NULL) || !udp || !data)
        return 0;
    hdr = (UINT)((const UINT8 *)data - pkt);
    total = hdr + alen;
    if (total > cap)
        return 0;
    memcpy(out, pkt, hdr);
    memcpy(out + hdr, answer, alen);

    if (ip) {
        PWINDIVERT_IPHDR r = (PWINDIVERT_IPHDR)out;
        UINT32 t = r->SrcAddr; r->SrcAddr = r->DstAddr; r->DstAddr = t;
        r->Length = bswap16((UINT16)total);
        r->FragOff0 = 0;
        r->TTL = 64;
    } else {
        PWINDIVERT_IPV6HDR r = (PWINDIVERT_IPV6HDR)out;
        UINT32 t[4];
        memcpy(t, r->SrcAddr, sizeof t);
        memcpy(r->SrcAddr, r->DstAddr, sizeof t);
        memcpy(r->DstAddr, t, sizeof t);
        r->Length = bswap16((UINT16)(total - sizeof(WINDIVERT_IPV6HDR)));
        r->HopLimit = 64;
    }
    {
        PWINDIVERT_UDPHDR u = (PWINDIVERT_UDPHDR)(out + ((const UINT8 *)udp - pkt));
        UINT16 p = u->SrcPort; u->SrcPort = u->DstPort; u->DstPort = p;
        u->Length = bswap16((UINT16)(sizeof(WINDIVERT_UDPHDR) + alen));
    }
    return total;
}

/* Resolvers that must keep answering for themselves (Tailscale's MagicDNS). */
static int is_vpn_resolver(const UINT8 *pkt, UINT len)
{
    PWINDIVERT_IPHDR ip = NULL;
    PWINDIVERT_IPV6HDR ip6 = NULL;
    static const UINT8 ts6[16] = { 0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x53 };

    if (!WinDivertHelperParsePacket(pkt, len, &ip, &ip6, NULL, NULL, NULL, NULL, NULL,
                                    NULL, NULL, NULL, NULL))
        return 0;
    if (ip) return ip->DstAddr == 0x64646464u;                 /* 100.100.100.100 */
    if (ip6) return memcmp(ip6->DstAddr, ts6, sizeof ts6) == 0; /* fd7a:115c:a1e0::53 */
    return 0;
}

static int skip_dns_name(const UINT8 *m, size_t len, size_t pos, size_t *out_pos)
{
    int steps = 0;
    while (pos < len && steps++ < 128) {
        UINT8 c = m[pos];
        if (c == 0) {
            *out_pos = pos + 1;
            return 1;
        }
        if ((c & 0xC0) == 0xC0) {
            if (pos + 2 > len) return 0;
            *out_pos = pos + 2;
            return 1;
        }
        if ((c & 0xC0) != 0)
            return 0;
        pos += 1 + (size_t)c;
    }
    return 0;
}

static UINT16 rd16_be(const UINT8 *p) { return (UINT16)(((UINT16)p[0] << 8) | p[1]); }
static UINT32 rd32_be(const UINT8 *p)
{
    return ((UINT32)p[0] << 24) | ((UINT32)p[1] << 16) | ((UINT32)p[2] << 8) | p[3];
}

/* Extracts EDNS0 UDP payload size and DNSSEC DO bit from a query's Additional section. */
static void dns_query_edns(const UINT8 *m, size_t len, UINT *udp_limit, UINT8 *do_bit)
{
    UINT16 qd, an, ns, ar, k;
    size_t pos = 12;

    *udp_limit = DNS_UDP_MIN;
    *do_bit = 0;
    if (len < 12)
        return;
    qd = rd16_be(m + 4);
    an = rd16_be(m + 6);
    ns = rd16_be(m + 8);
    ar = rd16_be(m + 10);
    if (ar == 0)
        return;
    for (k = 0; k < qd; k++) {
        if (!skip_dns_name(m, len, pos, &pos) || pos + 4 > len)
            return;
        pos += 4;
    }
    for (k = 0; k < (UINT16)(an + ns); k++) {
        UINT16 rdlen;
        if (!skip_dns_name(m, len, pos, &pos) || pos + 10 > len)
            return;
        rdlen = rd16_be(m + pos + 8);
        if (pos + 10 + rdlen > len)
            return;
        pos += 10 + rdlen;
    }
    for (k = 0; k < ar; k++) {
        UINT16 rtype, rclass, rdlen;
        if (!skip_dns_name(m, len, pos, &pos) || pos + 10 > len)
            return;
        rtype = rd16_be(m + pos);
        rclass = rd16_be(m + pos + 2);
        rdlen = rd16_be(m + pos + 8);
        if (pos + 10 + rdlen > len)
            return;
        if (rtype == 41) {                     /* EDNS0 OPT pseudo-RR */
            UINT sz = rclass;
            if (sz < DNS_UDP_MIN) sz = DNS_UDP_MIN;
            if (sz > DNS_UDP_MAX) sz = DNS_UDP_MAX;
            *udp_limit = sz;
            *do_bit = (m[pos + 6] & 0x80) ? 1 : 0;
            return;
        }
        pos += 10 + rdlen;
    }
}

UINT dns_query_udp_limit(const UINT8 *msg, size_t len)
{
    UINT limit;
    UINT8 do_bit;
    dns_query_edns(msg, len, &limit, &do_bit);
    return limit;
}

size_t dns_build_truncated(UINT8 *out, size_t cap, const UINT8 *query, size_t qlen)
{
    size_t pos = 12, tlen;
    if (qlen < 17 || (query[2] & 0xF8) != 0 || query[4] != 0 || query[5] != 1)
        return 0;
    if (!skip_dns_name(query, qlen, pos, &pos) || pos + 4 > qlen)
        return 0;
    tlen = pos + 4;
    if (tlen > cap)
        return 0;
    memcpy(out, query, tlen);
    out[2] = (UINT8)(0x82 | (query[2] & 0x01)); /* QR=1, TC=1, preserve RD */
    out[3] = 0x80;                              /* RA=1, NOERROR */
    out[4] = 0; out[5] = 1;                     /* QDCOUNT=1 */
    out[6] = 0; out[7] = 0;                     /* ANCOUNT=0 */
    out[8] = 0; out[9] = 0;                     /* NSCOUNT=0 */
    out[10] = 0; out[11] = 0;                   /* ARCOUNT=0 */
    return tlen;
}

UINT32 dns_answer_min_ttl(const UINT8 *m, size_t len)
{
    UINT16 qd, an, ns, k;
    UINT8 rcode;
    size_t pos = 12;
    UINT32 min_ttl = 0x7FFFFFFFu;
    int found = 0;

    if (len < 12)
        return 0;
    if ((m[2] & 0x80) == 0 || (m[2] & 0x02) != 0)
        return 0;                              /* must be a non-truncated response */
    rcode = (UINT8)(m[3] & 0x0F);
    if (rcode != 0 && rcode != 3)              /* only cache NOERROR and NXDOMAIN */
        return 0;
    qd = rd16_be(m + 4);
    an = rd16_be(m + 6);
    ns = rd16_be(m + 8);
    if (qd != 1 || (an == 0 && ns == 0))
        return 0;

    if (!skip_dns_name(m, len, pos, &pos) || pos + 4 > len)
        return 0;
    pos += 4;

    for (k = 0; k < (UINT16)(an + ns); k++) {
        UINT16 rtype, rdlen;
        UINT32 ttl;
        if (!skip_dns_name(m, len, pos, &pos) || pos + 10 > len)
            return 0;
        rtype = rd16_be(m + pos);
        ttl = rd32_be(m + pos + 4) & 0x7FFFFFFFu;
        rdlen = rd16_be(m + pos + 8);
        if (pos + 10 + rdlen > len)
            return 0;
        if (rtype != 41) {
            if (ttl < min_ttl) min_ttl = ttl;
            found = 1;
        }
        pos += 10 + rdlen;
    }
    return found ? min_ttl : 0;
}

static int dns_query_key(const UINT8 *q, size_t qlen, char *name, size_t cap,
                         UINT16 *qtype, UINT16 *qclass, UINT8 *qflags, size_t *qname_end)
{
    size_t pos = 12;
    UINT limit;
    UINT8 do_bit;

    if (qlen < 17 || (q[2] & 0x01) == 0)       /* only cache standard recursive queries (RD=1) */
        return 0;
    if (!dns_question_name(q, qlen, name, cap))
        return 0;
    if (!skip_dns_name(q, qlen, pos, &pos) || pos + 4 > qlen)
        return 0;
    *qname_end = pos;
    *qtype = rd16_be(q + pos);
    *qclass = rd16_be(q + pos + 2);
    dns_query_edns(q, qlen, &limit, &do_bit);
    *qflags = (UINT8)((do_bit ? 1 : 0) | ((q[3] & 0x10) ? 2 : 0)); /* DO + CD */
    return 1;
}

static UINT dns_cache_slot(const char *name, UINT16 qtype, UINT16 qclass, UINT8 qflags)
{
    UINT32 h = 2166136261u;
    const unsigned char *p = (const unsigned char *)name;
    while (*p) {
        h ^= *p++;
        h *= 16777619u;
    }
    h ^= (((UINT32)qtype << 16) | qclass) ^ ((UINT32)qflags << 24);
    h *= 16777619u;
    return h % DNS_CACHE_SLOTS;
}

int dns_cache_lookup(const UINT8 *query, size_t qlen, UINT8 *out, size_t cap, size_t *olen)
{
    char name[256];
    UINT16 qtype, qclass;
    UINT8 qflags;
    size_t qname_end, rlen = 0;
    UINT slot;
    ULONGLONG now;
    int hit = 0;

    if (!dns_query_key(query, qlen, name, sizeof name, &qtype, &qclass, &qflags, &qname_end))
        return 0;
    slot = dns_cache_slot(name, qtype, qclass, qflags);
    now = GetTickCount64();

    AcquireSRWLockShared(&g_cache_lock);
    if (g_cache_used[slot] && now < g_cache[slot].expires_ms &&
        g_cache[slot].qtype == qtype && g_cache[slot].qclass == qclass &&
        g_cache[slot].qflags == qflags && strcmp(g_cache[slot].name, name) == 0 &&
        g_cache[slot].rlen <= cap) {
        rlen = g_cache[slot].rlen;
        memcpy(out, g_cache[slot].resp, rlen);
        hit = 1;
    }
    ReleaseSRWLockShared(&g_cache_lock);

    if (!hit)
        return 0;
    out[0] = query[0];
    out[1] = query[1];
    if (qname_end <= rlen && out[qname_end - 1] == 0)
        memcpy(out + 12, query + 12, qname_end - 12); /* preserve caller QNAME case */
    *olen = rlen;
    return 1;
}

void dns_cache_store(const UINT8 *query, size_t qlen, const UINT8 *answer, size_t alen)
{
    char name[256];
    UINT16 qtype, qclass;
    UINT8 qflags;
    size_t qname_end;
    UINT32 ttl;
    UINT slot;

    if (alen < 12 || alen > DNS_UDP_MAX)
        return;
    ttl = dns_answer_min_ttl(answer, alen);
    if (ttl == 0)
        return;
    if (ttl > DNS_CACHE_MAX_TTL_S)
        ttl = DNS_CACHE_MAX_TTL_S;
    if (!dns_query_key(query, qlen, name, sizeof name, &qtype, &qclass, &qflags, &qname_end))
        return;
    slot = dns_cache_slot(name, qtype, qclass, qflags);

    AcquireSRWLockExclusive(&g_cache_lock);
    g_cache_used[slot] = 1;
    strcpy_s(g_cache[slot].name, sizeof g_cache[slot].name, name);
    g_cache[slot].qtype = qtype;
    g_cache[slot].qclass = qclass;
    g_cache[slot].qflags = qflags;
    g_cache[slot].rlen = (UINT16)alen;
    g_cache[slot].expires_ms = GetTickCount64() + (ULONGLONG)ttl * 1000u;
    memcpy(g_cache[slot].resp, answer, alen);
    ReleaseSRWLockExclusive(&g_cache_lock);
}

int dns_resolve_query(const UINT8 *orig_q, size_t qlen, UINT8 *answer, size_t cap,
                      size_t *alen, int *from_cache, DWORD *last_err)
{
    char name[256];
    UINT16 qtype, qclass;
    UINT8 qflags, zero_q[1500];
    size_t qname_end;
    int i, slot = -1, leader = 0, ok = 0;
    DWORD err = 0;

    if (from_cache) *from_cache = 0;
    if (last_err) *last_err = 0;
    if (qlen < 12 || qlen > sizeof zero_q)
        return 0;

    if (dns_cache_lookup(orig_q, qlen, answer, cap, alen)) {
        if (from_cache) *from_cache = 1;
        return 1;
    }

    if (dns_query_key(orig_q, qlen, name, sizeof name, &qtype, &qclass, &qflags, &qname_end)) {
        AcquireSRWLockExclusive(&g_coalesce_lock);
        if (dns_cache_lookup(orig_q, qlen, answer, cap, alen)) {
            ReleaseSRWLockExclusive(&g_coalesce_lock);
            if (from_cache) *from_cache = 1;
            return 1;
        }
        for (i = 0; i < INFLIGHT_SLOTS; i++) {
            if (g_inflight_used[i] && !g_inflight_tbl[i].done &&
                g_inflight_tbl[i].qtype == qtype && g_inflight_tbl[i].qclass == qclass &&
                g_inflight_tbl[i].qflags == qflags && strcmp(g_inflight_tbl[i].name, name) == 0) {
                slot = i;
                g_inflight_tbl[i].waiters++;
                break;
            }
        }
        if (slot >= 0) {
            /* Another worker is already querying this exact name: wait for its result. */
            doh_inflight *e = &g_inflight_tbl[slot];
            while (!e->done && !g_stopping)
                SleepConditionVariableSRW(&g_coalesce_cv, &g_coalesce_lock, 2000, 0);
            if (e->done && e->ok && e->alen >= 12 && e->alen <= cap) {
                memcpy(answer, e->answer, e->alen);
                answer[0] = orig_q[0];
                answer[1] = orig_q[1];
                if (qname_end <= e->alen && answer[qname_end - 1] == 0)
                    memcpy(answer + 12, orig_q + 12, qname_end - 12);
                *alen = e->alen;
                ok = 1;
                if (from_cache) *from_cache = 1;
            } else {
                err = e->err;
            }
            if (--e->waiters == 0)
                g_inflight_used[slot] = 0;
            ReleaseSRWLockExclusive(&g_coalesce_lock);
            if (last_err) *last_err = err;
            return ok;
        }
        for (i = 0; i < INFLIGHT_SLOTS; i++) {
            if (!g_inflight_used[i]) {
                doh_inflight *e = &g_inflight_tbl[i];
                g_inflight_used[i] = 1;
                strcpy_s(e->name, sizeof e->name, name);
                e->qtype = qtype;
                e->qclass = qclass;
                e->qflags = qflags;
                e->done = 0;
                e->ok = 0;
                e->waiters = 1;
                e->err = 0;
                e->alen = 0;
                slot = i;
                leader = 1;
                break;
            }
        }
        ReleaseSRWLockExclusive(&g_coalesce_lock);
    }

    memcpy(zero_q, orig_q, qlen);
    zero_q[0] = zero_q[1] = 0;                 /* RFC 8484: id 0 keeps answers cacheable */
    InterlockedIncrement(&g_doh_calls);
    ok = doh_query_ex(zero_q, qlen, answer, cap, alen, &err);
    if (ok && !g_stopping) {
        answer[0] = orig_q[0];
        answer[1] = orig_q[1];
        dns_cache_store(orig_q, qlen, answer, *alen);
    }

    if (leader) {
        doh_inflight *e = &g_inflight_tbl[slot];
        AcquireSRWLockExclusive(&g_coalesce_lock);
        e->err = err;
        if (ok && *alen >= 12 && *alen <= sizeof e->answer) {
            e->ok = 1;
            e->alen = *alen;
            memcpy(e->answer, answer, *alen);
        } else {
            e->ok = 0;
            e->alen = 0;
        }
        e->done = 1;
        if (--e->waiters == 0)
            g_inflight_used[slot] = 0;
        WakeAllConditionVariable(&g_coalesce_cv);
        ReleaseSRWLockExclusive(&g_coalesce_lock);
    }
    if (last_err) *last_err = err;
    return ok;
}

static void dns_note_doh_fail(DWORD err)
{
    ULONGLONG now = GetTickCount64();
    LONG count = 0;

    AcquireSRWLockExclusive(&g_err_lock);
    g_doh_fails++;
    if (g_doh_log_ms == 0 || now - g_doh_log_ms >= 60000) {
        count = g_doh_fails;
        g_doh_fails = 0;
        g_doh_log_ms = now;
    }
    ReleaseSRWLockExclusive(&g_err_lock);
    if (count > 0 && !g_stopping)
        log_event("warning: DNS-over-HTTPS fell back (%ld failure(s); last error %lu)\n", count, err);
}

static void dns_send_checked(HANDLE h, const UINT8 *pkt, UINT len, const WINDIVERT_ADDRESS *addr)
{
    if (g_stopping)
        return;
    if (!WinDivertSend(h, pkt, len, NULL, addr) && !g_stopping) {
        DWORD err = GetLastError();
        ULONGLONG now = GetTickCount64();
        LONG count = 0;
        AcquireSRWLockExclusive(&g_err_lock);
        g_dns_send_fails++;
        if (g_dns_send_log_ms == 0 || now - g_dns_send_log_ms >= 60000) {
            count = g_dns_send_fails;
            g_dns_send_fails = 0;
            g_dns_send_log_ms = now;
        }
        ReleaseSRWLockExclusive(&g_err_lock);
        if (count > 0)
            log_event("warning: DNS packet send failed (%ld time(s); last error %lu)\n", count, err);
    }
}

static void reinject(dns_job *j)
{
    dns_send_checked(j->handle, j->pkt, j->len, &j->addr);
}

static void dns_send_reply_packet(HANDLE h, const UINT8 *pkt, UINT len,
                                  const WINDIVERT_ADDRESS *addr, const UINT8 *orig_q, UINT qlen,
                                  UINT8 *answer, size_t alen)
{
    UINT8 out[1600];
    UINT udp_max = dns_query_udp_limit(orig_q, qlen), olen;
    WINDIVERT_ADDRESS a;

    if (alen > udp_max) {
        alen = dns_build_truncated(answer, DNS_UDP_MAX, orig_q, qlen);
        if (alen == 0) {
            dns_send_checked(h, pkt, len, addr);
            return;
        }
    }
    olen = dns_build_reply(out, sizeof out, pkt, len, answer, (UINT)alen);
    if (olen == 0) {
        dns_send_checked(h, pkt, len, addr);
        return;
    }
    a = *addr;
    a.Outbound = 0;
    a.Impostor = 1;
    WinDivertHelperCalcChecksums(out, olen, &a, 0);
    dns_send_checked(h, out, olen, &a);
}

static void CALLBACK dns_worker(PTP_CALLBACK_INSTANCE inst, PVOID ctx)
{
    dns_job *j = (dns_job *)ctx;
    UINT8 answer[4096];
    PVOID data = NULL;
    UINT dlen = 0;
    size_t alen = 0;
    char name[256];
    DWORD last_err = 0;
    int cached = 0;

    (void)inst;
    if (g_stopping)
        goto done;
    if (!WinDivertHelperParsePacket(j->pkt, j->len, NULL, NULL, NULL, NULL, NULL, NULL, NULL,
                                    &data, &dlen, NULL, NULL) || !data || dlen < 12 ||
        !dns_question_name((const UINT8 *)data, dlen, name, sizeof name)) {
        reinject(j);
        goto done;
    }

    if (!dns_resolve_query((const UINT8 *)data, dlen, answer, sizeof answer, &alen, &cached, &last_err)) {
        dns_note_doh_fail(last_err);
        if (g_opts.verbose && !g_stopping)
            log_msg("dns: %s -> fallback to the original resolver\n", name);
        reinject(j);
        goto done;
    }
    if (g_stopping)
        goto done;

    dns_send_reply_packet(j->handle, j->pkt, j->len, &j->addr, (const UINT8 *)data, dlen, answer, alen);
    if (g_opts.verbose && !g_stopping)
        log_msg("dns: %s answered %s\n", name, cached ? "from cache" : "over HTTPS");

done:
    free(j);
    dns_release();
}

void dns_handle_packet(HANDLE h, const UINT8 *pkt, UINT len, const WINDIVERT_ADDRESS *addr)
{
    PVOID data = NULL;
    UINT dlen = 0;
    char name[256];
    UINT8 answer[DNS_UDP_MAX];
    size_t alen = 0;
    dns_job *j;

    if (g_stopping)
        return;

    /* Fast path on the receive thread: local names and cache hits need zero malloc or workers. */
    if (!WinDivertHelperParsePacket(pkt, len, NULL, NULL, NULL, NULL, NULL, NULL, NULL,
                                    &data, &dlen, NULL, NULL) || !data || dlen < 12 ||
        dlen > 1500 || is_vpn_resolver(pkt, len) ||
        !dns_question_name((const UINT8 *)data, dlen, name, sizeof name) ||
        !dns_name_is_public(name)) {
        dns_send_checked(h, pkt, len, addr);
        return;
    }
    if (dns_cache_lookup((const UINT8 *)data, dlen, answer, sizeof answer, &alen)) {
        dns_send_reply_packet(h, pkt, len, addr, (const UINT8 *)data, dlen, answer, alen);
        if (g_opts.verbose && !g_stopping)
            log_msg("dns: %s answered from cache\n", name);
        return;
    }

    j = (dns_job *)malloc(sizeof(dns_job) + len);
    if (!j) {
        dns_send_checked(h, pkt, len, addr);
        return;
    }
    j->handle = h;
    j->addr = *addr;
    j->len = len;
    memcpy(j->pkt, pkt, len);
    InterlockedIncrement(&g_inflight);
    if (!dns_submit(dns_worker, j)) {
        reinject(j);
        free(j);
        dns_release();
    }
}
