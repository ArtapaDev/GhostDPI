/*
 * GhostDPI engine - packet loop and desynchronisation.
 *
 * Only the start of a connection is ever touched: a TLS ClientHello on port 443, or an HTTP
 * request line on port 80. It is sent in two parts, in a chosen order, optionally after decoy
 * requests the server will discard (a broken checksum, an old sequence number or a TTL too
 * short to reach it). Filters that read the server name from one packet then see nothing to
 * block.
 *
 * Browsers' ClientHellos outgrew one TCP segment (post-quantum key shares) and Chromium
 * shuffles their extensions, so the server name often sits in the second segment. When the
 * name matters (split inside the name, site lists), the filter also lets in the rest of a
 * ClientHello: the engine keeps the first segment back while site lists wait for the name, and
 * cuts the name in two in whichever segment carries it. Decoys that a TTL keeps from the server
 * learn its distance from the TTL of its SYN-ACK. Everything else stays in the kernel.
 *
 * Copyright (c) 2026 Artapa.
 */
#include <stdio.h>
#include <stddef.h>
#include <string.h>
#include "common.h"
#include "tls.h"
#include "dns.h"
#include "hostlist.h"

static HANDLE g_main = INVALID_HANDLE_VALUE;
static HANDLE g_quic = INVALID_HANDLE_VALUE;
static volatile LONG g_stop;
hostlist g_exclude;
hostlist g_include;
hostlist g_trace;

static UINT8 g_fake_tls[600];
static UINT g_fake_tls_len;
static const char g_fake_http[] =
    "GET / HTTP/1.1\r\nHost: www.w3.org\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\n\r\n";

static char g_filter[2048];

static int lists_active(void)
{
    return hostlist_count(&g_exclude) > 0 || hostlist_count(&g_include) > 0;
}

/* Whether the site lists let the engine change a connection to `name` (NULL: not known). */
static int lists_allow(const char *name, size_t len)
{
    if (name && hostlist_count(&g_exclude) > 0 && hostlist_match(&g_exclude, name, len))
        return 0;
    if (hostlist_count(&g_include) > 0 && (!name || !hostlist_match(&g_include, name, len)))
        return 0;
    return 1;
}

/* The diagnostic trace (1.5.3) follows only the names on its list (a list it cannot read: none);
 * with no list named, every name. */
int trace_wants(const char *name, size_t len)
{
    return g_opts.trace_file && name && len && (!g_opts.trace_hosts || hostlist_match(&g_trace, name, len));
}

const char *engine_quic_filter(void)
{
    /* RFC 9000: QUIC v1/v2 Initial packets use Long Header (first byte >= 0xC0) and >= 1200 B. */
    return "outbound and !loopback and udp.DstPort == 443 and "
           "udp.PayloadLength >= 1200 and udp.Payload[0] >= 192";
}

static void filter_add(char *buf, size_t cap, const char *clause, const char **sep)
{
    strcat_s(buf, cap, *sep);
    strcat_s(buf, cap, clause);
    *sep = " or ";
}

const char *engine_filter(void)
{
    char out[1536] = "";
    const char *sep = "";
    int need_name = g_opts.tls && (g_opts.split_sni || lists_active());
    int trace = g_opts.trace_file != NULL && g_opts.tls;
    int need_hops = ((g_opts.tls || g_opts.http) && g_opts.fake_ttl > 0) || trace;

    if (g_opts.tls)
        filter_add(out, sizeof out, "(tcp.DstPort == 443 and tcp.PayloadLength > 5 and "
                   "tcp.Payload[0] == 22 and tcp.Payload[5] == 1)", &sep);
    if (need_name)                             /* the rest of a ClientHello: short, no record start */
        filter_add(out, sizeof out, "(tcp.DstPort == 443 and !tcp.Syn and tcp.PayloadLength > 0 and "
                   "tcp.PayloadLength < 1200 and (tcp.Payload[0] < 20 or tcp.Payload[0] > 23 or "
                   "tcp.Payload[1] != 3))", &sep);
    if (g_opts.http)
        filter_add(out, sizeof out, "(tcp.DstPort == 80 and tcp.PayloadLength > 4 and "
                   "(tcp.Payload32[0] == 0x47455420 or tcp.Payload32[0] == 0x504F5354 or "
                   "tcp.Payload32[0] == 0x48454144 or tcp.Payload32[0] == 0x50555420))", &sep);
    if (g_opts.dns)
        filter_add(out, sizeof out, "(udp.DstPort == 53 and udp.PayloadLength > 12)", &sep);

    sep = "";
    strcpy_s(g_filter, sizeof g_filter, "!loopback and (");
    if (out[0]) {
        filter_add(g_filter, sizeof g_filter, "(outbound and (", &sep);
        strcat_s(g_filter, sizeof g_filter, out);
        strcat_s(g_filter, sizeof g_filter, "))");
    }
    if (need_hops)                             /* the server's SYN-ACK tells how far it is */
        filter_add(g_filter, sizeof g_filter, !g_opts.http ? "(inbound and tcp.Syn and tcp.Ack and tcp.SrcPort == 443)" :
                   !g_opts.tls ? "(inbound and tcp.Syn and tcp.Ack and tcp.SrcPort == 80)" :
                   "(inbound and tcp.Syn and tcp.Ack and (tcp.SrcPort == 443 or tcp.SrcPort == 80))", &sep);
    if (trace)                                 /* the trace: how a traced connection goes on */
        filter_add(g_filter, sizeof g_filter, "(inbound and tcp.SrcPort == 443 and (tcp.Rst or "
                   "(tcp.PayloadLength == 7 and tcp.Payload[0] == 21) or (tcp.PayloadLength > 5 and "
                   "tcp.Payload[0] == 22 and tcp.Payload[5] == 2)))", &sep);
    if (!sep[0])
        strcat_s(g_filter, sizeof g_filter, "false");      /* nothing to capture: the engine waits */
    strcat_s(g_filter, sizeof g_filter, ")");
    return g_filter;
}

/* ---- what the engine remembers about connections ---- */

typedef struct {
    UINT32 addr[4];                            /* the server's address (IPv4 in addr[0]) */
    UINT16 lport, rport;                       /* our port and the server's, network order */
} flow_key;

static void flow_key_of(PWINDIVERT_IPHDR ip, PWINDIVERT_IPV6HDR ip6, PWINDIVERT_TCPHDR tcp,
                        int outbound, flow_key *k)
{
    memset(k, 0, sizeof *k);
    if (ip)
        k->addr[0] = outbound ? ip->DstAddr : ip->SrcAddr;
    else
        memcpy(k->addr, outbound ? ip6->DstAddr : ip6->SrcAddr, sizeof k->addr);
    k->lport = outbound ? tcp->SrcPort : tcp->DstPort;
    k->rport = outbound ? tcp->DstPort : tcp->SrcPort;
}

static UINT flow_slot(const flow_key *k, UINT slots)
{
    UINT32 h = k->addr[0] ^ k->addr[1] ^ k->addr[2] ^ k->addr[3] ^ ((UINT32)k->lport << 16 | k->rport);
    h ^= h >> 16; h *= 0x45d9f3bu; h ^= h >> 16;
    return h % slots;
}

#define HOP_SLOTS 256
static struct { flow_key k; int hops; int ttl; int used; } g_hops[HOP_SLOTS];

/* Routers between us and a server, from the TTL its SYN-ACK arrived with: servers start at 64,
 * 128 or 255. */
static void hops_learn(const flow_key *k, UINT8 ttl)
{
    UINT s = flow_slot(k, HOP_SLOTS);
    g_hops[s].k = *k;
    g_hops[s].hops = (ttl <= 64 ? 64 : ttl <= 128 ? 128 : 255) - ttl;
    g_hops[s].ttl = ttl;
    g_hops[s].used = 1;
}

static int hops_find(const flow_key *k)
{
    UINT s = flow_slot(k, HOP_SLOTS);
    return g_hops[s].used && memcmp(&g_hops[s].k, k, sizeof *k) == 0 ? g_hops[s].hops : -1;
}

static int synack_ttl(const flow_key *k)
{
    UINT s = flow_slot(k, HOP_SLOTS);
    return g_hops[s].used && memcmp(&g_hops[s].k, k, sizeof *k) == 0 ? g_hops[s].ttl : -1;
}

/* ---- the diagnostic trace (1.5.3): traced connections, so their reset, alert or ServerHello
 * can be named ---- */

#define TRACE_SLOTS 256
static struct { flow_key k; char name[96]; ULONGLONG since; int used; } g_traced[TRACE_SLOTS];

static void flow_text(const flow_key *k, char *out, size_t cap)
{
    const UINT8 *b = (const UINT8 *)k->addr;
    if ((k->addr[1] | k->addr[2] | k->addr[3]) == 0)
        snprintf(out, cap, "%u.%u.%u.%u:%u", b[0], b[1], b[2], b[3], bswap16(k->rport));
    else
        snprintf(out, cap, "[%x:%x:%x:%x:%x:%x:%x:%x]:%u", b[0] << 8 | b[1], b[2] << 8 | b[3],
                 b[4] << 8 | b[5], b[6] << 8 | b[7], b[8] << 8 | b[9], b[10] << 8 | b[11],
                 b[12] << 8 | b[13], b[14] << 8 | b[15], bswap16(k->rport));
}

static void trace_flow(const flow_key *k, const char *name, size_t len)
{
    UINT s = flow_slot(k, TRACE_SLOTS);
    size_t n = len < sizeof g_traced[s].name ? len : sizeof g_traced[s].name - 1;
    g_traced[s].k = *k;
    memcpy(g_traced[s].name, name, n);
    g_traced[s].name[n] = 0;
    g_traced[s].since = GetTickCount64();
    g_traced[s].used = 1;
}

/* How a traced connection goes on: a reset (its TTL against the SYN-ACK's tells a middlebox from
 * the server), a plain-text TLS alert, or the ServerHello. */
static void trace_inbound(const flow_key *k, PWINDIVERT_TCPHDR tcp, const UINT8 *p, UINT plen, UINT8 ttl)
{
    UINT s = flow_slot(k, TRACE_SLOTS);
    char where[64];
    ULONGLONG ms;

    if (!g_traced[s].used || memcmp(&g_traced[s].k, k, sizeof *k) != 0 || tcp->Syn)
        return;
    flow_text(k, where, sizeof where);
    ms = GetTickCount64() - g_traced[s].since;
    if (tcp->Rst)
        trace_msg("reset    %s from %s, TTL %u (its SYN-ACK came with TTL %d), %llu ms after the hello\n",
                  g_traced[s].name, where, ttl, synack_ttl(k), ms);
    else if (p && plen == 7 && p[0] == 21)
        trace_msg("alert    %s from %s: level %u, description %u, TTL %u, %llu ms after the hello\n",
                  g_traced[s].name, where, p[5], p[6], ttl, ms);
    else if (p && plen > 5 && p[0] == 22 && p[5] == 2)
        trace_msg("answered %s from %s (ServerHello), TTL %u, %llu ms after the hello\n",
                  g_traced[s].name, where, ttl, ms);
}

/* What the engine did with a traced ClientHello or HTTP request. */
static void trace_hello(const flow_key *k, const char *name, size_t name_len, UINT dlen, int ttl,
                        UINT pos, int later, const char *note)
{
    char where[64], decoy[80], cut[48];
    UINT decoys = 0;

    trace_flow(k, name, name_len);
    flow_text(k, where, sizeof where);
    if (note) {
        trace_msg("hello    %.*s -> %s, %u B: %s\n", (int)name_len, name, where, dlen, note);
        return;
    }
    if (ttl >= 0)
        decoys = (UINT)g_opts.fake_repeat * ((g_opts.fake_badsum ? 1u : 0u) + (g_opts.fake_badseq ? 1u : 0u) +
                 (!g_opts.fake_badsum && !g_opts.fake_badseq && ttl > 0 ? 1u : 0u));
    if (decoys == 0)
        snprintf(decoy, sizeof decoy, "%s", ttl < 0 ? "no decoy (server too close)" : "no decoy");
    else if (ttl > 0)
        snprintf(decoy, sizeof decoy, "%u decoy(s), TTL %d%s%s", decoys, ttl,
                 g_opts.fake_badsum ? ", bad checksum" : "", g_opts.fake_badseq ? ", old sequence" : "");
    else
        snprintf(decoy, sizeof decoy, "%u decoy(s), the request's TTL%s%s", decoys,
                 g_opts.fake_badsum ? ", bad checksum" : "", g_opts.fake_badseq ? ", old sequence" : "");
    if (pos == 0 || pos >= dlen)
        snprintf(cut, sizeof cut, "%s", "not split");
    else
        snprintf(cut, sizeof cut, "cut after byte %u%s", pos, g_opts.reverse ? ", second part first" : "");
    trace_msg("hello    %.*s -> %s, %u B%s, SYN-ACK TTL %d (%d hops), %s, %s\n", (int)name_len, name, where,
              dlen, later ? " (name in a later segment)" : "", synack_ttl(k), hops_find(k), decoy, cut);
}

/* A ClientHello whose name lies beyond its first segment. */
#define PENDING_SLOTS 16
#define PENDING_MS    250
typedef struct {
    int used;
    flow_key k;
    UINT32 next_seq;                           /* where its next segment starts */
    UINT have, total;                          /* bytes seen so far, size of the whole record */
    ULONGLONG since;
    UINT held_len;                             /* first segment kept back for the site lists */
    WINDIVERT_ADDRESS held_addr;
    UINT8 held[1600];
    UINT8 hello[4096];
} pending_hello;
static pending_hello g_pending[PENDING_SLOTS];

/* Copies the IP/TCP headers of `pkt` in front of `payload` and fixes lengths, sequence and
 * TTL. Checksums are left to the caller. Returns the new length, or 0 if it does not fit. */
UINT build_segment(UINT8 *out, UINT cap, const UINT8 *pkt, UINT hdr_len, UINT tcp_off,
                   const UINT8 *payload, UINT plen, UINT32 seq_off, int ttl, int badseq)
{
    UINT total = hdr_len + plen;
    PWINDIVERT_TCPHDR tcp;

    if (total > cap || tcp_off + sizeof(WINDIVERT_TCPHDR) > hdr_len)
        return 0;
    memcpy(out, pkt, hdr_len);
    memcpy(out + hdr_len, payload, plen);

    if ((out[0] >> 4) == 4) {
        PWINDIVERT_IPHDR ip = (PWINDIVERT_IPHDR)out;
        ip->Length = bswap16((UINT16)total);
        if (ttl > 0) ip->TTL = (UINT8)ttl;
    } else {
        PWINDIVERT_IPV6HDR ip6 = (PWINDIVERT_IPV6HDR)out;
        ip6->Length = bswap16((UINT16)(total - sizeof(WINDIVERT_IPV6HDR)));
        if (ttl > 0) ip6->HopLimit = (UINT8)ttl;
    }
    tcp = (PWINDIVERT_TCPHDR)(out + tcp_off);
    tcp->SeqNum = bswap32(bswap32(tcp->SeqNum) + seq_off);
    if (badseq) {
        tcp->SeqNum = bswap32(bswap32(tcp->SeqNum) - 10000);
        tcp->AckNum = bswap32(bswap32(tcp->AckNum) - 66000);
    }
    return total;
}

/* Turns a valid TCP checksum into an invalid one. Subtracting 1 is not enough: in ones'-complement
 * arithmetic 0x0000 and 0xFFFF are the same number, so a checksum of 0x0000 would stay valid and
 * the server would accept the decoy. Flipping fixed bits never lands on an equivalent value. */
void break_checksum(PWINDIVERT_TCPHDR tcp)
{
    tcp->Checksum = (UINT16)(tcp->Checksum ^ 0x5555);
}

/* The TTL decoys get: the configured one, but short of the server when its distance is known.
 * A margin of a quarter of the distance (at least one router) covers a route out that is a
 * little shorter than the route back. 0 keeps the original TTL; -1 means: send no decoy. */
int decoy_ttl(int configured, int hops)
{
    int margin, limit;

    if (configured <= 0 || hops < 0)
        return configured;
    margin = hops / 4 > 1 ? hops / 4 : 1;
    limit = hops - margin;
    if (limit < 1)
        return -1;
    return configured < limit ? configured : limit;
}

static void send_segment(emit_fn emit, const UINT8 *pkt, UINT hdr_len, UINT tcp_off,
                         const WINDIVERT_ADDRESS *addr, const UINT8 *payload, UINT plen,
                         UINT32 seq_off, int ttl, int badsum, int badseq)
{
    static UINT8 buf[WINDIVERT_MTU_MAX];       /* the packet loop runs on one thread */
    WINDIVERT_ADDRESS a = *addr;
    UINT len = build_segment(buf, sizeof buf, pkt, hdr_len, tcp_off, payload, plen, seq_off, ttl, badseq);

    if (len == 0)
        return;
    WinDivertHelperCalcChecksums(buf, len, &a, 0);
    if (badsum)
        break_checksum((PWINDIVERT_TCPHDR)(buf + tcp_off));
    emit(buf, len, &a);
}

/* Sends the payload of `pkt` cut at `pos`, in the configured order (whole when `pos` is not
 * inside it). */
static void send_split(emit_fn emit, const UINT8 *pkt, UINT len, const WINDIVERT_ADDRESS *addr,
                       UINT hdr, UINT tcp_off, const UINT8 *payload, UINT dlen, UINT pos)
{
    if (pos == 0 || pos >= dlen) {
        emit(pkt, len, addr);
        return;
    }
    if (g_opts.reverse) {
        send_segment(emit, pkt, hdr, tcp_off, addr, payload + pos, dlen - pos, pos, 0, 0, 0);
        send_segment(emit, pkt, hdr, tcp_off, addr, payload, pos, 0, 0, 0, 0);
    } else {
        send_segment(emit, pkt, hdr, tcp_off, addr, payload, pos, 0, 0, 0, 0);
        send_segment(emit, pkt, hdr, tcp_off, addr, payload + pos, dlen - pos, pos, 0, 0, 0);
    }
}

/* Sends the start of a request (a ClientHello or an HTTP request line) changed for the filter:
 * decoys, then the real data in two parts. `name` is the server name when a later segment gave
 * it, else NULL (it is read from this packet). The site lists may leave the request alone. */
static void desync(const UINT8 *pkt, UINT len, const WINDIVERT_ADDRESS *addr, const flow_key *k,
                   const char *name, size_t name_len, emit_fn emit)
{
    PWINDIVERT_TCPHDR tcp = NULL;
    PVOID data = NULL;
    UINT dlen = 0, hdr, tcp_off, pos, r;
    const UINT8 *payload, *fake;
    UINT fake_len;
    size_t sni_off = 0, sni_len = 0, host_off = 0;
    int is_tls, has_sni = 0, ttl, later = name != NULL;

    if (!WinDivertHelperParsePacket(pkt, len, NULL, NULL, NULL, NULL, NULL, &tcp, NULL,
                                    &data, &dlen, NULL, NULL) || !tcp || !data || dlen < 2) {
        emit(pkt, len, addr);
        return;
    }
    payload = (const UINT8 *)data;
    hdr = (UINT)(payload - pkt);
    tcp_off = (UINT)((const UINT8 *)tcp - pkt);
    is_tls = bswap16(tcp->DstPort) == 443;

    if (is_tls)
        has_sni = tls_find_sni(payload, dlen, &sni_off, &sni_len);
    if (!name && has_sni) {
        name = (const char *)(payload + sni_off);
        name_len = sni_len;
    } else if (!name && !is_tls && http_find_host(payload, dlen, &host_off, &name_len)) {
        name = (const char *)(payload + host_off);
    }
    if (lists_active() && !lists_allow(name, name_len)) {
        if (g_opts.verbose && name)
            log_msg("skip: %.*s\n", (int)name_len, name);
        emit(pkt, len, addr);
        if (trace_wants(name, name_len))
            trace_hello(k, name, name_len, dlen, 0, 0, later, "left alone (site list)");
        return;
    }
    if (g_opts.verbose && name)
        log_msg("desync: %.*s (%s)\n", (int)name_len, name, is_tls ? "tls" : "http");

    fake = is_tls ? g_fake_tls : (const UINT8 *)g_fake_http;
    fake_len = is_tls ? g_fake_tls_len : (UINT)(sizeof g_fake_http - 1);

    /* 1. Decoys: reach the filter, never the server. */
    ttl = decoy_ttl(g_opts.fake_ttl, hops_find(k));
    for (r = 0; ttl >= 0 && r < (UINT)g_opts.fake_repeat; r++) {
        if (g_opts.fake_badsum)
            send_segment(emit, pkt, hdr, tcp_off, addr, fake, fake_len, 0, ttl, 1, 0);
        if (g_opts.fake_badseq)
            send_segment(emit, pkt, hdr, tcp_off, addr, fake, fake_len, 0, ttl, 0, 1);
        if (!g_opts.fake_badsum && !g_opts.fake_badseq && ttl > 0)
            send_segment(emit, pkt, hdr, tcp_off, addr, fake, fake_len, 0, ttl, 0, 0);
    }

    /* 2. The real request, in two parts: inside the name when it is here and asked for. */
    pos = (UINT)g_opts.split_pos;
    if (g_opts.split_sni && has_sni)
        pos = (UINT)(sni_off + (sni_len > 1 ? sni_len / 2 : 0));
    send_split(emit, pkt, len, addr, hdr, tcp_off, payload, dlen, pos);
    if (trace_wants(name, name_len))           /* after sending: the trace never delays a packet */
        trace_hello(k, name, name_len, dlen, ttl, pos, later, NULL);
}

/* ---- ClientHellos longer than one segment ---- */

static pending_hello *pending_find(const flow_key *k)
{
    UINT i;
    for (i = 0; i < PENDING_SLOTS; i++)
        if (g_pending[i].used && memcmp(&g_pending[i].k, k, sizeof *k) == 0)
            return &g_pending[i];
    return NULL;
}

/* Stops waiting: a first segment still kept back goes out as if no name had been found. */
static void pending_drop(pending_hello *p, emit_fn emit)
{
    p->used = 0;
    if (p->held_len) {
        UINT len = p->held_len;
        p->held_len = 0;
        desync(p->held, len, &p->held_addr, &p->k, NULL, 0, emit);
    }
}

static void pending_expire(emit_fn emit)
{
    ULONGLONG now = GetTickCount64();
    UINT i;
    for (i = 0; i < PENDING_SLOTS; i++)
        if (g_pending[i].used && now - g_pending[i].since >= PENDING_MS)
            pending_drop(&g_pending[i], emit);
}

static pending_hello *pending_new(const flow_key *k, emit_fn emit)
{
    pending_hello *p = NULL;
    UINT i;

    for (i = 0; i < PENDING_SLOTS && !p; i++)
        if (!g_pending[i].used)
            p = &g_pending[i];
    if (!p) {                                  /* all busy: give up on the oldest */
        p = &g_pending[0];
        for (i = 1; i < PENDING_SLOTS; i++)
            if (g_pending[i].since < p->since)
                p = &g_pending[i];
        pending_drop(p, emit);
    }
    memset(p, 0, offsetof(pending_hello, held));
    p->used = 1;
    p->k = *k;
    p->since = GetTickCount64();
    return p;
}

/* The first segment of a ClientHello that goes on and does not hold the name yet: remember it so
 * the name can be found later. Returns 1 when the segment is kept back for the site lists. */
static int hello_wait(const UINT8 *pkt, UINT len, const WINDIVERT_ADDRESS *addr, const flow_key *k,
                      PWINDIVERT_TCPHDR tcp, const UINT8 *payload, UINT dlen, emit_fn emit)
{
    UINT total = 5 + ((UINT)payload[3] << 8 | payload[4]);
    size_t off, n;
    pending_hello *p;

    if (!(g_opts.split_sni || lists_active()) || dlen >= total || dlen > sizeof p->hello ||
        tls_find_sni(payload, dlen, &off, &n))
        return 0;
    p = pending_new(k, emit);
    p->total = total;
    p->have = dlen;
    p->next_seq = bswap32(tcp->SeqNum) + dlen;
    memcpy(p->hello, payload, dlen);
    if (!lists_active() || len > sizeof p->held)
        return 0;
    memcpy(p->held, pkt, len);
    p->held_len = len;
    p->held_addr = *addr;
    return 1;
}

/* A later segment of a ClientHello being followed: once the name shows up, the first segment
 * goes out (or stays untouched if the lists say so) and the name is cut in two if it is here. */
static void hello_rest(const UINT8 *pkt, UINT len, const WINDIVERT_ADDRESS *addr, const flow_key *k,
                       PWINDIVERT_TCPHDR tcp, const UINT8 *payload, UINT dlen, emit_fn emit)
{
    pending_hello *p = pending_find(k);
    UINT32 seq = bswap32(tcp->SeqNum);
    UINT start, stored;
    size_t off, n;
    const char *name;

    if (!p || dlen == 0 || seq != p->next_seq) {
        if (p && dlen && (INT32)(seq - p->next_seq) > 0)
            pending_drop(p, emit);             /* a segment went by unseen: stop waiting */
        emit(pkt, len, addr);
        return;
    }
    start = p->have;
    stored = start < sizeof p->hello ? start : (UINT)sizeof p->hello;
    if (stored < sizeof p->hello) {
        UINT room = (UINT)sizeof p->hello - stored;
        memcpy(p->hello + stored, payload, dlen < room ? dlen : room);
        stored += dlen < room ? dlen : room;
    }
    p->have += dlen;
    p->next_seq += dlen;

    if (!tls_find_sni(p->hello, stored, &off, &n)) {
        if (p->have >= p->total)
            pending_drop(p, emit);             /* the whole hello came, with no name in it */
        emit(pkt, len, addr);
        return;
    }
    name = (const char *)(p->hello + off);
    p->used = 0;
    if (p->held_len) {
        UINT held_len = p->held_len;
        p->held_len = 0;
        if (!lists_allow(name, n)) {
            if (g_opts.verbose)
                log_msg("skip: %.*s\n", (int)n, name);
            emit(p->held, held_len, &p->held_addr);
            emit(pkt, len, addr);
            if (trace_wants(name, n))
                trace_hello(k, name, n, p->total, 0, 0, 1, "left alone (site list), name in a later segment");
            return;
        }
        desync(p->held, held_len, &p->held_addr, k, name, n, emit);
    } else {
        if (g_opts.verbose)
            log_msg("desync: %.*s (tls, name in a later segment)\n", (int)n, name);
        if (trace_wants(name, n))
            trace_hello(k, name, n, p->total, 0, 0, 1,
                        "name in a later segment, the first segment went out changed before it was known");
    }
    if (g_opts.split_sni && off >= start && off + n <= start + dlen)
        send_split(emit, pkt, len, addr, (UINT)(payload - pkt), (UINT)((const UINT8 *)tcp - pkt),
                   payload, dlen, (UINT)(off - start + (n > 1 ? n / 2 : 0)));
    else
        emit(pkt, len, addr);                  /* the name is elsewhere, or already cut in two */
}

void engine_handle_tcp(const UINT8 *pkt, UINT len, const WINDIVERT_ADDRESS *addr, emit_fn emit)
{
    PWINDIVERT_IPHDR ip = NULL;
    PWINDIVERT_IPV6HDR ip6 = NULL;
    PWINDIVERT_TCPHDR tcp = NULL;
    PVOID data = NULL;
    UINT dlen = 0;
    const UINT8 *payload;
    pending_hello *old;
    flow_key k;

    pending_expire(emit);
    if (!WinDivertHelperParsePacket(pkt, len, &ip, &ip6, NULL, NULL, NULL, &tcp, NULL,
                                    &data, &dlen, NULL, NULL) || !tcp || (!ip && !ip6)) {
        emit(pkt, len, addr);
        return;
    }
    flow_key_of(ip, ip6, tcp, addr->Outbound, &k);
    if (!addr->Outbound) {                     /* a SYN-ACK: how far the server is */
        UINT8 ttl = ip ? ip->TTL : ip6->HopLimit;
        if (tcp->Syn && tcp->Ack)
            hops_learn(&k, ttl);
        emit(pkt, len, addr);
        if (g_opts.trace_file)
            trace_inbound(&k, tcp, (const UINT8 *)data, data ? dlen : 0, ttl);
        return;
    }
    payload = (const UINT8 *)data;
    if (bswap16(tcp->DstPort) == 443) {
        if (!payload || dlen <= 5 || payload[0] != 22 || payload[5] != 1) {
            hello_rest(pkt, len, addr, &k, tcp, payload, payload ? dlen : 0, emit);
            return;
        }
        old = pending_find(&k);
        if (old)
            pending_drop(old, emit);           /* the hello again: decide now, without waiting */
        else if (hello_wait(pkt, len, addr, &k, tcp, payload, dlen, emit))
            return;
    }
    desync(pkt, len, addr, &k, NULL, 0, emit);
}

static void emit_send(const UINT8 *pkt, UINT len, const WINDIVERT_ADDRESS *addr)
{
    WinDivertSend(g_main, pkt, len, NULL, addr);
}

static const char *open_error(DWORD err)
{
    switch (err) {
    case ERROR_ACCESS_DENIED:      return "administrator rights are required";
    case ERROR_FILE_NOT_FOUND:     return "WinDivert64.sys was not found next to the engine";
    case ERROR_INVALID_IMAGE_HASH: return "Windows rejected the driver signature";
    case ERROR_DRIVER_BLOCKED:     return "the driver is blocked (security software?)";
    case ERROR_INVALID_PARAMETER:  return "invalid packet filter";
    default:                       return "could not open the packet driver";
    }
}

static uint32_t make_seed(void)
{
    LARGE_INTEGER pc;
    ULONGLONG ticks = GetTickCount64();
    uint32_t s;
    QueryPerformanceCounter(&pc);
    s = (uint32_t)(pc.LowPart ^ pc.HighPart ^ (DWORD)ticks ^ (DWORD)(ticks >> 32) ^
                   (GetCurrentProcessId() * 2654435761u));
    return s ? s : 0x9e3779b9u;
}

void engine_reset(void)
{
    g_fake_tls_len = (UINT)tls_build_hello_seeded(g_fake_tls, sizeof g_fake_tls,
                                                  "www.w3.org", make_seed());
    memset(g_hops, 0, sizeof g_hops);
    memset(g_pending, 0, sizeof g_pending);
    memset(g_traced, 0, sizeof g_traced);
}

int engine_run(void)
{
    static UINT8 pkt[WINDIVERT_MTU_MAX];
    WINDIVERT_ADDRESS addr;
    UINT len;

    hostlist_init(&g_exclude);
    hostlist_init(&g_include);
    hostlist_init(&g_trace);
    if (g_opts.trace_hosts && !hostlist_load_file(&g_trace, g_opts.trace_hosts))
        log_event("warning: could not read trace list: %s\n", g_opts.trace_hosts);
    trace_msg("start %s: tls %d, http %d, split %d%s%s, badsum %d, badseq %d, decoy TTL %d, repeat %d, "
              "DNS %s, QUIC filter %d, traced names %zu\n", GHOSTDPI_VERSION, g_opts.tls, g_opts.http,
              g_opts.split_pos, g_opts.split_sni ? " + inside the name" : "",
              g_opts.reverse ? " (second part first)" : "", g_opts.fake_badsum, g_opts.fake_badseq,
              g_opts.fake_ttl, g_opts.fake_repeat, g_opts.dns ? g_opts.dns_profile : "off",
              g_opts.block_quic, hostlist_count(&g_trace));
    if (g_opts.exclude_file) {
        if (hostlist_load_file(&g_exclude, g_opts.exclude_file))
            log_event("loaded %zu excluded domains\n", hostlist_count(&g_exclude));
        else
            log_event("warning: could not read exclude list: %s\n", g_opts.exclude_file);
    }
    if (g_opts.include_file) {
        if (hostlist_load_file(&g_include, g_opts.include_file))
            log_event("loaded %zu included domains\n", hostlist_count(&g_include));
        else
            log_event("warning: could not read include list: %s\n", g_opts.include_file);
    }

    engine_reset();
    if (g_opts.dns && !dns_init()) {
        log_event("warning: DNS-over-HTTPS unavailable; DNS queries pass through unchanged\n");
        g_opts.dns = 0;
    }

    g_main = WinDivertOpen(engine_filter(), WINDIVERT_LAYER_NETWORK, 0, 0);
    if (g_main == INVALID_HANDLE_VALUE) {
        DWORD err = GetLastError();
        log_event("error %lu: %s\n", err, open_error(err));
        if (g_opts.dns) dns_shutdown();
        hostlist_free(&g_exclude);
        hostlist_free(&g_include);
        hostlist_free(&g_trace);
        return (int)err;
    }
    WinDivertSetParam(g_main, WINDIVERT_PARAM_QUEUE_TIME, 2000);

    if (g_opts.block_quic) {
        /* Dropped inside the kernel: no packet is ever copied to the engine. */
        g_quic = WinDivertOpen(engine_quic_filter(), WINDIVERT_LAYER_NETWORK, 1, WINDIVERT_FLAG_DROP);
        if (g_quic == INVALID_HANDLE_VALUE)
            log_event("warning: could not block QUIC (error %lu)\n", GetLastError());
    }

    log_event("GhostDPI engine %s running (desync=%s, dns=%s, quic=%s)\n", GHOSTDPI_VERSION,
              g_opts.tls || g_opts.http ? "on" : "off",
              g_opts.dns ? dns_active_profile() : "off", g_opts.block_quic ? "on" : "off");
    while (!g_stop) {
        PWINDIVERT_UDPHDR udp = NULL;
        if (!WinDivertRecv(g_main, pkt, sizeof pkt, &len, &addr)) {
            if (g_stop || GetLastError() == ERROR_NO_DATA) break;
            continue;
        }
        WinDivertHelperParsePacket(pkt, len, NULL, NULL, NULL, NULL, NULL, NULL, &udp,
                                   NULL, NULL, NULL, NULL);
        if (udp)
            dns_handle_packet(g_main, pkt, len, &addr);
        else
            engine_handle_tcp(pkt, len, &addr, emit_send);
    }

    if (g_quic != INVALID_HANDLE_VALUE) WinDivertClose(g_quic);
    if (g_opts.dns) dns_shutdown();
    WinDivertClose(g_main);
    hostlist_free(&g_exclude);
    hostlist_free(&g_include);
    hostlist_free(&g_trace);
    g_quic = g_main = INVALID_HANDLE_VALUE;
    log_event("GhostDPI engine stopped\n");
    return 0;
}

void engine_stop(void)
{
    InterlockedExchange(&g_stop, 1);
    if (g_main != INVALID_HANDLE_VALUE)
        WinDivertShutdown(g_main, WINDIVERT_SHUTDOWN_BOTH);
}
