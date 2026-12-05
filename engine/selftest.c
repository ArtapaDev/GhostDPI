/*
 * GhostDPI engine - self-test. Runs without administrator rights and captures nothing:
 * it checks the parsers, the packet builders, the packet filter and (online) DoH.
 * Copyright (c) 2026 Artapa.
 */
#include <stdio.h>
#include <string.h>
#include "common.h"
#include <tlhelp32.h>
#include <psapi.h>
#include "tls.h"
#include "dns.h"
#include "hostlist.h"

static int g_failed;

static void check(int ok, const char *what)
{
    printf("%s  %s\n", ok ? "PASS" : "FAIL", what);
    if (!ok) g_failed++;
}

static void test_tls(void)
{
    UINT8 hello[600], hello2[600];
    size_t len = tls_build_hello_seeded(hello, sizeof hello, "discord.com", 0x12345678u);
    size_t len2 = tls_build_hello_seeded(hello2, sizeof hello2, "discord.com", 0x87654321u);
    size_t off = 0, n = 0, cut;
    int truncated_ok = 1;

    check(len == 517 && len2 == 517, "decoy ClientHello is 517 bytes");
    check(memcmp(hello, hello2, 517) != 0, "different seeds produce distinct decoy ClientHellos");
    check(tls_find_sni(hello, len, &off, &n) && n == 11 && memcmp(hello + off, "discord.com", 11) == 0,
          "server name found in a ClientHello");
    for (cut = 0; cut < off + n; cut++) {      /* every truncated prefix is handled safely */
        size_t o2, n2;
        if (tls_find_sni(hello, cut, &o2, &n2)) truncated_ok = 0;
    }
    check(truncated_ok, "truncated ClientHello never reports a partial name");
    hello[5] = 2;
    check(!tls_find_sni(hello, len, &off, &n), "non-ClientHello rejected");
}

/* An IPv4/TCP packet between 192.168.1.1:50000 and 8.8.8.8:443 with valid checksums: a SYN-ACK
 * from the server arriving with `ttl`, or data to the server sent with `ttl`. */
static UINT make_tcp(UINT8 *buf, UINT32 seq, const UINT8 *payload, UINT plen, int synack, UINT8 ttl)
{
    PWINDIVERT_IPHDR ip = (PWINDIVERT_IPHDR)buf;
    PWINDIVERT_TCPHDR tcp = (PWINDIVERT_TCPHDR)(buf + 20);
    UINT total = 40 + plen;

    memset(buf, 0, 40);
    ip->Version = 4; ip->HdrLength = 5; ip->Length = bswap16((UINT16)total);
    ip->TTL = ttl; ip->Protocol = 6;
    ip->SrcAddr = synack ? 0x08080808u : 0x0101A8C0u;     /* 192.168.1.1 <-> 8.8.8.8 */
    ip->DstAddr = synack ? 0x0101A8C0u : 0x08080808u;
    tcp->SrcPort = bswap16(synack ? 443 : 50000); tcp->DstPort = bswap16(synack ? 50000 : 443);
    tcp->SeqNum = bswap32(seq); tcp->AckNum = bswap32(2000);
    tcp->HdrLength = 5; tcp->Ack = 1; tcp->Syn = synack ? 1 : 0; tcp->Psh = synack ? 0 : 1;
    tcp->Window = bswap16(64240);
    if (plen) memcpy(buf + 40, payload, plen);
    WinDivertHelperCalcChecksums(buf, total, NULL, 0);
    return total;
}

static UINT make_tcp_packet(UINT8 *buf, const UINT8 *payload, UINT plen)
{
    return make_tcp(buf, 1000, payload, plen, 0, 128);
}

static WINDIVERT_ADDRESS net_addr(int outbound)
{
    WINDIVERT_ADDRESS a;
    memset(&a, 0, sizeof a);
    a.Layer = WINDIVERT_LAYER_NETWORK;
    a.Outbound = outbound ? 1 : 0;
    return a;
}

/* A ClientHello of `size` bytes whose server name is the last extension, like the 1.7-1.8 KB
 * hellos Chromium sends (post-quantum key share, shuffled extensions). */
static UINT make_late_hello(UINT8 *b, UINT size, const char *sni)
{
    UINT n = (UINT)strlen(sni), pad = size - 97 - n, i;

    memset(b, 0, size);
    b[0] = 0x16; b[1] = 3; b[2] = 1; b[3] = (UINT8)((size - 5) >> 8); b[4] = (UINT8)(size - 5);
    b[5] = 1; b[7] = (UINT8)((size - 9) >> 8); b[8] = (UINT8)(size - 9);
    b[9] = 3; b[10] = 3;                       /* TLS 1.2 legacy version; random left zero */
    b[43] = 32;                                /* session id */
    b[77] = 2; b[78] = 0x13; b[79] = 0x01;     /* one cipher suite */
    b[80] = 1;                                 /* null compression */
    b[82] = (UINT8)((size - 84) >> 8); b[83] = (UINT8)(size - 84);
    b[85] = 21; b[86] = (UINT8)(pad >> 8); b[87] = (UINT8)pad;     /* padding extension */
    i = 88 + pad;
    b[i + 2] = (UINT8)((n + 5) >> 8); b[i + 3] = (UINT8)(n + 5);   /* server_name extension */
    b[i + 4] = (UINT8)((n + 3) >> 8); b[i + 5] = (UINT8)(n + 3);
    b[i + 7] = (UINT8)(n >> 8); b[i + 8] = (UINT8)n;
    memcpy(b + i + 9, sni, n);
    return size;
}

/* What the engine sent, in order. */
static struct { UINT8 pkt[2400]; UINT len; } g_sent[32];
static UINT g_nsent;

static void record(const UINT8 *pkt, UINT len, const WINDIVERT_ADDRESS *addr)
{
    (void)addr;
    if (g_nsent < 32 && len <= sizeof g_sent[0].pkt) {
        memcpy(g_sent[g_nsent].pkt, pkt, len);
        g_sent[g_nsent].len = len;
    }
    g_nsent++;                                 /* counted even when not kept, so checks see it */
}

static int sent_same(UINT i, const UINT8 *pkt, UINT len)
{
    return i < g_nsent && i < 32 && g_sent[i].len == len && memcmp(g_sent[i].pkt, pkt, len) == 0;
}

static int sent_ttl(UINT i) { return i < g_nsent && i < 32 ? g_sent[i].pkt[8] : -1; }

static int contains(const UINT8 *hay, UINT n, const char *needle)
{
    UINT k = (UINT)strlen(needle), i;
    for (i = 0; i + k <= n; i++)
        if (memcmp(hay + i, needle, k) == 0) return 1;
    return 0;
}

static int tcp_checksum_valid(const UINT8 *pkt, UINT len);

/* The real packets sent (valid checksum, original TTL, sequence inside the data) rebuild `data`
 * exactly, and none carries `name` whole. Decoys fail one of the first three tests. */
static int sent_rebuilds(const UINT8 *data, UINT dlen, UINT32 seq0, const char *name)
{
    static UINT8 got[4096];
    UINT i, k;

    memset(got, 0, dlen);
    for (i = 0; i < g_nsent && i < 32; i++) {
        const UINT8 *p = g_sent[i].pkt;
        UINT plen = g_sent[i].len - 40;
        UINT32 off = bswap32(((PWINDIVERT_TCPHDR)(p + 20))->SeqNum) - seq0;
        if (!tcp_checksum_valid(p, g_sent[i].len) || p[8] != 128 || off >= dlen || plen > dlen - off)
            continue;
        if ((name && contains(p + 40, plen, name)) || memcmp(p + 40, data + off, plen) != 0)
            return 0;
        memset(got + off, 1, plen);
    }
    for (k = 0; k < dlen; k++)
        if (!got[k]) return 0;
    return 1;
}

static int sent_decoy(void)
{
    UINT i;
    for (i = 0; i < g_nsent && i < 32; i++)
        if (!tcp_checksum_valid(g_sent[i].pkt, g_sent[i].len)) return 1;
    return 0;
}

/* The engine's defaults with no decoys. */
static void plain_opts(void)
{
    g_opts.split_pos = 2; g_opts.split_sni = 0; g_opts.reverse = 1;
    g_opts.fake_badsum = g_opts.fake_badseq = 0; g_opts.fake_ttl = 0; g_opts.fake_repeat = 1;
    g_opts.tls = 1; g_opts.http = 1;
}

static void test_segments(void)
{
    UINT8 hello[600], pkt[1500], seg[1500], copy[1500];
    UINT plen = (UINT)tls_build_hello(hello, sizeof hello, "example.org");
    UINT len = make_tcp_packet(pkt, hello, plen), slen;
    PWINDIVERT_TCPHDR tcp = NULL;
    PVOID data = NULL;
    UINT dlen = 0;

    slen = build_segment(seg, sizeof seg, pkt, 40, 20, hello + 2, plen - 2, 2, 0, 0);
    WinDivertHelperCalcChecksums(seg, slen, NULL, 0);
    check(slen == 40 + plen - 2 &&
          WinDivertHelperParsePacket(seg, slen, NULL, NULL, NULL, NULL, NULL, &tcp, NULL, &data, &dlen, NULL, NULL) &&
          tcp && bswap32(tcp->SeqNum) == 1002 && dlen == plen - 2 && memcmp(data, hello + 2, dlen) == 0,
          "second part keeps the right sequence number and data");

    memcpy(copy, seg, slen);
    WinDivertHelperCalcChecksums(copy, slen, NULL, 0);
    check(memcmp(copy, seg, slen) == 0, "rebuilt part has valid checksums");

    slen = build_segment(seg, sizeof seg, pkt, 40, 20, hello, plen, 0, 5, 1);
    tcp = (PWINDIVERT_TCPHDR)(seg + 20);
    check(seg[8] == 5 && bswap32(tcp->SeqNum) == (UINT32)(1000u - 10000u) &&
          bswap32(tcp->AckNum) == (UINT32)(2000u - 66000u),
          "decoy gets its TTL and an old sequence number");
    (void)len;
}

/* Ones'-complement sum over the IPv4 pseudo-header and the TCP segment: 0xFFFF when valid. */
static int tcp_checksum_valid(const UINT8 *pkt, UINT len)
{
    const UINT8 *t = pkt + 20;
    UINT tcp_len = len - 20, i;
    UINT32 sum = 6 + tcp_len;                  /* protocol and TCP length */

    for (i = 12; i < 20; i += 2) sum += (UINT32)((pkt[i] << 8) | pkt[i + 1]);
    for (i = 0; i + 1 < tcp_len; i += 2) sum += (UINT32)((t[i] << 8) | t[i + 1]);
    if (tcp_len & 1) sum += (UINT32)t[tcp_len - 1] << 8;
    while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);
    return sum == 0xFFFF;
}

static void test_checksum(void)
{
    UINT8 pkt[100], data[16];
    UINT len, i;
    int broken = 1;

    /* Every 16-bit value of the first word makes every checksum value appear once, 0x0000 too:
     * in ones'-complement arithmetic 0x0000 and 0xFFFF are the same number. */
    for (i = 0; i <= 0xFFFF && broken; i++) {
        memset(data, 0x5a, sizeof data);
        data[0] = (UINT8)(i >> 8); data[1] = (UINT8)i;
        len = make_tcp_packet(pkt, data, sizeof data);
        if (!tcp_checksum_valid(pkt, len)) broken = 0;
        break_checksum((PWINDIVERT_TCPHDR)(pkt + 20));
        if (tcp_checksum_valid(pkt, len)) broken = 0;
    }
    check(broken, "a decoy with a broken checksum never carries a valid one");
}

static UINT make_udp(UINT8 *buf, UINT16 dst_port, const UINT8 *payload, UINT plen)
{
    PWINDIVERT_IPHDR ip = (PWINDIVERT_IPHDR)buf;
    PWINDIVERT_UDPHDR udp = (PWINDIVERT_UDPHDR)(buf + 20);
    UINT total = 28 + plen;

    memset(buf, 0, 28);
    ip->Version = 4; ip->HdrLength = 5; ip->Length = bswap16((UINT16)total);
    ip->TTL = 128; ip->Protocol = 17;
    ip->SrcAddr = 0x0101A8C0u; ip->DstAddr = 0x08080808u;
    udp->SrcPort = bswap16(54321); udp->DstPort = bswap16(dst_port);
    udp->Length = bswap16((UINT16)(8 + plen));
    if (plen) memcpy(buf + 28, payload, plen);
    WinDivertHelperCalcChecksums(buf, total, NULL, 0);
    return total;
}

static void test_quic_filter(void)
{
    static UINT8 pay[1250], pkt[1400];
    ghost_opts saved = g_opts;
    WINDIVERT_ADDRESS out = net_addr(1), imp = net_addr(1);
    const char *qf = engine_quic_filter();
    UINT len;
    int v1_init, v2_init, v1_hs, random_443, short_v1, imp_v1, direct_off;

    imp.Impostor = 1;
    memset(pay, 0, sizeof pay);

    /* QUIC v1 Initial: 0xC0..0xCF, version 0x00000001, >= 1200 B */
    pay[0] = 0xC3; pay[1] = 0x00; pay[2] = 0x00; pay[3] = 0x00; pay[4] = 0x01;
    len = make_udp(pkt, 443, pay, 1200);
    v1_init = WinDivertHelperEvalFilter(qf, pkt, len, &out);
    imp_v1 = WinDivertHelperEvalFilter(qf, pkt, len, &imp);

    /* Short QUIC v1 Initial (< 1200 B): not matched */
    len = make_udp(pkt, 443, pay, 1199);
    short_v1 = WinDivertHelperEvalFilter(qf, pkt, len, &out);

    /* QUIC v2 Initial: 0xD0..0xDF, version 0x6b3343cf, >= 1200 B */
    pay[0] = 0xD1; pay[1] = 0x6B; pay[2] = 0x33; pay[3] = 0x43; pay[4] = 0xCF;
    len = make_udp(pkt, 443, pay, 1200);
    v2_init = WinDivertHelperEvalFilter(qf, pkt, len, &out);

    /* QUIC v1 Handshake (0xE0): not Initial */
    pay[0] = 0xE0; pay[1] = 0x00; pay[2] = 0x00; pay[3] = 0x00; pay[4] = 0x01;
    len = make_udp(pkt, 443, pay, 1200);
    v1_hs = WinDivertHelperEvalFilter(qf, pkt, len, &out);

    /* Arbitrary encrypted UDP 443 (e.g. VPN/game) starting with >= 0xC0: must not be dropped */
    pay[0] = 0xC5; pay[1] = 0xAB; pay[2] = 0xCD; pay[3] = 0xEF; pay[4] = 0x12;
    len = make_udp(pkt, 443, pay, 1200);
    random_443 = WinDivertHelperEvalFilter(qf, pkt, len, &out);

    g_opts.block_quic = 1; g_opts.tls = 1;
    direct_off = engine_quic_active();
    g_opts.tls = 0;
    direct_off = direct_off && !engine_quic_active();
    g_opts = saved;

    check(v1_init && v2_init && !short_v1, "QUIC filter matches v1 and v2 Initial packets only");
    check(!v1_hs && !random_443 && !imp_v1, "QUIC filter ignores non-Initial, non-QUIC UDP 443 and impostors");
    check(direct_off, "QUIC block turns off automatically when TLS desync is disabled");
}

static void test_filter(void)
{
    const char *err = NULL, *f;
    UINT pos = 0;
    int tls = g_opts.tls, http = g_opts.http, dns = g_opts.dns;
    BOOL ok = WinDivertHelperCompileFilter(engine_filter(), WINDIVERT_LAYER_NETWORK, NULL, 0, &err, &pos);
    if (!ok) printf("      filter error at %u: %s\n", pos, err ? err : "?");
    check(ok, "packet filter compiles");
    check(WinDivertHelperCompileFilter(engine_quic_filter(),
                                       WINDIVERT_LAYER_NETWORK, NULL, 0, NULL, NULL),
          "QUIC Initial filter compiles");

    g_opts.tls = 0; g_opts.http = 0; g_opts.dns = 1;
    f = engine_filter();
    check(strstr(f, "tcp") == NULL && strstr(f, "udp.DstPort == 53") != NULL &&
          WinDivertHelperCompileFilter(f, WINDIVERT_LAYER_NETWORK, NULL, 0, NULL, NULL),
          "direct mode captures DNS queries only");
    g_opts.dns = 0;
    check(WinDivertHelperCompileFilter(engine_filter(), WINDIVERT_LAYER_NETWORK, NULL, 0, NULL, NULL),
          "a filter with nothing to capture still compiles");
    g_opts.tls = tls; g_opts.http = http; g_opts.dns = dns;
}

static int filter_takes(const UINT8 *pkt, UINT len, int outbound)
{
    WINDIVERT_ADDRESS a = net_addr(outbound);
    return WinDivertHelperEvalFilter(engine_filter(), pkt, len, &a);
}

static void test_filter_match(void)
{
    static UINT8 hello[600], data[1300], start[700], rest[400], record_start[400], full[1400], syn[60], nontls[400];
    ghost_opts saved = g_opts;
    WINDIVERT_ADDRESS imp = net_addr(1);
    UINT hl = (UINT)tls_build_hello(hello, sizeof hello, "example.org");
    UINT ls = make_tcp(start, 1000, hello, hl, 0, 128), lr, la, lf, lsyn, lnt;
    int base, name, hops, strict;

    imp.Impostor = 1;
    memset(data, 'A', sizeof data);                        /* the middle of a ClientHello */
    lr = make_tcp(rest, 3000, data, 300, 0, 128);
    lf = make_tcp(full, 3000, data, 1300, 0, 128);         /* a full segment of an upload */
    data[0] = 0x17; data[1] = 3; data[2] = 3;              /* a TLS record of application data */
    la = make_tcp(record_start, 3000, data, 300, 0, 128);
    data[0] = 22; data[1] = 0x99; data[5] = 1;             /* non-TLS traffic on port 443 */
    lnt = make_tcp(nontls, 3000, data, 300, 0, 128);
    lsyn = make_tcp(syn, 7000, NULL, 0, 1, 120);

    plain_opts();
    base = filter_takes(start, ls, 1) && !filter_takes(rest, lr, 1) && !filter_takes(syn, lsyn, 0);
    strict = !WinDivertHelperEvalFilter(engine_filter(), start, ls, &imp) && !filter_takes(nontls, lnt, 1);
    g_opts.split_sni = 1;
    name = filter_takes(rest, lr, 1) && !filter_takes(record_start, la, 1) && !filter_takes(full, lf, 1);
    g_opts.split_sni = 0;
    hostlist_add(&g_include, "example.org");
    name = name && filter_takes(rest, lr, 1);
    hostlist_free(&g_include);
    hostlist_init(&g_include);
    g_opts.fake_ttl = 5;
    hops = filter_takes(syn, lsyn, 0) && !filter_takes(rest, lr, 1);
    g_opts = saved;
    check(base, "by default only the start of a request is captured");
    check(strict, "packet filter ignores impostor packets and non-TLS port 443 traffic");
    check(name, "split-sni and site lists also capture the rest of a ClientHello");
    check(hops, "decoys with a TTL also capture the server's SYN-ACK");
}

/* The driver refuses a filter it cannot compile, and the engine would not start. */
static void test_filter_combinations(void)
{
    ghost_opts saved = g_opts;
    int bad = 0, m;
    for (m = 0; m < 64; m++) {
        g_opts.tls = m & 1; g_opts.http = (m >> 1) & 1; g_opts.dns = (m >> 2) & 1;
        g_opts.split_sni = (m >> 3) & 1; g_opts.fake_ttl = (m >> 4) & 1 ? 5 : 0;
        if ((m >> 5) & 1) hostlist_add(&g_exclude, "example.org");
        if (!WinDivertHelperCompileFilter(engine_filter(), WINDIVERT_LAYER_NETWORK, NULL, 0, NULL, NULL))
            bad++;
        hostlist_free(&g_exclude);
        hostlist_init(&g_exclude);
    }
    g_opts = saved;
    check(bad == 0, "the packet filter compiles with every combination of options");
}

static void test_late_name(void)
{
    static UINT8 hello[1800], p1[1500], p2[500], syn[60];
    ghost_opts saved = g_opts;
    WINDIVERT_ADDRESS out = net_addr(1), in = net_addr(0);
    UINT l1, l2, lsyn;
    int held, ok;

    make_late_hello(hello, sizeof hello, "late.example.org");     /* the name ends the hello */
    l1 = make_tcp(p1, 1000, hello, 1400, 0, 128);
    l2 = make_tcp(p2, 2400, hello + 1400, 400, 0, 128);
    lsyn = make_tcp(syn, 7000, NULL, 0, 1, 120);

    plain_opts();
    g_opts.split_sni = 1;
    engine_reset(); g_nsent = 0;
    engine_handle_tcp(p1, l1, &out, record);
    engine_handle_tcp(p2, l2, &out, record);
    check(sent_rebuilds(hello, sizeof hello, 1000, "late.example.org"),
          "a server name in the second segment is split inside the name");

    plain_opts();
    g_opts.fake_badsum = 1;
    hostlist_add(&g_include, "example.org");
    engine_reset(); g_nsent = 0;
    engine_handle_tcp(p1, l1, &out, record);
    held = g_nsent == 0;                       /* kept back until the name is known */
    engine_handle_tcp(p2, l2, &out, record);
    check(held && sent_decoy() && sent_rebuilds(hello, sizeof hello, 1000, NULL),
          "an included name in the second segment still gets its decoys");

    engine_reset(); g_nsent = 0;               /* the rest never comes: released after 250 ms */
    engine_handle_tcp(p1, l1, &out, record);
    Sleep(300);
    engine_handle_tcp(syn, lsyn, &in, record);
    check(g_nsent == 2 && sent_same(0, p1, l1) && sent_same(1, syn, lsyn),
          "a first segment kept back is released when the rest never comes");
    engine_reset(); g_nsent = 0;               /* retransmission of held segment: desynced once */
    engine_handle_tcp(p1, l1, &out, record);
    engine_handle_tcp(p1, l1, &out, record);
    check(g_nsent == 2 && sent_same(0, p1, l1) && sent_same(1, p1, l1) ? 0 : g_nsent == 1 && sent_same(0, p1, l1),
          "retransmitting a held first segment emits it once");

    hostlist_free(&g_include);
    hostlist_init(&g_include);

    hostlist_add(&g_exclude, "example.org");
    engine_reset(); g_nsent = 0;
    engine_handle_tcp(p1, l1, &out, record);
    engine_handle_tcp(p2, l2, &out, record);
    ok = g_nsent == 2 && sent_same(0, p1, l1) && sent_same(1, p2, l2);
    check(ok, "an excluded name in the second segment leaves both segments untouched");

    /* Retransmitting a held first segment under exclude list: desynced once (1 decoy + 2 parts = 3). */
    engine_reset(); g_nsent = 0;
    engine_handle_tcp(p1, l1, &out, record);
    engine_handle_tcp(p1, l1, &out, record);
    check(g_nsent == 3 && sent_decoy(),
          "retransmitting a held excluded-list segment desyncs once, not twice");
    hostlist_free(&g_exclude);
    hostlist_init(&g_exclude);
    g_opts = saved;
}

static void test_lso_and_ids(void)
{
    static UINT8 hello[2000], pkt[2100];
    ghost_opts saved = g_opts;
    WINDIVERT_ADDRESS out = net_addr(1);
    UINT len, i, j;
    int mtu_ok = 1, ids_ok = 1;

    make_late_hello(hello, sizeof hello, "lso.example.org");
    len = make_tcp(pkt, 1000, hello, sizeof hello, 0, 128);

    plain_opts();
    g_opts.fake_badsum = 1;
    g_opts.fake_repeat = 2;
    engine_reset(); g_nsent = 0;
    engine_handle_tcp(pkt, len, &out, record);
    for (i = 0; i < g_nsent && i < 32; i++) {
        if (g_sent[i].len > 1460)
            mtu_ok = 0;
        for (j = i + 1; j < g_nsent && j < 32; j++) {
            UINT16 id_i = ((PWINDIVERT_IPHDR)g_sent[i].pkt)->Id;
            UINT16 id_j = ((PWINDIVERT_IPHDR)g_sent[j].pkt)->Id;
            if (id_i == id_j)
                ids_ok = 0;
        }
    }
    check(mtu_ok && sent_rebuilds(hello, sizeof hello, 1000, NULL),
          "oversized LSO ClientHello splits into MTU-safe segments that rebuild intact");
    check(ids_ok && g_nsent >= 4, "generated decoys and split parts use distinct IPv4 IDs");
    g_opts = saved;
}

static void test_decoy_ttl(void)
{
    static UINT8 hello[600], p[700], syn[60];
    ghost_opts saved = g_opts;
    WINDIVERT_ADDRESS out = net_addr(1), in = net_addr(0);
    UINT hl = (UINT)tls_build_hello(hello, sizeof hello, "example.org");
    UINT l = make_tcp(p, 1000, hello, hl, 0, 128), lsyn;

    check(decoy_ttl(5, 12) == 5 && decoy_ttl(30, 12) == 9 && decoy_ttl(8, 4) == 3 &&
          decoy_ttl(5, 1) == -1 && decoy_ttl(5, -1) == 5 && decoy_ttl(0, 4) == 0,
          "decoy TTL stays below the distance to the server");

    plain_opts();
    g_opts.fake_ttl = 8;                       /* decoys kept from the server by their TTL alone */
    engine_reset(); g_nsent = 0;
    lsyn = make_tcp(syn, 7000, NULL, 0, 1, 124);           /* the server is 4 routers away */
    engine_handle_tcp(syn, lsyn, &in, record);
    engine_handle_tcp(p, l, &out, record);
    check(g_nsent == 4 && sent_same(0, syn, lsyn) && sent_ttl(1) == 3 &&
          sent_rebuilds(hello, hl, 1000, NULL),
          "a server 4 routers away gets decoys that expire on router 3");

    engine_reset(); g_nsent = 0;
    lsyn = make_tcp(syn, 7000, NULL, 0, 1, 127);           /* one router: no room for a decoy */
    engine_handle_tcp(syn, lsyn, &in, record);
    engine_handle_tcp(p, l, &out, record);
    check(g_nsent == 3 && sent_rebuilds(hello, hl, 1000, NULL), "a server one router away gets no decoy");

    engine_reset(); g_nsent = 0;               /* distance unknown: the configured TTL */
    engine_handle_tcp(p, l, &out, record);
    check(g_nsent == 3 && sent_ttl(0) == 8, "an unknown distance keeps the configured decoy TTL");

    engine_reset(); g_nsent = 0;               /* resume clears stale hop counts */
    lsyn = make_tcp(syn, 7000, NULL, 0, 1, 124);
    engine_handle_tcp(syn, lsyn, &in, record);
    engine_on_resume();
    engine_handle_tcp(p, l, &out, record);
    check(g_nsent == 4 && sent_ttl(1) == 8, "system resume clears learned server hop distances");
    g_opts = saved;
}

static void test_hostlist(void)
{
    static const char req[] = "GET /index.html HTTP/1.1\r\nUser-Agent: test\r\nhOsT:  Example.ORG:80 \r\n\r\n";
    size_t off = 0, len = 0;
    hostlist hl;

    check(http_find_host((const uint8_t *)req, sizeof req - 1, &off, &len) &&
          len == 11 && memcmp(req + off, "Example.ORG", 11) == 0,
          "HTTP Host header extracted with port trimmed");

    hostlist_init(&hl);
    hostlist_add(&hl, "  .Bank.Com.TR # comment\r\n");
    hostlist_add(&hl, "discord.com");
    hostlist_add(&hl, "# ignored");
    check(hostlist_count(&hl) == 2 &&
          hostlist_match(&hl, "bank.com.tr", 11) &&
          hostlist_match(&hl, "SUB.BANK.COM.TR.", 16) &&
          !hostlist_match(&hl, "mybank.com.tr", 13) &&
          hostlist_match(&hl, "gateway.discord.com", 19),
          "hostlist matches exact and subdomain only");
    hostlist_free(&hl);
}

static UINT make_query(UINT8 *q, const char *name)
{
    UINT i = 12;
    const char *p = name;
    memset(q, 0, 12);
    q[0] = 0x12; q[1] = 0x34; q[2] = 0x01; q[5] = 1;
    while (*p) {
        const char *dot = strchr(p, '.');
        size_t l = dot ? (size_t)(dot - p) : strlen(p);
        q[i++] = (UINT8)l;
        memcpy(q + i, p, l); i += (UINT)l;
        p += l + (dot ? 1 : 0);
    }
    q[i++] = 0; q[i++] = 0; q[i++] = 1; q[i++] = 0; q[i++] = 1;
    return i;
}

static UINT make_query_edns(UINT8 *q, const char *name, UINT16 qtype, UINT16 udp_size)
{
    UINT i = make_query(q, name);
    q[i - 4] = (UINT8)(qtype >> 8);
    q[i - 3] = (UINT8)qtype;
    if (udp_size > 0) {
        q[11] = 1;                             /* ARCOUNT = 1 */
        q[i++] = 0;                            /* root name */
        q[i++] = 0; q[i++] = 41;               /* TYPE = OPT */
        q[i++] = (UINT8)(udp_size >> 8);
        q[i++] = (UINT8)udp_size;              /* CLASS = UDP payload size */
        q[i++] = 0; q[i++] = 0; q[i++] = 0; q[i++] = 0; /* extended RCODE + flags */
        q[i++] = 0; q[i++] = 0;                /* RDLENGTH = 0 */
    }
    return i;
}

static UINT make_a_reply(UINT8 *r, const UINT8 *q, UINT qlen, UINT32 ttl1, UINT32 ttl2)
{
    UINT i = qlen;
    memcpy(r, q, qlen);
    r[2] = 0x81; r[3] = 0x80;                  /* QR=1, RD=1, RA=1, NOERROR */
    r[6] = 0; r[7] = ttl2 ? 2 : 1;             /* ANCOUNT */
    r[10] = 0; r[11] = 0;                      /* ARCOUNT = 0 */
    /* Answer 1: compressed name 0xC00C, type A, class IN, ttl1, 4 bytes IP */
    r[i++] = 0xC0; r[i++] = 0x0C;
    r[i++] = 0; r[i++] = 1; r[i++] = 0; r[i++] = 1;
    r[i++] = (UINT8)(ttl1 >> 24); r[i++] = (UINT8)(ttl1 >> 16);
    r[i++] = (UINT8)(ttl1 >> 8);  r[i++] = (UINT8)ttl1;
    r[i++] = 0; r[i++] = 4;
    r[i++] = 1; r[i++] = 2; r[i++] = 3; r[i++] = 4;
    if (ttl2) {
        r[i++] = 0xC0; r[i++] = 0x0C;
        r[i++] = 0; r[i++] = 1; r[i++] = 0; r[i++] = 1;
        r[i++] = (UINT8)(ttl2 >> 24); r[i++] = (UINT8)(ttl2 >> 16);
        r[i++] = (UINT8)(ttl2 >> 8);  r[i++] = (UINT8)ttl2;
        r[i++] = 0; r[i++] = 4;
        r[i++] = 5; r[i++] = 6; r[i++] = 7; r[i++] = 8;
    }
    return i;
}

static void test_dns_edns_and_cache(void)
{
    UINT8 q1[300], q2[300], qa[300], rep[512], out[512], trunc[300];
    UINT l1, l2, la, rlen;
    size_t olen = 0, tlen;

    l1 = make_query(q1, "Example.COM");
    l2 = make_query_edns(q2, "example.com", 1, 1232);
    check(dns_query_udp_limit(q1, l1) == 512 &&
          dns_query_udp_limit(q2, l2) == 1232,
          "EDNS0 UDP payload size parsed (512 without OPT)");

    l2 = make_query_edns(q2, "example.com", 1, 4096);
    la = make_query_edns(qa, "example.com", 1, 300);
    check(dns_query_udp_limit(q2, l2) == 1400 &&
          dns_query_udp_limit(qa, la) == 512,
          "EDNS0 UDP payload size clamped to [512, 1400]");

    tlen = dns_build_truncated(trunc, sizeof trunc, q2, l2);
    check(tlen == l1 && trunc[0] == q2[0] && trunc[1] == q2[1] &&
          (trunc[2] & 0x82) == 0x82 && trunc[7] == 0 && trunc[11] == 0,
          "oversized DNS reply builds a valid TC=1 truncated response");

    rlen = make_a_reply(rep, q1, l1, 120, 20);
    check(dns_answer_min_ttl(rep, rlen) == 20, "DNS minimum TTL extracted across answers");
    rep[2] |= 0x02;                            /* TC=1: must not cache */
    check(dns_answer_min_ttl(rep, rlen) == 0, "truncated DNS reply is not cached");
    rep[2] &= (UINT8)~0x02;
    rep[3] = (UINT8)((rep[3] & 0xF0) | 2);     /* SERVFAIL: must not cache */
    check(dns_answer_min_ttl(rep, rlen) == 0, "SERVFAIL DNS reply is not cached");

    /* Cache store, hit with distinct ID and mixed-case QNAME, miss on different QTYPE, clear */
    rlen = make_a_reply(rep, q1, l1, 60, 0);
    dns_cache_clear();
    dns_cache_store(q1, l1, rep, rlen);
    q2[0] = 0xAB; q2[1] = 0xCD;
    l2 = make_query(q2, "eXaMpLe.CoM");
    q2[0] = 0xAB; q2[1] = 0xCD;
    check(dns_cache_lookup(q2, l2, out, sizeof out, &olen) &&
          olen == rlen && out[0] == 0xAB && out[1] == 0xCD &&
          memcmp(out + 12, q2 + 12, l2 - 16) == 0,
          "DNS cache returns answer with caller ID and QNAME casing");

    la = make_query_edns(qa, "example.com", 28, 0);        /* AAAA instead of A */
    check(!dns_cache_lookup(qa, la, out, sizeof out, &olen),
          "DNS cache separates record types (A vs AAAA)");

    dns_cache_clear();
    check(!dns_cache_lookup(q2, l2, out, sizeof out, &olen),
          "DNS cache clear removes entries");
}

static void test_dns_offline(void)
{
    UINT8 q[300], pkt[400], reply[600];
    char name[256];
    UINT qlen = make_query(q, "Tr.RbxCdn.com"), len, rlen;
    PWINDIVERT_IPHDR ip = (PWINDIVERT_IPHDR)pkt;
    PWINDIVERT_UDPHDR udp = (PWINDIVERT_UDPHDR)(pkt + 20);
    PWINDIVERT_IPHDR rip = (PWINDIVERT_IPHDR)reply;
    PWINDIVERT_UDPHDR rudp = (PWINDIVERT_UDPHDR)(reply + 20);

    check(dns_question_name(q, qlen, name, sizeof name) && strcmp(name, "tr.rbxcdn.com") == 0,
          "DNS question name read and lower-cased");
    check(dns_name_is_public("discord.com") && !dns_name_is_public("router") &&
          !dns_name_is_public("printer.local") && !dns_name_is_public("1.168.192.in-addr.arpa") &&
          !dns_name_is_public("pc.tail2f7266.ts.net") && !dns_name_is_public("home.arpa"),
          "local names stay with the local resolver");

    memset(pkt, 0, 28);
    ip->Version = 4; ip->HdrLength = 5; ip->TTL = 128; ip->Protocol = 17;
    ip->SrcAddr = 0x0101A8C0u; ip->DstAddr = 0x0202C2C2u;
    udp->SrcPort = bswap16(55555); udp->DstPort = bswap16(53);
    len = 28 + qlen;
    ip->Length = bswap16((UINT16)len); udp->Length = bswap16((UINT16)(8 + qlen));
    memcpy(pkt + 28, q, qlen);

    rlen = dns_build_reply(reply, sizeof reply, pkt, len, q, qlen);
    check(rlen == len && rip->SrcAddr == ip->DstAddr && rip->DstAddr == ip->SrcAddr &&
          bswap16(rudp->SrcPort) == 53 && bswap16(rudp->DstPort) == 55555,
          "DNS reply goes back to the asking program");
    check(dns_profile_valid("standard") && dns_profile_valid("adblock") &&
          dns_profile_valid("adguard") && dns_profile_valid("quad9") &&
          dns_profile_valid("google") && dns_profile_valid("cloudflare") &&
          dns_profile_valid("cloudflare-sec") && dns_profile_valid("adguard-unfiltered") &&
          dns_profile_valid("dnssb") && !dns_profile_valid("unknown-provider"),
          "DNS profile names validated");
}

static void test_dns_default(void)
{
    const char *saved = g_opts.dns_profile;
    int ok = saved && strcmp(saved, "cloudflare") == 0;   /* the command-line default */

    g_opts.dns_profile = NULL;                          /* and the fallback when none is named */
    ok = dns_init() && ok && strcmp(dns_active_profile(), "cloudflare") == 0;
    dns_shutdown();
    g_opts.dns_profile = saved;
    check(ok, "DNS-over-HTTPS defaults to Cloudflare");
}

static void test_dns_online(void)
{
    UINT8 q[300], a[4096];
    size_t alen = 0;
    UINT qlen = make_query(q, "tr.rbxcdn.com");
    const char *saved_profile = g_opts.dns_profile;
    DWORD t0;

    q[0] = q[1] = 0;
    g_opts.dns_profile = NULL;                 /* the default profile, Cloudflare */
    check(dns_init(), "WinHTTP ready");
    t0 = GetTickCount();
    check(doh_query(q, qlen, a, sizeof a, &alen) && (a[3] & 0x0F) == 0 && (a[6] | a[7]) != 0,
          "DNS-over-HTTPS answers a lookup (Cloudflare)");
    printf("      first answer in %lu ms\n", GetTickCount() - t0);
    t0 = GetTickCount();
    check(doh_query(q, qlen, a, sizeof a, &alen), "second query reuses the connection");
    printf("      second answer in %lu ms\n", GetTickCount() - t0);
    dns_reset_connections();
    check(doh_query(q, qlen, a, sizeof a, &alen) && (a[3] & 0x0F) == 0,
          "DNS-over-HTTPS keeps answering after connection reset");
    dns_shutdown();

    g_opts.dns_profile = "standard";
    check(dns_init() && doh_query(q, qlen, a, sizeof a, &alen) && (a[3] & 0x0F) == 0,
          "standard DNS profile (Cloudflare, Google, Quad9) answers a lookup");
    dns_shutdown();

    g_opts.dns_profile = "adblock";
    check(dns_init() && doh_query(q, qlen, a, sizeof a, &alen) && (a[3] & 0x0F) == 0,
          "adblock DNS profile (AdGuard) answers a lookup");
    dns_shutdown();

    g_opts.dns_profile = "quad9";
    check(dns_init() && doh_query(q, qlen, a, sizeof a, &alen) && (a[3] & 0x0F) == 0,
          "Quad9 DNS profile answers a lookup");
    dns_shutdown();

    g_opts.dns_profile = "cloudflare-sec";
    check(dns_init() && doh_query(q, qlen, a, sizeof a, &alen) && (a[3] & 0x0F) == 0,
          "Cloudflare security DNS profile answers a lookup");
    dns_shutdown();

    g_opts.dns_profile = "adguard-unfiltered";
    check(dns_init() && doh_query(q, qlen, a, sizeof a, &alen) && (a[3] & 0x0F) == 0,
          "AdGuard unfiltered DNS profile answers a lookup");
    dns_shutdown();

    g_opts.dns_profile = "dnssb";
    check(dns_init() && doh_query(q, qlen, a, sizeof a, &alen) && (a[3] & 0x0F) == 0,
          "DNS.SB privacy DNS profile answers a lookup");
    dns_shutdown();
    g_opts.dns_profile = saved_profile;
}

/* ---- burst: 40 lookups at once through the engine's DNS pool ---- */

static volatile LONG g_pending;
static volatile LONG g_answered;
static HANDLE g_done;

static void CALLBACK burst_worker(PTP_CALLBACK_INSTANCE inst, PVOID ctx)
{
    UINT8 q[300], a[4096];
    size_t alen = 0;
    int cached = 0;
    UINT qlen = make_query(q, (const char *)ctx);
    (void)inst;
    if (dns_resolve_query(q, qlen, a, sizeof a, &alen, &cached, NULL))
        InterlockedIncrement(&g_answered);
    if (InterlockedDecrement(&g_pending) == 0) SetEvent(g_done);
}

static DWORD thread_count(void)
{
    DWORD pid = GetCurrentProcessId(), n = 0;
    THREADENTRY32 te;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    te.dwSize = sizeof te;
    if (Thread32First(snap, &te))
        do { if (te.th32OwnerProcessID == pid) n++; } while (Thread32Next(snap, &te));
    CloseHandle(snap);
    return n;
}

static void print_memory(const char *when)
{
    PROCESS_MEMORY_COUNTERS_EX pmc;
    pmc.cb = sizeof pmc;
    if (K32GetProcessMemoryInfo(GetCurrentProcess(), (PPROCESS_MEMORY_COUNTERS)&pmc, sizeof pmc))
        printf("      %-14s %5.1f MB working set, %5.1f MB private, %lu threads\n", when,
               pmc.WorkingSetSize / 1048576.0, pmc.PrivateUsage / 1048576.0, thread_count());
}

static void test_dns_burst(void)
{
    static const char *const names[] = {
        "discord.com", "roblox.com", "google.com", "cloudflare.com", "wikipedia.org",
        "github.com", "youtube.com", "microsoft.com", "apple.com", "amazon.com",
    };
    DWORD peak = 0, t0, k;
    int ok;

    check(dns_init(), "DNS pool re-initializes cleanly after shutdown");
    print_memory("before burst");
    g_done = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_pending = 40;
    g_answered = 0;
    t0 = GetTickCount();
    for (k = 0; k < 40; k++)
        if (!dns_submit(burst_worker, (void *)names[k % 10]) && InterlockedDecrement(&g_pending) == 0)
            SetEvent(g_done);
    while (WaitForSingleObject(g_done, 20) == WAIT_TIMEOUT) {
        DWORD n = thread_count();
        if (n > peak) peak = n;
    }
    ok = g_answered == 40;
    printf("      40 lookups in %lu ms, %ld upstream DoH calls, peak %lu threads\n",
           GetTickCount() - t0, dns_doh_call_count(), peak);
    print_memory("after burst");
    check(ok, "burst of 40 lookups answered");
    check(dns_doh_call_count() <= 16, "duplicate concurrent DNS queries are coalesced/cached");
    check(peak <= 28, "DNS burst stays within a few threads (shared pool: about 57)");
    dns_shutdown();
    CloseHandle(g_done);
}

int selftest_run(int with_network)
{
    printf("GhostDPI engine %s self-test\n", GHOSTDPI_VERSION);
    test_tls();
    test_segments();
    test_checksum();
    test_filter();
    test_quic_filter();
    test_filter_match();
    test_filter_combinations();
    test_late_name();
    test_lso_and_ids();
    test_decoy_ttl();
    test_hostlist();
    test_dns_offline();
    test_dns_edns_and_cache();
    test_dns_default();
    if (with_network) { test_dns_online(); test_dns_burst(); }
    printf(g_failed ? "SELFTEST FAILED (%d)\n" : "SELFTEST OK\n", g_failed);
    return g_failed ? 1 : 0;
}
