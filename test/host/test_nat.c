#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "nat.h"
#include "pktutil.h"

#define BUFSZ 2048
#define TUN 0x0a400002u // 10.64.0.2
#define WAN 0xc0a82a81u // 192.168.42.129
#define WAN2 0xc0a82a82u
#define REM 0x08080808u
#define RTR 0x0a0a0a01u
#define NIL 0xffffu
#define T_MTU 1340
#define T_MSS 1300
#define SYN 0x02
#define ACK 0x10
#define FIN 0x01
#define RST 0x04

static unsigned checks;
#define CHECK(c) \
	do { \
		checks++; \
		if (!(c)) { \
			printf("nat: FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); \
			exit(1); \
		} \
	} while (0)

static nat_t nat;
static uint64_t n_out, n_in;
static uint32_t rnd_state;
static bool rnd_stuck; // the generator returns 0 forever, so every random port is 32768

static uint32_t test_rnd(void *ctx)
{
	(void)ctx;
	if (rnd_stuck)
		return 0;
	rnd_state ^= rnd_state << 13;
	rnd_state ^= rnd_state >> 17;
	rnd_state ^= rnd_state << 5;
	return rnd_state;
}

static void reset(void)
{
	nat_cfg_t cfg = { .tun_src = TUN, .tun_mtu = T_MTU, .mss = T_MSS, .rnd = test_rnd, .rnd_ctx = NULL };
	rnd_state = 0x2545f491u;
	rnd_stuck = false;
	nat_init(&nat, &cfg);
	nat_set_wan(&nat, WAN);
	n_out = n_in = 0;
}

static int out_cap(uint8_t *b, size_t *len, size_t cap, uint32_t now)
{
	n_out++;
	return nat_out(&nat, b, len, cap, now);
}
static int in_cap(uint8_t *b, size_t *len, size_t cap, uint32_t now)
{
	n_in++;
	return nat_in(&nat, b, len, cap, now);
}
static int out(uint8_t *b, size_t *len, uint32_t now) { return out_cap(b, len, BUFSZ, now); }
static int in(uint8_t *b, size_t *len, uint32_t now) { return in_cap(b, len, BUFSZ, now); }

// Packet builders. Checksums here are always computed from scratch, never incrementally.

static size_t ihl_of(const uint8_t *b) { return (size_t)(b[0] & 15) * 4; }

// Transport checksum over the packet as it stands, checksum field included: 0 means it verifies.
static uint16_t l4_sum(const uint8_t *b)
{
	size_t ihl = ihl_of(b), l4len = rd16(b + 2) - ihl;
	uint32_t s = 0;
	if (b[9] != 1) {
		s = csum_add(0, b + 12, 8);
		s += b[9];
		s += (uint32_t)l4len;
	}
	return csum_fold(csum_add(s, b + ihl, l4len));
}

static void ip_fix(uint8_t *b)
{
	wr16(b + 10, 0);
	wr16(b + 10, csum_fold(csum_add(0, b, ihl_of(b))));
}

static void l4_fix(uint8_t *b)
{
	uint8_t *ck = b + ihl_of(b) + (b[9] == 6 ? 16 : b[9] == 17 ? 6 : 2);
	uint16_t c;
	wr16(ck, 0);
	c = l4_sum(b);
	wr16(ck, (b[9] == 17 && c == 0) ? 0xffff : c);
}

static bool ip_ok(const uint8_t *b, size_t len)
{
	return len >= 20 && (b[0] >> 4) == 4 && rd16(b + 2) == len && csum_fold(csum_add(0, b, ihl_of(b))) == 0;
}

static bool l4_ok(const uint8_t *b) { return l4_sum(b) == 0; }

static void fill(uint8_t *p, size_t n)
{
	for (size_t i = 0; i < n; i++)
		p[i] = (uint8_t)(i * 7 + 3);
}

static void mk_ip(uint8_t *b, uint8_t proto, uint32_t src, uint32_t dst, size_t l4len)
{
	memset(b, 0, 20);
	b[0] = 0x45;
	wr16(b + 2, (uint16_t)(20 + l4len));
	wr16(b + 4, 0x1234);
	wr16(b + 6, 0x4000);
	b[8] = 64;
	b[9] = proto;
	wr32(b + 12, src);
	wr32(b + 16, dst);
}

static size_t finish(uint8_t *b)
{
	l4_fix(b);
	ip_fix(b);
	return rd16(b + 2);
}

static size_t mk_udp(uint8_t *b, uint32_t src, uint16_t sp, uint32_t dst, uint16_t dp, size_t pay)
{
	mk_ip(b, 17, src, dst, 8 + pay);
	wr16(b + 20, sp);
	wr16(b + 22, dp);
	wr16(b + 24, (uint16_t)(8 + pay));
	fill(b + 28, pay);
	return finish(b);
}

// optlen must be a multiple of 4.
static size_t mk_tcp(uint8_t *b, uint32_t src, uint16_t sp, uint32_t dst, uint16_t dp, uint8_t flags,
		     const uint8_t *opt, size_t optlen, size_t pay)
{
	mk_ip(b, 6, src, dst, 20 + optlen + pay);
	memset(b + 20, 0, 20);
	wr16(b + 20, sp);
	wr16(b + 22, dp);
	wr32(b + 24, 0x01020304);
	wr32(b + 28, 0x0a0b0c0d);
	b[32] = (uint8_t)(((20 + optlen) / 4) << 4);
	b[33] = flags;
	wr16(b + 34, 0xffff);
	if (optlen)
		memcpy(b + 40, opt, optlen);
	fill(b + 40 + optlen, pay);
	return finish(b);
}

static size_t mk_echo(uint8_t *b, uint32_t src, uint32_t dst, uint8_t type, uint16_t id, size_t pay)
{
	mk_ip(b, 1, src, dst, 8 + pay);
	memset(b + 20, 0, 8);
	b[20] = type;
	wr16(b + 24, id);
	wr16(b + 26, 1);
	fill(b + 28, pay);
	return finish(b);
}

static size_t mk_err(uint8_t *b, uint32_t src, uint32_t dst, uint8_t type, uint8_t code, const uint8_t *quote,
		     size_t qlen)
{
	mk_ip(b, 1, src, dst, 8 + qlen);
	memset(b + 20, 0, 8);
	b[20] = type;
	b[21] = code;
	memcpy(b + 28, quote, qlen);
	return finish(b);
}

// Inserts four bytes of NOP options after the fixed IP header.
static size_t add_ip_opts(uint8_t *b, size_t len)
{
	memmove(b + 24, b + 20, len - 20);
	memset(b + 20, 1, 4);
	b[0] = 0x46;
	wr16(b + 2, (uint16_t)(len + 4));
	ip_fix(b);
	return len + 4;
}

// Walks the whole table through its public layout: every used entry is on both chains, the rest on the free list.
static void integrity(void)
{
	const nat_stats_t *s = nat_stats(&nat);
	unsigned used = 0, nfree = 0, linked[2] = { 0, 0 };
	bool ok = true;
	for (unsigned i = 0; i < NAT_MAX_FLOWS; i++)
		used += nat.flows[i].proto != 0;
	for (uint16_t idx = nat.free_head; idx != NIL && nfree <= NAT_MAX_FLOWS; idx = nat.flows[idx].next[NAT_TUN]) {
		ok = ok && idx < NAT_MAX_FLOWS && nat.flows[idx].proto == 0;
		if (!ok)
			break;
		nfree++;
	}
	for (int side = 0; side < 2 && ok; side++) {
		for (uint32_t b = 0; b < NAT_MAX_FLOWS && ok; b++) {
			unsigned depth = 0;
			for (uint16_t idx = nat.head[side][b]; idx != NIL && ok; idx = nat.flows[idx].next[side]) {
				const nat_flow_t *f = idx < NAT_MAX_FLOWS ? &nat.flows[idx] : NULL;
				ok = f && f->proto != 0 && ++depth <= NAT_CHAIN_MAX &&
				     nat_hash(&nat, side, f->proto, f->port[side], f->remote, f->rport) == b;
				linked[side]++;
			}
		}
	}
	CHECK(ok);
	CHECK(used == s->flows_active);
	CHECK(nfree == NAT_MAX_FLOWS - used);
	CHECK(linked[NAT_TUN] == used && linked[NAT_WAN] == used);
	CHECK(s->out_pkts + s->drop_out == n_out);
	CHECK(s->in_pkts + s->drop_in == n_in);
	CHECK(s->flows_created >= s->flows_active + s->flows_evicted);
}

static void test_udp(void)
{
	uint8_t b[BUFSZ], orig[BUFSZ];
	const nat_stats_t *s = nat_stats(&nat);
	size_t len;

	reset();
	len = mk_udp(b, TUN, 5000, REM, 53, 33);
	memcpy(orig, b, len);
	CHECK(out(b, &len, 1000) == NAT_FWD);
	CHECK(len == 61 && ip_ok(b, len) && l4_ok(b));
	CHECK(rd32(b + 12) == WAN && rd32(b + 16) == REM);
	CHECK(rd16(b + 20) == 5000 && rd16(b + 22) == 53);
	CHECK(b[8] == 63);
	CHECK(memcmp(b + 28, orig + 28, 33) == 0);

	len = mk_udp(b, REM, 53, WAN, 5000, 100);
	memcpy(orig, b, len);
	CHECK(in(b, &len, 1010) == NAT_FWD);
	CHECK(len == 128 && ip_ok(b, len) && l4_ok(b));
	CHECK(rd32(b + 12) == REM && rd32(b + 16) == TUN);
	CHECK(rd16(b + 20) == 53 && rd16(b + 22) == 5000);
	CHECK(b[8] == 63);
	CHECK(memcmp(b + 28, orig + 28, 100) == 0);
	CHECK(s->out_pkts == 1 && s->out_bytes == 61 && s->in_pkts == 1 && s->in_bytes == 128);
	CHECK(s->flows_created == 1 && s->flows_active == 1);

	// A zero UDP checksum means none and must stay zero in both directions.
	len = mk_udp(b, TUN, 5000, REM, 53, 10);
	wr16(b + 26, 0);
	CHECK(out(b, &len, 1020) == NAT_FWD);
	CHECK(rd16(b + 26) == 0 && ip_ok(b, len) && rd32(b + 12) == WAN);
	len = mk_udp(b, REM, 53, WAN, 5000, 10);
	wr16(b + 26, 0);
	CHECK(in(b, &len, 1020) == NAT_FWD);
	CHECK(rd16(b + 26) == 0 && ip_ok(b, len) && rd32(b + 16) == TUN);

	// Bytes after the IP total length are not part of the packet.
	len = mk_udp(b, TUN, 5000, REM, 53, 10) + 7;
	CHECK(out(b, &len, 1030) == NAT_FWD);
	CHECK(len == 38 && ip_ok(b, len) && l4_ok(b));

	// IP options from the tunnel are carried along untouched.
	len = add_ip_opts(b, mk_udp(b, TUN, 5001, REM, 53, 10));
	CHECK(out(b, &len, 1040) == NAT_FWD);
	CHECK(len == 42 && ip_ok(b, len) && l4_ok(b) && rd32(b + 12) == WAN && rd16(b + 24) == 5001 && b[20] == 1);
	// From the phone they are not: options would enter the tunnel.
	len = add_ip_opts(b, mk_udp(b, REM, 53, WAN, 5001, 10));
	CHECK(in(b, &len, 1040) == NAT_DROP);
	len = mk_udp(b, REM, 53, WAN, 5001, 10);
	CHECK(in(b, &len, 1041) == NAT_FWD);
	CHECK(s->flows_active == 2);
	integrity();
}

static void test_unsolicited(void)
{
	uint8_t b[BUFSZ], q[BUFSZ];
	const nat_stats_t *s = nat_stats(&nat);
	size_t len;

	reset();
	len = mk_udp(b, REM, 53, WAN, 5000, 10);
	CHECK(in(b, &len, 0) == NAT_DROP);
	len = mk_tcp(b, REM, 80, WAN, 6000, SYN, NULL, 0, 0);
	CHECK(in(b, &len, 0) == NAT_DROP);
	len = mk_tcp(b, REM, 80, WAN, 6000, SYN | ACK, NULL, 0, 0);
	CHECK(in(b, &len, 0) == NAT_DROP);
	len = mk_tcp(b, REM, 80, WAN, 6000, ACK, NULL, 0, 20);
	CHECK(in(b, &len, 0) == NAT_DROP);
	len = mk_echo(b, REM, WAN, 0, 7, 10);
	CHECK(in(b, &len, 0) == NAT_DROP);
	len = mk_echo(b, REM, WAN, 8, 7, 10);
	CHECK(in(b, &len, 0) == NAT_DROP);
	mk_udp(q, WAN, 5000, REM, 53, 10);
	len = mk_err(b, REM, WAN, 5, 1, q, 28);
	CHECK(in(b, &len, 0) == NAT_DROP);
	len = mk_err(b, REM, WAN, 3, 3, q, 28);
	CHECK(in(b, &len, 0) == NAT_DROP);
	CHECK(s->drop_unsolicited == 8 && s->drop_in == 8 && s->in_pkts == 0 && s->flows_active == 0);

	// A flow lets in only its own remote address and port.
	len = mk_udp(b, TUN, 5000, REM, 53, 10);
	CHECK(out(b, &len, 0) == NAT_FWD);
	len = mk_udp(b, REM, 54, WAN, 5000, 10);
	CHECK(in(b, &len, 0) == NAT_DROP);
	len = mk_udp(b, REM + 1, 53, WAN, 5000, 10);
	CHECK(in(b, &len, 0) == NAT_DROP);
	len = mk_udp(b, REM, 53, WAN, 5001, 10);
	CHECK(in(b, &len, 0) == NAT_DROP);
	len = mk_tcp(b, REM, 53, WAN, 5000, SYN | ACK, NULL, 0, 0);
	CHECK(in(b, &len, 0) == NAT_DROP);
	CHECK(s->drop_unsolicited == 12);
	len = mk_udp(b, REM, 53, WAN2, 5000, 10);
	CHECK(in(b, &len, 0) == NAT_DROP);
	CHECK(s->drop_unsolicited == 12 && s->drop_in == 13);
	integrity();
}

static uint16_t mss_at(const uint8_t *b, size_t optoff) { return rd16(b + 40 + optoff + 2); }

static void test_tcp(void)
{
	static const uint8_t mss1460[4] = { 2, 4, 0x05, 0xb4 }, mss1200[4] = { 2, 4, 0x04, 0xb0 };
	static const uint8_t odd[8] = { 1, 2, 4, 0x05, 0xb4, 1, 1, 0 };
	static const uint8_t many[20] = { 4, 2, 8, 10, 1, 2, 3, 4, 5, 6, 7, 8, 1, 3, 3, 7, 2, 4, 0xff, 0xff };
	static const uint8_t nonsyn[] = { ACK, SYN | ACK, FIN, FIN | ACK, RST, SYN | FIN, SYN | RST, 0 };
	uint8_t b[BUFSZ];
	const nat_stats_t *s = nat_stats(&nat);
	size_t len;

	reset();
	for (size_t i = 0; i < sizeof nonsyn; i++) {
		len = mk_tcp(b, TUN, 6000, REM, 80, nonsyn[i], NULL, 0, 0);
		CHECK(out(b, &len, 0) == NAT_DROP);
	}
	CHECK(s->flows_created == 0 && s->drop_out == sizeof nonsyn);

	len = mk_tcp(b, TUN, 6000, REM, 80, SYN, mss1460, 4, 0);
	CHECK(out(b, &len, 0) == NAT_FWD);
	CHECK(len == 44 && ip_ok(b, len) && l4_ok(b));
	CHECK(mss_at(b, 0) == T_MSS);
	CHECK(rd32(b + 12) == WAN && rd16(b + 20) == 6000 && rd16(b + 22) == 80 && b[8] == 63);
	CHECK(s->flows_created == 1);

	len = mk_tcp(b, REM, 80, WAN, 6000, SYN | ACK, mss1460, 4, 0);
	CHECK(in(b, &len, 10) == NAT_FWD);
	CHECK(len == 44 && ip_ok(b, len) && l4_ok(b));
	CHECK(mss_at(b, 0) == T_MSS);
	CHECK(rd32(b + 16) == TUN && rd16(b + 20) == 80 && rd16(b + 22) == 6000 && b[8] == 63);

	// Data both ways on the established flow.
	len = mk_tcp(b, TUN, 6000, REM, 80, ACK, NULL, 0, 301);
	CHECK(out(b, &len, 20) == NAT_FWD);
	CHECK(ip_ok(b, len) && l4_ok(b) && rd32(b + 12) == WAN);
	len = mk_tcp(b, REM, 80, WAN, 6000, ACK, NULL, 0, 1200);
	CHECK(in(b, &len, 20) == NAT_FWD);
	CHECK(ip_ok(b, len) && l4_ok(b) && rd32(b + 16) == TUN && rd16(b + 22) == 6000);

	// An MSS under the ceiling is left alone.
	len = mk_tcp(b, TUN, 6001, REM, 80, SYN, mss1200, 4, 0);
	CHECK(out(b, &len, 30) == NAT_FWD);
	CHECK(mss_at(b, 0) == 1200 && l4_ok(b) && ip_ok(b, len));
	len = mk_tcp(b, REM, 80, WAN, 6001, SYN | ACK, mss1200, 4, 0);
	CHECK(in(b, &len, 30) == NAT_FWD);
	CHECK(mss_at(b, 0) == 1200 && l4_ok(b) && ip_ok(b, len));

	// MSS at an odd offset straddles two checksum words.
	len = mk_tcp(b, TUN, 6002, REM, 80, SYN, odd, 8, 0);
	CHECK(out(b, &len, 40) == NAT_FWD);
	CHECK(mss_at(b, 1) == T_MSS && l4_ok(b) && ip_ok(b, len));
	len = mk_tcp(b, REM, 80, WAN, 6002, SYN | ACK, odd, 8, 0);
	CHECK(in(b, &len, 40) == NAT_FWD);
	CHECK(mss_at(b, 1) == T_MSS && l4_ok(b) && ip_ok(b, len));

	// MSS behind other options.
	len = mk_tcp(b, TUN, 6003, REM, 80, SYN, many, 20, 0);
	CHECK(out(b, &len, 50) == NAT_FWD);
	CHECK(mss_at(b, 16) == T_MSS && l4_ok(b) && ip_ok(b, len));
	CHECK(memcmp(b + 40, many, 16) == 0);

	// Options are read on SYNs only.
	len = mk_tcp(b, TUN, 6000, REM, 80, ACK, (const uint8_t[]){ 8, 0, 0, 0 }, 4, 0);
	CHECK(out(b, &len, 60) == NAT_FWD);
	CHECK(l4_ok(b) && ip_ok(b, len));
	integrity();
}

static void test_tcp_bad_options(void)
{
	static const uint8_t bad[][8] = {
		{ 8, 0, 0, 0, 0, 0, 0, 0 },        // length 0
		{ 8, 1, 0, 0, 0, 0, 0, 0 },        // length 1
		{ 1, 1, 1, 1, 2, 6, 0x05, 0xb4 },  // runs past the header
		{ 1, 1, 1, 1, 1, 1, 1, 2 },        // kind without a length byte
		{ 2, 3, 0x01, 0x01, 0, 0, 0, 0 },  // MSS one byte short
		{ 2, 6, 0x05, 0xb4, 0, 0, 0, 0 },  // MSS two bytes long
		{ 2, 4, 0x05, 0xb4, 3, 9, 0, 0 },  // second option runs past the header
	};
	static const uint8_t eol[8] = { 0, 2, 9, 0x05, 0xb4, 8, 0, 0 };
	uint8_t b[BUFSZ];
	const nat_stats_t *s = nat_stats(&nat);
	size_t len;

	reset();
	len = mk_tcp(b, TUN, 6000, REM, 80, SYN, NULL, 0, 0);
	CHECK(out(b, &len, 0) == NAT_FWD);
	for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
		len = mk_tcp(b, TUN, (uint16_t)(6100 + i), REM, 80, SYN, bad[i], 8, 0);
		CHECK(out(b, &len, 0) == NAT_DROP);
		len = mk_tcp(b, REM, 80, WAN, 6000, SYN | ACK, bad[i], 8, 0);
		CHECK(in(b, &len, 0) == NAT_DROP);
	}
	CHECK(s->flows_created == 1 && s->in_pkts == 0);
	// Nothing after end-of-options is read.
	len = mk_tcp(b, TUN, 6200, REM, 80, SYN, eol, 8, 0);
	CHECK(out(b, &len, 0) == NAT_FWD);
	CHECK(memcmp(b + 40, eol, 8) == 0 && l4_ok(b));
	integrity();
}

// Finds n UDP source ports below 32768 whose key towards REM:53 lands in one bucket of the given side.
static void same_bucket(int side, uint16_t *ports, unsigned n)
{
	static uint16_t count[NAT_MAX_FLOWS];
	uint32_t target = NAT_MAX_FLOWS;
	unsigned found = 0;
	memset(count, 0, sizeof count);
	for (uint32_t p = 1; p < 32768 && target == NAT_MAX_FLOWS; p++) {
		uint32_t h = nat_hash(&nat, side, 17, (uint16_t)p, REM, 53);
		if (++count[h] == n)
			target = h;
	}
	CHECK(target != NAT_MAX_FLOWS);
	for (uint32_t p = 1; found < n; p++)
		if (nat_hash(&nat, side, 17, (uint16_t)p, REM, 53) == target)
			ports[found++] = (uint16_t)p;
}

// A second flow can only want a taken wan port after an earlier flow was moved off its own port, and that happens
// when its wan chain is full. Fill one wan bucket to get there.
static void test_port_collision(void)
{
	uint16_t ports[NAT_CHAIN_MAX + 1], wports[NAT_CHAIN_MAX + 2], moved, moved2;
	uint8_t b[BUFSZ], q[BUFSZ];
	const nat_stats_t *s = nat_stats(&nat);
	size_t len;

	reset();
	same_bucket(NAT_WAN, ports, NAT_CHAIN_MAX + 1);

	for (unsigned i = 0; i < NAT_CHAIN_MAX; i++) {
		len = mk_udp(b, TUN, ports[i], REM, 53, 10);
		CHECK(out(b, &len, 0) == NAT_FWD);
		wports[i] = rd16(b + 20);
		CHECK(wports[i] == ports[i]);
	}
	len = mk_udp(b, TUN, ports[NAT_CHAIN_MAX], REM, 53, 10);
	CHECK(out(b, &len, 0) == NAT_FWD);
	moved = rd16(b + 20);
	CHECK(moved != ports[NAT_CHAIN_MAX] && moved >= 32768 && moved <= 60999);
	CHECK(ip_ok(b, len) && l4_ok(b));
	wports[NAT_CHAIN_MAX] = moved;

	// This flow's own port is the wan port the previous flow was given.
	len = mk_udp(b, TUN, moved, REM, 53, 10);
	CHECK(out(b, &len, 0) == NAT_FWD);
	moved2 = rd16(b + 20);
	CHECK(moved2 != moved && moved2 >= 32768 && moved2 <= 60999);
	CHECK(ip_ok(b, len) && l4_ok(b));
	wports[NAT_CHAIN_MAX + 1] = moved2;
	for (unsigned i = 0; i < NAT_CHAIN_MAX + 2; i++)
		for (unsigned j = 0; j < i; j++)
			CHECK(wports[i] != wports[j]);
	CHECK(s->flows_active == NAT_CHAIN_MAX + 2);

	len = mk_udp(b, REM, 53, WAN, moved, 10);
	CHECK(in(b, &len, 1) == NAT_FWD);
	CHECK(rd16(b + 22) == ports[NAT_CHAIN_MAX] && rd32(b + 16) == TUN && ip_ok(b, len) && l4_ok(b));
	len = mk_udp(b, REM, 53, WAN, moved2, 10);
	CHECK(in(b, &len, 1) == NAT_FWD);
	CHECK(rd16(b + 22) == moved && rd32(b + 16) == TUN && ip_ok(b, len) && l4_ok(b));
	for (unsigned i = 0; i < NAT_CHAIN_MAX; i++) {
		len = mk_udp(b, REM, 53, WAN, ports[i], 10);
		CHECK(in(b, &len, 1) == NAT_FWD);
		CHECK(rd16(b + 22) == ports[i]);
	}
	// The moved flow keeps its wan port on later packets.
	len = mk_udp(b, TUN, ports[NAT_CHAIN_MAX], REM, 53, 10);
	CHECK(out(b, &len, 2) == NAT_FWD);
	CHECK(rd16(b + 20) == moved);

	// An ICMP error quoting a moved flow gets the tunnel port back inside the quote.
	mk_udp(q, WAN, moved2, REM, 53, 10);
	len = mk_err(b, RTR, WAN, 3, 3, q, 28);
	CHECK(in(b, &len, 3) == NAT_FWD);
	CHECK(rd32(b + 16) == TUN && rd32(b + 28 + 12) == TUN && rd16(b + 28 + 20) == moved);
	CHECK(ip_ok(b, len) && l4_ok(b) && csum_fold(csum_add(0, b + 28, 20)) == 0);
	integrity();
}

// The two ways a new flow is refused although the table has room.
static void test_chain_full(void)
{
	uint16_t ports[NAT_CHAIN_MAX + 1];
	uint8_t b[BUFSZ];
	const nat_stats_t *s = nat_stats(&nat);
	size_t len;

	// Full tunnel-side chain.
	reset();
	same_bucket(NAT_TUN, ports, NAT_CHAIN_MAX + 1);
	for (unsigned i = 0; i < NAT_CHAIN_MAX; i++) {
		len = mk_udp(b, TUN, ports[i], REM, 53, 10);
		CHECK(out(b, &len, 0) == NAT_FWD);
	}
	len = mk_udp(b, TUN, ports[NAT_CHAIN_MAX], REM, 53, 10);
	CHECK(out(b, &len, 0) == NAT_DROP);
	CHECK(s->drop_full == 1 && s->flows_active == NAT_CHAIN_MAX && s->flows_created == NAT_CHAIN_MAX);
	integrity();

	// Full wan-side chain and a generator that only ever offers a port already in use.
	reset();
	same_bucket(NAT_WAN, ports, NAT_CHAIN_MAX + 1);
	for (unsigned i = 0; i < NAT_CHAIN_MAX; i++) {
		len = mk_udp(b, TUN, ports[i], REM, 53, 10);
		CHECK(out(b, &len, 0) == NAT_FWD);
	}
	len = mk_udp(b, TUN, 32768, REM, 53, 10);
	CHECK(out(b, &len, 0) == NAT_FWD);
	CHECK(rd16(b + 20) == 32768);
	rnd_stuck = true;
	len = mk_udp(b, TUN, ports[NAT_CHAIN_MAX], REM, 53, 10);
	CHECK(out(b, &len, 0) == NAT_DROP);
	rnd_stuck = false;
	CHECK(s->drop_full == 1 && s->flows_active == NAT_CHAIN_MAX + 1 && s->flows_created == NAT_CHAIN_MAX + 1);
	integrity();
	len = mk_udp(b, TUN, ports[NAT_CHAIN_MAX], REM, 53, 10);
	CHECK(out(b, &len, 0) == NAT_FWD);
	CHECK(s->flows_active == NAT_CHAIN_MAX + 2);
	integrity();
}

// Two flows that share a tunnel-side chain and differ in a single key field must stay two flows.
static void test_key_fields(void)
{
	uint8_t b[BUFSZ];
	const nat_stats_t *s = nat_stats(&nat);
	uint32_t h, v;
	size_t len;

	// Remote port.
	reset();
	h = nat_hash(&nat, NAT_TUN, 17, 5000, REM, 53);
	for (v = 54; v < 65536 && nat_hash(&nat, NAT_TUN, 17, 5000, REM, (uint16_t)v) != h; v++)
		;
	CHECK(v < 65536);
	len = mk_udp(b, TUN, 5000, REM, 53, 10);
	CHECK(out(b, &len, 0) == NAT_FWD);
	len = mk_udp(b, TUN, 5000, REM, (uint16_t)v, 10);
	CHECK(out(b, &len, 0) == NAT_FWD);
	CHECK(s->flows_created == 2);
	len = mk_udp(b, REM, (uint16_t)v, WAN, 5000, 10);
	CHECK(in(b, &len, 0) == NAT_FWD);
	len = mk_udp(b, REM, 53, WAN, 5000, 10);
	CHECK(in(b, &len, 0) == NAT_FWD);

	// Remote address.
	reset();
	h = nat_hash(&nat, NAT_TUN, 17, 5000, REM, 53);
	for (v = 1; v < 1000000 && nat_hash(&nat, NAT_TUN, 17, 5000, REM + v, 53) != h; v++)
		;
	CHECK(v < 1000000);
	len = mk_udp(b, TUN, 5000, REM, 53, 10);
	CHECK(out(b, &len, 0) == NAT_FWD);
	len = mk_udp(b, TUN, 5000, REM + v, 53, 10);
	CHECK(out(b, &len, 0) == NAT_FWD);
	CHECK(s->flows_created == 2);
	len = mk_udp(b, REM + v, 53, WAN, 5000, 10);
	CHECK(in(b, &len, 0) == NAT_FWD);

	// Protocol: a UDP flow and a TCP SYN with the same addresses and ports.
	reset();
	for (v = 1; v < 65536; v++)
		if (nat_hash(&nat, NAT_TUN, 17, (uint16_t)v, REM, 53) == nat_hash(&nat, NAT_TUN, 6, (uint16_t)v, REM, 53))
			break;
	CHECK(v < 65536);
	len = mk_udp(b, TUN, (uint16_t)v, REM, 53, 10);
	CHECK(out(b, &len, 0) == NAT_FWD);
	len = mk_tcp(b, TUN, (uint16_t)v, REM, 53, ACK, NULL, 0, 0);
	CHECK(out(b, &len, 0) == NAT_DROP);
	len = mk_tcp(b, TUN, (uint16_t)v, REM, 53, SYN, NULL, 0, 0);
	CHECK(out(b, &len, 0) == NAT_FWD);
	CHECK(s->flows_created == 2);
	integrity();
}

// The payload word that makes the UDP checksum of the packet in b come out as zero.
static uint16_t udp_zero_word(uint8_t *b)
{
	wr16(b + 28, 0);
	wr16(b + 26, 0);
	return l4_sum(b);
}

// A UDP checksum that works out to zero goes on the wire as 0xffff, because zero means there is none.
static void test_udp_zero_sum(void)
{
	uint8_t b[BUFSZ], w[BUFSZ];
	size_t len;

	reset();
	mk_udp(w, WAN, 5000, REM, 53, 10);
	len = mk_udp(b, TUN, 5000, REM, 53, 10);
	wr16(b + 28, udp_zero_word(w));
	finish(b);
	CHECK(out(b, &len, 0) == NAT_FWD);
	CHECK(rd16(b + 26) == 0xffff && l4_ok(b) && ip_ok(b, len));

	mk_udp(w, REM, 53, TUN, 5000, 10);
	len = mk_udp(b, REM, 53, WAN, 5000, 10);
	wr16(b + 28, udp_zero_word(w));
	finish(b);
	CHECK(in(b, &len, 0) == NAT_FWD);
	CHECK(rd16(b + 26) == 0xffff && l4_ok(b) && ip_ok(b, len));
	integrity();
}

static void test_echo(void)
{
	uint8_t b[BUFSZ];
	const nat_stats_t *s = nat_stats(&nat);
	size_t len;

	reset();
	len = mk_echo(b, TUN, REM, 8, 0x1234, 56);
	CHECK(out(b, &len, 0) == NAT_FWD);
	CHECK(len == 84 && ip_ok(b, len) && l4_ok(b));
	CHECK(rd32(b + 12) == WAN && b[20] == 8 && rd16(b + 24) == 0x1234 && b[8] == 63);
	len = mk_echo(b, REM, WAN, 0, 0x1234, 56);
	CHECK(in(b, &len, 5) == NAT_FWD);
	CHECK(len == 84 && ip_ok(b, len) && l4_ok(b));
	CHECK(rd32(b + 16) == TUN && b[20] == 0 && rd16(b + 24) == 0x1234 && b[8] == 63);
	CHECK(s->flows_active == 1);

	len = mk_echo(b, REM, WAN, 0, 0x1235, 56);
	CHECK(in(b, &len, 5) == NAT_DROP);
	len = mk_echo(b, REM + 1, WAN, 0, 0x1234, 56);
	CHECK(in(b, &len, 5) == NAT_DROP);
	// The flow lets in echo replies, not requests or other types carrying its id.
	len = mk_echo(b, REM, WAN, 8, 0x1234, 56);
	CHECK(in(b, &len, 5) == NAT_DROP);
	len = mk_echo(b, REM, WAN, 0, 0x1234, 56);
	b[21] = 1;
	finish(b);
	CHECK(in(b, &len, 5) == NAT_DROP);
	len = mk_echo(b, REM, WAN, 14, 0x1234, 56);
	CHECK(in(b, &len, 5) == NAT_DROP);
	CHECK(s->drop_unsolicited == 5 && s->in_pkts == 1);

	// Only echo requests leave the tunnel.
	len = mk_echo(b, TUN, REM, 0, 0x1234, 56);
	CHECK(out(b, &len, 5) == NAT_DROP);
	len = mk_echo(b, TUN, REM, 8, 0x1234, 56);
	b[21] = 1;
	finish(b);
	CHECK(out(b, &len, 5) == NAT_DROP);
	len = mk_echo(b, TUN, REM, 3, 0x1234, 56);
	CHECK(out(b, &len, 5) == NAT_DROP);
	len = mk_echo(b, TUN, REM, 13, 0x1234, 12);
	CHECK(out(b, &len, 5) == NAT_DROP);
	CHECK(s->flows_created == 1);
	integrity();
}

// Sends orig from the tunnel, quotes qlen bytes of what went out in an ICMP error and checks what comes back in.
static void err_roundtrip(uint8_t *orig, size_t olen, uint8_t type, uint8_t code, size_t qlen)
{
	uint8_t w[BUFSZ], b[BUFSZ], want[BUFSZ];
	size_t wlen = olen, len;

	memcpy(w, orig, olen);
	CHECK(out(w, &wlen, 100) == NAT_FWD);
	len = mk_err(b, RTR, WAN, type, code, w, qlen);
	CHECK(in(b, &len, 200) == NAT_FWD);
	CHECK(len == 28 + qlen && ip_ok(b, len) && l4_ok(b));
	CHECK(rd32(b + 12) == RTR && rd32(b + 16) == TUN && b[8] == 63);
	CHECK(b[20] == type && b[21] == code);
	CHECK(csum_fold(csum_add(0, b + 28, 20)) == 0);
	// The quote is the tunnel's own packet again, one hop older.
	memcpy(want, orig, olen);
	want[8]--;
	ip_fix(want);
	CHECK(memcmp(b + 28, want, qlen) == 0);
}

static void test_icmp_error(void)
{
	uint8_t b[BUFSZ], o[BUFSZ], w[BUFSZ];
	const nat_stats_t *s = nat_stats(&nat);
	size_t len, olen;

	reset();
	olen = mk_udp(o, TUN, 5000, REM, 53, 40);
	err_roundtrip(o, olen, 3, 3, 28);
	err_roundtrip(o, olen, 3, 3, olen);
	olen = mk_tcp(o, TUN, 6000, REM, 80, SYN, NULL, 0, 0);
	err_roundtrip(o, olen, 11, 0, 40);
	olen = mk_tcp(o, TUN, 6001, REM, 80, SYN, NULL, 0, 0);
	err_roundtrip(o, olen, 3, 1, 28);
	olen = mk_echo(o, TUN, REM, 8, 77, 20);
	err_roundtrip(o, olen, 12, 0, 28);
	CHECK(s->flows_active == 4 && s->in_pkts == 5);

	// The UDP flow as the wan side sees it.
	mk_udp(w, WAN, 5000, REM, 53, 40);
	len = mk_err(b, RTR, WAN, 3, 3, w, 28);
	CHECK(in(b, &len, 300) == NAT_FWD);

	wr16(w + 20, 5001);
	len = mk_err(b, RTR, WAN, 3, 3, w, 28);
	CHECK(in(b, &len, 300) == NAT_DROP);
	mk_udp(w, WAN, 5000, REM, 54, 40);
	len = mk_err(b, RTR, WAN, 3, 3, w, 28);
	CHECK(in(b, &len, 300) == NAT_DROP);
	mk_udp(w, WAN, 5000, REM + 1, 53, 40);
	len = mk_err(b, RTR, WAN, 3, 3, w, 28);
	CHECK(in(b, &len, 300) == NAT_DROP);
	mk_udp(w, WAN2, 5000, REM, 53, 40);
	len = mk_err(b, RTR, WAN, 3, 3, w, 28);
	CHECK(in(b, &len, 300) == NAT_DROP);
	mk_udp(w, TUN, 5000, REM, 53, 40);
	len = mk_err(b, RTR, WAN, 3, 3, w, 28);
	CHECK(in(b, &len, 300) == NAT_DROP);
	mk_tcp(w, WAN, 5000, REM, 53, SYN, NULL, 0, 0);
	len = mk_err(b, RTR, WAN, 3, 3, w, 28);
	CHECK(in(b, &len, 300) == NAT_DROP);
	// Only unreachable, time exceeded and parameter problem are translated, even when the quote matches.
	mk_udp(w, WAN, 5000, REM, 53, 40);
	len = mk_err(b, RTR, WAN, 5, 1, w, 28);
	CHECK(in(b, &len, 300) == NAT_DROP);
	len = mk_err(b, RTR, WAN, 4, 0, w, 28);
	CHECK(in(b, &len, 300) == NAT_DROP);
	// Echo reply quoted instead of the request the flow sent.
	mk_echo(w, WAN, REM, 0, 77, 20);
	len = mk_err(b, RTR, WAN, 3, 3, w, 28);
	CHECK(in(b, &len, 300) == NAT_DROP);
	// Quote too short for a transport header, bad version, IHL too small, IHL past the quote, short total length.
	mk_udp(w, WAN, 5000, REM, 53, 40);
	len = mk_err(b, RTR, WAN, 3, 3, w, 27);
	CHECK(in(b, &len, 300) == NAT_DROP);
	len = mk_err(b, RTR, WAN, 3, 3, w, 0);
	CHECK(in(b, &len, 300) == NAT_DROP);
	w[0] = 0x65;
	len = mk_err(b, RTR, WAN, 3, 3, w, 28);
	CHECK(in(b, &len, 300) == NAT_DROP);
	w[0] = 0x44;
	len = mk_err(b, RTR, WAN, 3, 3, w, 28);
	CHECK(in(b, &len, 300) == NAT_DROP);
	w[0] = 0x4f;
	len = mk_err(b, RTR, WAN, 3, 3, w, 60);
	CHECK(in(b, &len, 300) == NAT_DROP);
	w[0] = 0x45;
	wr16(w + 2, 27);
	len = mk_err(b, RTR, WAN, 3, 3, w, 28);
	CHECK(in(b, &len, 300) == NAT_DROP);
	// A quoted later fragment has payload where the ports would be.
	mk_udp(w, WAN, 5000, REM, 53, 40);
	wr16(w + 6, 0x0001);
	len = mk_err(b, RTR, WAN, 3, 3, w, 28);
	CHECK(in(b, &len, 300) == NAT_DROP);
	CHECK(s->drop_unsolicited == 16 && s->drop_in == 16);

	// With a 16-byte quoted header the destination address would be read as the ports of this flow.
	len = mk_udp(b, TUN, 0x0808, REM, 0x0808, 10);
	CHECK(out(b, &len, 300) == NAT_FWD);
	mk_udp(w, WAN, 0x0808, REM, 0x0808, 10);
	len = mk_err(b, RTR, WAN, 3, 3, w, 28);
	CHECK(in(b, &len, 300) == NAT_FWD);
	w[0] = 0x44;
	len = mk_err(b, RTR, WAN, 3, 3, w, 28);
	CHECK(in(b, &len, 300) == NAT_DROP);
	CHECK(s->drop_unsolicited == 17 && s->drop_in == 17);

	// A matching error with a bad ICMP checksum must not be repaired into a good one.
	mk_udp(w, WAN, 5000, REM, 53, 40);
	len = mk_err(b, RTR, WAN, 3, 3, w, 28);
	b[22] ^= 0x40;
	CHECK(in(b, &len, 300) == NAT_DROP);
	CHECK(s->drop_unsolicited == 17 && s->drop_in == 18);

	// Quoted packet with IP options.
	olen = add_ip_opts(o, mk_udp(o, TUN, 5002, REM, 53, 40));
	memcpy(w, o, olen);
	len = olen;
	CHECK(out(w, &len, 300) == NAT_FWD);
	len = mk_err(b, RTR, WAN, 3, 3, w, 32);
	CHECK(in(b, &len, 300) == NAT_FWD);
	CHECK(rd32(b + 28 + 12) == TUN && rd16(b + 28 + 24) == 5002);
	CHECK(l4_ok(b) && ip_ok(b, len) && csum_fold(csum_add(0, b + 28, 24)) == 0);

	// No flow, no error: the UDP flow is gone 30 s after its last packet.
	mk_udp(w, WAN, 5000, REM, 53, 40);
	len = mk_err(b, RTR, WAN, 3, 3, w, 28);
	CHECK(in(b, &len, 300 + 30000) == NAT_DROP);
	integrity();
}

static void test_filters(void)
{
	static const uint32_t bad_dst[] = { 0x00010203u, 0x7f000001u, 0xe0000001u, 0xf0000001u, 0xffffffffu, WAN, TUN };
	uint8_t b[BUFSZ];
	const nat_stats_t *s = nat_stats(&nat);
	uint64_t unsol;
	size_t len;

	reset();
	len = mk_udp(b, TUN, 5000, REM, 53, 10);
	CHECK(out(b, &len, 0) == NAT_FWD);

	// Fragments: MF, an offset, both, in each direction.
	len = mk_udp(b, TUN, 5000, REM, 53, 10);
	wr16(b + 6, 0x2000);
	ip_fix(b);
	CHECK(out(b, &len, 0) == NAT_DROP);
	len = mk_udp(b, TUN, 5000, REM, 53, 10);
	wr16(b + 6, 0x0001);
	ip_fix(b);
	CHECK(out(b, &len, 0) == NAT_DROP);
	len = mk_udp(b, REM, 53, WAN, 5000, 10);
	wr16(b + 6, 0x2000);
	ip_fix(b);
	CHECK(in(b, &len, 0) == NAT_DROP);
	len = mk_udp(b, REM, 53, WAN, 5000, 10);
	wr16(b + 6, 0x4001);
	ip_fix(b);
	CHECK(in(b, &len, 0) == NAT_DROP);
	len = mk_udp(b, REM, 53, WAN, 5000, 10);
	wr16(b + 6, 0x3fff);
	ip_fix(b);
	CHECK(in(b, &len, 0) == NAT_DROP);
	CHECK(s->drop_frag == 5 && s->drop_out == 2 && s->drop_in == 3);

	len = mk_udp(b, TUN + 1, 5000, REM, 53, 10);
	CHECK(out(b, &len, 0) == NAT_DROP);
	len = mk_udp(b, WAN, 5000, REM, 53, 10);
	CHECK(out(b, &len, 0) == NAT_DROP);

	len = mk_udp(b, TUN, 5000, REM, 53, 10);
	b[10] ^= 1;
	CHECK(out(b, &len, 0) == NAT_DROP);
	len = mk_udp(b, REM, 53, WAN, 5000, 10);
	b[11] ^= 0x80;
	CHECK(in(b, &len, 0) == NAT_DROP);

	for (int ttl = 0; ttl <= 2; ttl++) {
		len = mk_udp(b, TUN, 5000, REM, 53, 10);
		b[8] = (uint8_t)ttl;
		ip_fix(b);
		CHECK(out(b, &len, 0) == (ttl == 2 ? NAT_FWD : NAT_DROP));
		CHECK(ttl != 2 || (b[8] == 1 && ip_ok(b, len)));
		len = mk_udp(b, REM, 53, WAN, 5000, 10);
		b[8] = (uint8_t)ttl;
		ip_fix(b);
		CHECK(in(b, &len, 0) == (ttl == 2 ? NAT_FWD : NAT_DROP));
		CHECK(ttl != 2 || (b[8] == 1 && ip_ok(b, len)));
	}

	// Version, IHL, total length.
	len = mk_udp(b, TUN, 5000, REM, 53, 10);
	b[0] = 0x65;
	ip_fix(b);
	CHECK(out(b, &len, 0) == NAT_DROP);
	len = mk_udp(b, TUN, 5000, REM, 53, 10);
	b[0] = 0x44;
	wr16(b + 10, 0);
	wr16(b + 10, csum_fold(csum_add(0, b, 16)));
	CHECK(out(b, &len, 0) == NAT_DROP);
	// A 16-byte header whose destination doubles as plausible UDP ports and whose next words are a UDP length.
	memset(b, 0, 64);
	b[0] = 0x44;
	wr16(b + 2, 16 + 8 + 10);
	b[8] = 64;
	b[9] = 17;
	wr32(b + 12, TUN);
	wr32(b + 16, 0x08080035u);
	wr16(b + 20, 18);
	wr16(b + 10, csum_fold(csum_add(0, b, 16)));
	len = 34;
	CHECK(out(b, &len, 0) == NAT_DROP);
	len = mk_udp(b, TUN, 5000, REM, 53, 10);
	b[0] = 0x4f;
	wr16(b + 10, 0);
	wr16(b + 10, csum_fold(csum_add(0, b, 38)));
	CHECK(out(b, &len, 0) == NAT_DROP);
	len = mk_udp(b, TUN, 5000, REM, 53, 10);
	wr16(b + 2, 19);
	ip_fix(b);
	CHECK(out(b, &len, 0) == NAT_DROP);
	len = mk_udp(b, TUN, 5000, REM, 53, 10);
	wr16(b + 2, (uint16_t)(len + 1));
	ip_fix(b);
	CHECK(out(b, &len, 0) == NAT_DROP);
	len = mk_udp(b, TUN, 5000, REM, 53, 10);
	CHECK(out_cap(b, &len, len - 1, 0) == NAT_DROP);
	len = mk_udp(b, REM, 53, WAN, 5000, 10);
	CHECK(in_cap(b, &len, len - 1, 0) == NAT_DROP);

	// Transport header fields.
	len = mk_udp(b, TUN, 5000, REM, 53, 10);
	wr16(b + 24, 7);
	CHECK(out(b, &len, 0) == NAT_DROP);
	len = mk_udp(b, TUN, 5000, REM, 53, 10);
	wr16(b + 24, 19);
	CHECK(out(b, &len, 0) == NAT_DROP);
	len = mk_udp(b, REM, 53, WAN, 5000, 10);
	wr16(b + 24, 19);
	CHECK(in(b, &len, 0) == NAT_DROP);
	len = mk_tcp(b, TUN, 6000, REM, 80, SYN, NULL, 0, 0);
	b[32] = 0x40;
	CHECK(out(b, &len, 0) == NAT_DROP);
	len = mk_tcp(b, TUN, 6000, REM, 80, SYN, NULL, 0, 3);
	b[32] = 0x60;
	CHECK(out(b, &len, 0) == NAT_DROP);

	// Protocols other than TCP, UDP and ICMP.
	len = mk_udp(b, TUN, 5000, REM, 53, 10);
	b[9] = 47;
	ip_fix(b);
	CHECK(out(b, &len, 0) == NAT_DROP);
	len = mk_udp(b, REM, 53, WAN, 5000, 10);
	b[9] = 50;
	ip_fix(b);
	CHECK(in(b, &len, 0) == NAT_DROP);
	len = mk_udp(b, REM, 53, WAN, 5000, 10);
	b[9] = 41;
	ip_fix(b);
	CHECK(in(b, &len, 0) == NAT_DROP);
	// The same with a payload shaped like the echo traffic of a live flow.
	len = mk_echo(b, TUN, REM, 8, 7, 10);
	CHECK(out(b, &len, 0) == NAT_FWD);
	len = mk_echo(b, TUN, REM, 8, 8, 10);
	b[9] = 47;
	ip_fix(b);
	CHECK(out(b, &len, 0) == NAT_DROP);
	len = mk_echo(b, REM, WAN, 0, 7, 10);
	b[9] = 47;
	ip_fix(b);
	CHECK(in(b, &len, 0) == NAT_DROP);
	len = mk_echo(b, REM, WAN, 0, 7, 10);
	CHECK(in(b, &len, 0) == NAT_FWD);

	for (size_t i = 0; i < sizeof bad_dst / sizeof bad_dst[0]; i++) {
		len = mk_udp(b, TUN, 5000, bad_dst[i], 53, 10);
		CHECK(out(b, &len, 0) == NAT_DROP);
		len = mk_tcp(b, TUN, 5000, bad_dst[i], 53, SYN, NULL, 0, 0);
		CHECK(out(b, &len, 0) == NAT_DROP);
		len = mk_echo(b, TUN, bad_dst[i], 8, 1, 10);
		CHECK(out(b, &len, 0) == NAT_DROP);
	}
	len = mk_udp(b, TUN, 5000, 0xdfffffffu, 53, 10);
	CHECK(out(b, &len, 0) == NAT_FWD);
	CHECK(s->flows_created == 3);
	integrity();

	// Phone link down: nothing is even looked up.
	unsol = s->drop_unsolicited;
	nat_set_wan(&nat, 0);
	len = mk_udp(b, TUN, 5000, REM, 53, 10);
	CHECK(out(b, &len, 0) == NAT_DROP);
	len = mk_udp(b, REM, 53, 0, 5000, 10);
	CHECK(in(b, &len, 0) == NAT_DROP);
	CHECK(s->flows_active == 0 && s->drop_unsolicited == unsol);
	integrity();
}

static size_t tr_udp_out(uint8_t *b) { return mk_udp(b, TUN, 5000, REM, 53, 20); }
static size_t tr_udp_in(uint8_t *b) { return mk_udp(b, REM, 53, WAN, 5000, 20); }
static size_t tr_tcp_out(uint8_t *b)
{
	return mk_tcp(b, TUN, 6000, REM, 80, SYN, (const uint8_t[]){ 2, 4, 0x05, 0xb4 }, 4, 0);
}
static size_t tr_tcp_in(uint8_t *b)
{
	return mk_tcp(b, REM, 80, WAN, 6000, SYN | ACK, (const uint8_t[]){ 2, 4, 0x05, 0xb4 }, 4, 0);
}
static size_t tr_echo_out(uint8_t *b) { return mk_echo(b, TUN, REM, 8, 7, 20); }
static size_t tr_echo_in(uint8_t *b) { return mk_echo(b, REM, WAN, 0, 7, 20); }
static size_t tr_err_in(uint8_t *b)
{
	uint8_t q[64];
	size_t qlen = mk_udp(q, WAN, 5000, REM, 53, 20);
	return mk_err(b, RTR, WAN, 3, 3, q, qlen);
}

// Every prefix of every packet type, in a heap block of exactly that size so the sanitizer sees any overrun.
static void test_truncation(void)
{
	static const struct {
		size_t (*mk)(uint8_t *b);
		bool inbound;
		size_t hdr_min;
	} cases[] = {
		{ tr_udp_out, false, 28 }, { tr_tcp_out, false, 44 }, { tr_echo_out, false, 28 },
		{ tr_udp_in, true, 28 },   { tr_tcp_in, true, 44 },   { tr_echo_in, true, 28 },
		{ tr_err_in, true, 56 },
	};
	uint8_t full[BUFSZ];
	size_t len;

	reset();
	len = tr_udp_out(full);
	CHECK(out(full, &len, 0) == NAT_FWD);
	len = tr_tcp_out(full);
	CHECK(out(full, &len, 0) == NAT_FWD);
	len = tr_echo_out(full);
	CHECK(out(full, &len, 0) == NAT_FWD);

	for (size_t c = 0; c < sizeof cases / sizeof cases[0]; c++) {
		size_t flen = cases[c].mk(full);
		CHECK(flen >= cases[c].hdr_min);
		for (size_t k = 0; k <= flen; k++) {
			uint8_t *p = malloc(k ? k : 1);
			int r;
			if (!p)
				exit(2);
			// The header still claims the full length.
			memcpy(p, full, k);
			len = k;
			r = cases[c].inbound ? in_cap(p, &len, k, 0) : out_cap(p, &len, k, 0);
			CHECK(r == (k == flen ? NAT_FWD : NAT_DROP));
			CHECK(r == NAT_DROP || (len == flen && ip_ok(p, len) && l4_ok(p)));
			// The header claims exactly what is there.
			if (k >= 20 && k < flen) {
				memcpy(p, full, k);
				wr16(p + 2, (uint16_t)k);
				ip_fix(p);
				len = k;
				r = cases[c].inbound ? in_cap(p, &len, k, 0) : out_cap(p, &len, k, 0);
				CHECK(k >= cases[c].hdr_min || r == NAT_DROP);
				CHECK(r == NAT_DROP || (len <= k && ip_ok(p, len)));
			}
			free(p);
		}
	}
	integrity();
}

static void tick_all(uint32_t now)
{
	for (int i = 0; i < 16; i++)
		nat_tick(&nat, now);
}

// t0 sits just under the uint32 wrap, so every deadline below is on the far side of it.
static void test_timeouts(void)
{
	const uint32_t t0 = 0xffffffffu - 15000u;
	uint8_t b[BUFSZ];
	const nat_stats_t *s = nat_stats(&nat);
	uint32_t t;
	size_t len;

	// UDP without a reply: 30 s, seen by the sweep.
	reset();
	len = mk_udp(b, TUN, 5000, REM, 53, 10);
	CHECK(out(b, &len, t0) == NAT_FWD);
	tick_all(t0 + 29999);
	CHECK(s->flows_active == 1);
	tick_all(t0 + 30000);
	CHECK(s->flows_active == 0);
	len = mk_udp(b, REM, 53, WAN, 5000, 10);
	CHECK(in(b, &len, t0 + 30000) == NAT_DROP);

	// The same, seen by the lookup alone.
	len = mk_udp(b, TUN, 5000, REM, 53, 10);
	CHECK(out(b, &len, t0) == NAT_FWD);
	len = mk_udp(b, REM, 53, WAN, 5000, 10);
	CHECK(in(b, &len, t0 + 30000) == NAT_DROP);
	CHECK(s->flows_active == 0 && s->drop_unsolicited == 2);

	// An outbound packet restarts the 30 s; a reply stretches it to 120 s.
	len = mk_udp(b, TUN, 5000, REM, 53, 10);
	CHECK(out(b, &len, t0) == NAT_FWD);
	len = mk_udp(b, TUN, 5000, REM, 53, 10);
	CHECK(out(b, &len, t0 + 29999) == NAT_FWD);
	CHECK(s->flows_created == 3);
	t = t0 + 29999 + 29999;
	len = mk_udp(b, REM, 53, WAN, 5000, 10);
	CHECK(in(b, &len, t) == NAT_FWD);
	t += 119999;
	len = mk_udp(b, REM, 53, WAN, 5000, 10);
	CHECK(in(b, &len, t) == NAT_FWD);
	tick_all(t + 119999);
	CHECK(s->flows_active == 1);
	tick_all(t + 120000);
	CHECK(s->flows_active == 0);
	len = mk_udp(b, REM, 53, WAN, 5000, 10);
	CHECK(in(b, &len, t + 120000) == NAT_DROP);

	// A clock reading from just before the flow's last packet does not expire it.
	reset();
	len = mk_udp(b, TUN, 5000, REM, 53, 10);
	CHECK(out(b, &len, t0 + 20000) == NAT_FWD);
	tick_all(t0 + 19000);
	CHECK(s->flows_active == 1);
	len = mk_udp(b, REM, 53, WAN, 5000, 10);
	CHECK(in(b, &len, t0 + 19990) == NAT_FWD);

	// TCP half-open: 30 s.
	reset();
	len = mk_tcp(b, TUN, 6000, REM, 80, SYN, NULL, 0, 0);
	CHECK(out(b, &len, t0) == NAT_FWD);
	tick_all(t0 + 29999);
	CHECK(s->flows_active == 1);
	len = mk_tcp(b, REM, 80, WAN, 6000, SYN | ACK, NULL, 0, 0);
	CHECK(in(b, &len, t0 + 30000) == NAT_DROP);
	CHECK(s->flows_active == 0 && s->drop_unsolicited == 1);

	// Established: 7800 s.
	len = mk_tcp(b, TUN, 6000, REM, 80, SYN, NULL, 0, 0);
	CHECK(out(b, &len, t0) == NAT_FWD);
	t = t0 + 29999;
	len = mk_tcp(b, REM, 80, WAN, 6000, SYN | ACK, NULL, 0, 0);
	CHECK(in(b, &len, t) == NAT_FWD);
	t += 7799999;
	len = mk_tcp(b, REM, 80, WAN, 6000, ACK, NULL, 0, 10);
	CHECK(in(b, &len, t) == NAT_FWD);
	tick_all(t + 7799999);
	CHECK(s->flows_active == 1);
	len = mk_tcp(b, TUN, 6000, REM, 80, ACK, NULL, 0, 10);
	CHECK(out(b, &len, t + 7800000) == NAT_DROP);
	CHECK(s->flows_active == 0);

	// FIN one way keeps the long timeout, FIN both ways leaves 30 s.
	t = t0;
	len = mk_tcp(b, TUN, 6000, REM, 80, SYN, NULL, 0, 0);
	CHECK(out(b, &len, t) == NAT_FWD);
	len = mk_tcp(b, REM, 80, WAN, 6000, SYN | ACK, NULL, 0, 0);
	CHECK(in(b, &len, t) == NAT_FWD);
	len = mk_tcp(b, TUN, 6000, REM, 80, FIN | ACK, NULL, 0, 0);
	CHECK(out(b, &len, t) == NAT_FWD);
	t += 60000;
	len = mk_tcp(b, REM, 80, WAN, 6000, FIN | ACK, NULL, 0, 0);
	CHECK(in(b, &len, t) == NAT_FWD);
	len = mk_tcp(b, TUN, 6000, REM, 80, ACK, NULL, 0, 0);
	CHECK(out(b, &len, t + 29999) == NAT_FWD);
	t += 29999;
	tick_all(t + 29999);
	CHECK(s->flows_active == 1);
	tick_all(t + 30000);
	CHECK(s->flows_active == 0);

	// RST from either side leaves 30 s.
	t = t0;
	len = mk_tcp(b, TUN, 6000, REM, 80, SYN, NULL, 0, 0);
	CHECK(out(b, &len, t) == NAT_FWD);
	len = mk_tcp(b, REM, 80, WAN, 6000, SYN | ACK, NULL, 0, 0);
	CHECK(in(b, &len, t) == NAT_FWD);
	len = mk_tcp(b, REM, 80, WAN, 6000, RST, NULL, 0, 0);
	CHECK(in(b, &len, t) == NAT_FWD);
	len = mk_tcp(b, TUN, 6000, REM, 80, ACK, NULL, 0, 0);
	CHECK(out(b, &len, t + 30000) == NAT_DROP);
	CHECK(s->flows_active == 0);

	// A new SYN on a closed flow starts it over with the same wan port.
	len = mk_tcp(b, TUN, 6000, REM, 80, SYN, NULL, 0, 0);
	CHECK(out(b, &len, t) == NAT_FWD);
	len = mk_tcp(b, TUN, 6000, REM, 80, RST, NULL, 0, 0);
	CHECK(out(b, &len, t) == NAT_FWD);
	len = mk_tcp(b, TUN, 6000, REM, 80, SYN, NULL, 0, 0);
	CHECK(out(b, &len, t + 1000) == NAT_FWD);
	len = mk_tcp(b, REM, 80, WAN, 6000, SYN | ACK, NULL, 0, 0);
	CHECK(in(b, &len, t + 1000) == NAT_FWD);
	len = mk_tcp(b, REM, 80, WAN, 6000, ACK, NULL, 0, 0);
	CHECK(in(b, &len, t + 1000 + 7799999) == NAT_FWD);
	CHECK(s->flows_active == 1);

	// ICMP echo: 30 s.
	reset();
	len = mk_echo(b, TUN, REM, 8, 9, 10);
	CHECK(out(b, &len, t0) == NAT_FWD);
	len = mk_echo(b, REM, WAN, 0, 9, 10);
	CHECK(in(b, &len, t0 + 29999) == NAT_FWD);
	len = mk_echo(b, REM, WAN, 0, 9, 10);
	CHECK(in(b, &len, t0 + 29999 + 30000) == NAT_DROP);
	CHECK(s->flows_active == 0);
	integrity();
}

static void test_set_wan(void)
{
	uint8_t b[BUFSZ];
	const nat_stats_t *s = nat_stats(&nat);
	size_t len;

	reset();
	len = mk_udp(b, TUN, 5000, REM, 53, 10);
	CHECK(out(b, &len, 0) == NAT_FWD);
	len = mk_tcp(b, TUN, 6000, REM, 80, SYN, NULL, 0, 0);
	CHECK(out(b, &len, 0) == NAT_FWD);
	nat_set_wan(&nat, WAN);
	CHECK(s->flows_active == 2);
	len = mk_udp(b, REM, 53, WAN, 5000, 10);
	CHECK(in(b, &len, 0) == NAT_FWD);

	nat_set_wan(&nat, WAN2);
	CHECK(s->flows_active == 0);
	integrity();
	len = mk_udp(b, REM, 53, WAN, 5000, 10);
	CHECK(in(b, &len, 0) == NAT_DROP);
	len = mk_udp(b, REM, 53, WAN2, 5000, 10);
	CHECK(in(b, &len, 0) == NAT_DROP);
	len = mk_tcp(b, TUN, 6000, REM, 80, ACK, NULL, 0, 0);
	CHECK(out(b, &len, 0) == NAT_DROP);
	len = mk_udp(b, TUN, 5000, REM, 53, 10);
	CHECK(out(b, &len, 0) == NAT_FWD);
	CHECK(rd32(b + 12) == WAN2 && ip_ok(b, len) && l4_ok(b));
	len = mk_udp(b, REM, 53, WAN2, 5000, 10);
	CHECK(in(b, &len, 0) == NAT_FWD);
	CHECK(s->flows_active == 1 && s->flows_created == 3);
	integrity();
}

static void test_table_full(void)
{
	uint8_t b[BUFSZ];
	const nat_stats_t *s = nat_stats(&nat);
	unsigned fwd = 0, lost = 0, lost_i = 0;
	size_t len;

	// UDP only: the next new flow pushes out the least recently used entry under the clock hand.
	reset();
	for (unsigned i = 0; i < NAT_MAX_FLOWS; i++) {
		len = mk_udp(b, TUN, (uint16_t)(1024 + i), REM + (i & 7), 53, 10);
		if (out(b, &len, 1000 + i) != NAT_FWD)
			break;
		fwd++;
	}
	CHECK(fwd == NAT_MAX_FLOWS);
	CHECK(s->flows_active == NAT_MAX_FLOWS && s->flows_created == NAT_MAX_FLOWS && s->flows_evicted == 0);
	integrity();
	len = mk_udp(b, TUN, 60000, REM, 53, 10);
	CHECK(out(b, &len, 6000) == NAT_FWD);
	CHECK(s->flows_active == NAT_MAX_FLOWS && s->flows_created == NAT_MAX_FLOWS + 1 && s->flows_evicted == 1);
	CHECK(s->drop_full == 0);
	integrity();
	fwd = 0;
	for (unsigned i = 0; i < NAT_MAX_FLOWS; i++) {
		len = mk_udp(b, REM + (i & 7), 53, WAN, (uint16_t)(1024 + i), 10);
		if (in(b, &len, 6000) == NAT_FWD && rd16(b + 22) == 1024 + i && rd32(b + 16) == TUN) {
			fwd++;
		} else {
			lost++;
			lost_i = i;
		}
	}
	CHECK(fwd == NAT_MAX_FLOWS - 1 && lost == 1 && lost_i == 0);
	CHECK(s->drop_unsolicited == 1);
	len = mk_udp(b, REM, 53, WAN, 60000, 10);
	CHECK(in(b, &len, 6000) == NAT_FWD);
	integrity();

	// Established TCP only: nothing may be evicted, the new flow is refused.
	reset();
	fwd = 0;
	for (unsigned i = 0; i < NAT_MAX_FLOWS; i++) {
		len = mk_tcp(b, TUN, (uint16_t)(1024 + i), REM, 443, SYN, NULL, 0, 0);
		if (out(b, &len, 1000) != NAT_FWD)
			break;
		len = mk_tcp(b, REM, 443, WAN, (uint16_t)(1024 + i), SYN | ACK, NULL, 0, 0);
		if (in(b, &len, 1000) != NAT_FWD)
			break;
		fwd++;
	}
	CHECK(fwd == NAT_MAX_FLOWS && s->flows_active == NAT_MAX_FLOWS);
	len = mk_tcp(b, TUN, 60000, REM, 443, SYN, NULL, 0, 0);
	CHECK(out(b, &len, 2000) == NAT_DROP);
	len = mk_udp(b, TUN, 60000, REM, 53, 10);
	CHECK(out(b, &len, 2000) == NAT_DROP);
	CHECK(s->drop_full == 2 && s->flows_evicted == 0 && s->flows_active == NAT_MAX_FLOWS);
	CHECK(s->flows_created == NAT_MAX_FLOWS);
	integrity();

	// Reset every flow so that whichever stretch the hand scans next holds something it may take.
	for (unsigned i = 0; i < NAT_MAX_FLOWS; i += 2) {
		len = mk_tcp(b, TUN, (uint16_t)(1024 + i), REM, 443, RST, NULL, 0, 0);
		CHECK(out(b, &len, 2000 + i) == NAT_FWD);
	}
	len = mk_udp(b, TUN, 60000, REM, 53, 10);
	CHECK(out(b, &len, 9000) == NAT_FWD);
	CHECK(s->flows_evicted == 1 && s->flows_active == NAT_MAX_FLOWS && s->drop_full == 2);
	integrity();

	// A flow past its timeout is reclaimed without counting as an eviction.
	len = mk_udp(b, TUN, 60001, REM, 53, 10);
	CHECK(out(b, &len, 9000 + 7800000) == NAT_FWD);
	CHECK(s->flows_evicted == 1 && s->flows_active == NAT_MAX_FLOWS);
	integrity();
	tick_all(9000 + 7800000);
	CHECK(s->flows_active == 1);
	integrity();
}

// Checks the fragmentation-needed reply built from an inbound packet whose first bytes were saved in orig.
static void check_toobig(const uint8_t *b, size_t len, const uint8_t *orig, size_t oihl)
{
	CHECK(len == 28 + oihl + 8 && ip_ok(b, len) && l4_ok(b));
	CHECK(b[0] == 0x45 && b[9] == 1 && b[8] == 64);
	CHECK(rd32(b + 12) == WAN && rd32(b + 16) == REM);
	CHECK(b[20] == 3 && b[21] == 4 && rd16(b + 24) == 0 && rd16(b + 26) == T_MTU);
	CHECK(memcmp(b + 28, orig, oihl + 8) == 0);
}

static void test_oversize(void)
{
	uint8_t b[BUFSZ], big[BUFSZ], orig[64];
	const nat_stats_t *s = nat_stats(&nat);
	size_t len;

	reset();
	len = mk_udp(b, TUN, 5000, REM, 53, 10);
	CHECK(out(b, &len, 0) == NAT_FWD);
	len = mk_tcp(b, TUN, 6000, REM, 80, SYN, NULL, 0, 0);
	CHECK(out(b, &len, 0) == NAT_FWD);
	len = mk_tcp(b, REM, 80, WAN, 6000, SYN | ACK, NULL, 0, 0);
	CHECK(in(b, &len, 0) == NAT_FWD);

	len = mk_udp(b, REM, 53, WAN, 5000, T_MTU - 28);
	CHECK(len == T_MTU);
	CHECK(in(b, &len, 100) == NAT_FWD);
	CHECK(len == T_MTU && ip_ok(b, len) && l4_ok(b));

	len = mk_udp(b, REM, 53, WAN, 5000, T_MTU - 27);
	memcpy(orig, b, 28);
	CHECK(in(b, &len, 100) == NAT_REPLY);
	check_toobig(b, len, orig, 20);
	CHECK(s->toobig == 1 && s->in_pkts == 2 && s->drop_in == 1);

	// One reply a second per flow.
	len = mk_udp(b, REM, 53, WAN, 5000, T_MTU - 27);
	CHECK(in(b, &len, 100 + 999) == NAT_DROP);
	len = mk_udp(b, REM, 53, WAN, 5000, T_MTU - 27);
	memcpy(orig, b, 28);
	CHECK(in(b, &len, 100 + 1000) == NAT_REPLY);
	check_toobig(b, len, orig, 20);
	// The limit is per flow: the TCP flow gets its own reply at once.
	len = mk_tcp(b, REM, 80, WAN, 6000, ACK, NULL, 0, 1400);
	memcpy(orig, b, 28);
	CHECK(in(b, &len, 100 + 1000) == NAT_REPLY);
	check_toobig(b, len, orig, 20);
	CHECK(s->toobig == 4);

	// An oversize packet with IP options is dropped before it is looked at, without an error.
	len = add_ip_opts(b, mk_udp(b, REM, 53, WAN, 5000, T_MTU - 28));
	CHECK(in(b, &len, 5000) == NAT_DROP);

	// Without DF the caller would have to fragment, which it does not do.
	len = mk_udp(b, REM, 53, WAN, 5000, T_MTU - 27);
	wr16(b + 6, 0);
	ip_fix(b);
	CHECK(in(b, &len, 9000) == NAT_DROP);
	len = mk_tcp(b, REM, 80, WAN, 6000, ACK, NULL, 0, 1400);
	wr16(b + 6, 0);
	ip_fix(b);
	CHECK(in(b, &len, 9000) == NAT_DROP);
	CHECK(s->toobig == 6 && s->in_pkts == 2);

	// An oversize packet with no flow is plain unsolicited traffic.
	len = mk_udp(b, REM, 53, WAN, 5001, T_MTU - 27);
	CHECK(in(b, &len, 9000) == NAT_DROP);
	CHECK(s->toobig == 6 && s->drop_unsolicited == 1);

	// An oversize ICMP error is dropped whatever its DF bit: errors are never answered with errors.
	len = mk_udp(big, WAN, 5000, REM, 53, T_MTU - 40);
	len = mk_err(b, RTR, WAN, 3, 3, big, len);
	CHECK(len == T_MTU + 16);
	CHECK(in(b, &len, 9000) == NAT_DROP);
	CHECK(s->toobig == 7 && s->drop_unsolicited == 1 && s->in_pkts == 2);
	len = mk_err(b, RTR, WAN, 3, 3, big, T_MTU - 28);
	CHECK(len == T_MTU);
	CHECK(in(b, &len, 9000) == NAT_FWD);
	CHECK(len == T_MTU && ip_ok(b, len) && l4_ok(b) && rd32(b + 28 + 12) == TUN);
	integrity();
}

// Without a random source the NAT still works, on its own weak generator.
static void test_no_rnd(void)
{
	nat_cfg_t cfg = { .tun_src = TUN, .tun_mtu = T_MTU, .mss = T_MSS, .rnd = NULL, .rnd_ctx = NULL };
	uint8_t b[BUFSZ];
	size_t len;

	nat_init(&nat, &cfg);
	nat_set_wan(&nat, WAN);
	n_out = n_in = 0;
	len = mk_udp(b, TUN, 5000, REM, 53, 10);
	CHECK(out(b, &len, 0) == NAT_FWD);
	len = mk_udp(b, REM, 53, WAN, 5000, 10);
	CHECK(in(b, &len, 0) == NAT_FWD);
	CHECK(rd16(b + 22) == 5000 && rd32(b + 16) == TUN);
	integrity();
}

int main(void)
{
	test_udp();
	test_unsolicited();
	test_tcp();
	test_tcp_bad_options();
	test_port_collision();
	test_chain_full();
	test_key_fields();
	test_udp_zero_sum();
	test_echo();
	test_icmp_error();
	test_filters();
	test_truncation();
	test_timeouts();
	test_set_wan();
	test_table_full();
	test_oversize();
	test_no_rnd();
	printf("nat: %u checks ok\n", checks);
	return 0;
}
