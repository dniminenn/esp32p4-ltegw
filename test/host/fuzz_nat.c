#include <stdlib.h>
#include <string.h>
#include "nat.h"
#include "pktutil.h"

#define CAP 2048
#define TUN 0x0a400002u
#define WAN 0xc0a82a81u
#define REM 0x08080808u
#define MTU 576
#define NIL 0xffffu

// Record header: flags, then a 16-bit packet length.
#define F_ACTION 0x03 // 0 nat_out, 1 nat_in, 2 nat_tick, 3 nat_in after fixing the ICMP checksum
#define F_CSUM 0x04   // fix the IP header checksum first
#define F_ADDR 0x08   // write the address the direction requires first
#define F_TIGHT 0x10  // put the packet at the end of the buffer with cap == len, so any overrun leaves the block
#define F_CLOCK 0xe0  // index into clock_step

static const uint32_t clock_step[8] = { 0, 1, 100, 1000, 10000, 31000, 130000, 8000000 };

static nat_t nat;
static uint8_t *buf;
static uint32_t now_ms = 0xfff00000u, rnd_state = 0x9e3779b9u;
static uint64_t n_out, n_in, n_runs;

static uint32_t fuzz_rnd(void *ctx)
{
	(void)ctx;
	rnd_state ^= rnd_state << 13;
	rnd_state ^= rnd_state >> 17;
	rnd_state ^= rnd_state << 5;
	return rnd_state;
}

static void require(bool ok)
{
	if (!ok)
		abort();
}

static void check_pkt(const uint8_t *p, size_t len, size_t cap)
{
	size_t ihl;
	require(len <= cap && len >= 28);
	ihl = (size_t)(p[0] & 15) * 4;
	require((p[0] >> 4) == 4 && ihl >= 20 && ihl + 8 <= len && rd16(p + 2) == len);
	require(csum_fold(csum_add(0, p, ihl)) == 0);
}

// Every used entry is on both chains, every other entry on the free list, and the counters add up.
static void check_table(void)
{
	const nat_stats_t *s = nat_stats(&nat);
	unsigned used = 0, nfree = 0;
	for (unsigned i = 0; i < NAT_MAX_FLOWS; i++)
		used += nat.flows[i].proto != 0;
	for (uint16_t idx = nat.free_head; idx != NIL; idx = nat.flows[idx].next[NAT_TUN]) {
		require(idx < NAT_MAX_FLOWS && nat.flows[idx].proto == 0 && ++nfree <= NAT_MAX_FLOWS);
	}
	for (int side = 0; side < 2; side++) {
		unsigned linked = 0;
		for (uint32_t b = 0; b < NAT_MAX_FLOWS; b++) {
			unsigned depth = 0;
			for (uint16_t idx = nat.head[side][b]; idx != NIL; idx = nat.flows[idx].next[side]) {
				const nat_flow_t *f = &nat.flows[idx];
				require(idx < NAT_MAX_FLOWS && f->proto != 0 && ++depth <= NAT_CHAIN_MAX);
				require(nat_hash(&nat, side, f->proto, f->port[side], f->remote, f->rport) == b);
				linked++;
			}
		}
		require(linked == used);
	}
	require(used == s->flows_active && nfree == NAT_MAX_FLOWS - used);
	require(s->out_pkts + s->drop_out == n_out && s->in_pkts + s->drop_in == n_in);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!buf) {
		// A small tunnel MTU keeps the oversize path within reach of short inputs.
		nat_cfg_t cfg = { .tun_src = TUN, .tun_mtu = MTU, .mss = MTU - 40, .rnd = fuzz_rnd, .rnd_ctx = NULL };
		buf = malloc(CAP);
		require(buf != NULL);
		nat_init(&nat, &cfg);
		nat_set_wan(&nat, WAN);
	}
	while (size >= 3) {
		uint8_t flags = data[0];
		size_t len = rd16(data + 1), cap = CAP;
		uint8_t *p = buf;
		bool inbound = (flags & F_ACTION) & 1;
		int r;

		data += 3;
		size -= 3;
		now_ms += clock_step[flags >> 5];
		if ((flags & F_ACTION) == 2) {
			nat_tick(&nat, now_ms);
			continue;
		}
		if (len > size)
			len = size;
		if (len > CAP)
			len = CAP;
		if (flags & F_TIGHT) {
			p = buf + CAP - len;
			cap = len;
		}
		memcpy(p, data, len);
		data += len;
		size -= len;
		if (len >= 20) {
			size_t ihl = (size_t)(p[0] & 15) * 4;
			size_t tot = rd16(p + 2);
			if (flags & F_ADDR)
				wr32(p + (inbound ? 16 : 12), inbound ? WAN : TUN);
			if ((flags & F_ACTION) == 3 && p[9] == 1 && ihl >= 20 && tot >= ihl + 8 && tot <= len) {
				wr16(p + ihl + 2, 0);
				wr16(p + ihl + 2, csum_fold(csum_add(0, p + ihl, tot - ihl)));
			}
			if ((flags & F_CSUM) && ihl >= 20 && ihl <= len) {
				wr16(p + 10, 0);
				wr16(p + 10, csum_fold(csum_add(0, p, ihl)));
			}
		}
		if (inbound) {
			n_in++;
			r = nat_in(&nat, p, &len, cap, now_ms);
		} else {
			n_out++;
			r = nat_out(&nat, p, &len, cap, now_ms);
		}
		if (r == NAT_DROP)
			continue;
		check_pkt(p, len, cap);
		if (r == NAT_REPLY) {
			// Only nat_in builds a reply: fragmentation needed, from the tether address.
			require(inbound && p[9] == 1 && p[20] == 3 && p[21] == 4 && rd32(p + 12) == WAN);
			require(csum_fold(csum_add(0, p + 20, len - 20)) == 0);
		} else {
			require(r == NAT_FWD && (!inbound || len <= MTU));
			require(rd32(p + (inbound ? 16 : 12)) == (inbound ? TUN : WAN));
			require(p[8] != 0);
		}
	}
	// The table walk costs far more than the packets, so it runs on a sample of the inputs.
	if (++n_runs % 64 == 0)
		check_table();
	return 0;
}

static size_t tpl_ip(uint8_t *p, uint8_t proto, uint32_t src, uint32_t dst, size_t l4len)
{
	memset(p, 0, 20 + l4len);
	p[0] = 0x45;
	wr16(p + 2, (uint16_t)(20 + l4len));
	p[6] = 0x40;
	p[8] = 64;
	p[9] = proto;
	wr32(p + 12, src);
	wr32(p + 16, dst);
	return 20 + l4len;
}

static size_t tpl_tcp(uint8_t *p, uint32_t src, uint16_t sp, uint32_t dst, uint16_t dp, uint8_t flags, size_t pay)
{
	static const uint8_t opt[8] = { 1, 2, 4, 0x05, 0xb4, 1, 1, 0 };
	size_t n = tpl_ip(p, 6, src, dst, 28 + pay);
	wr16(p + 20, sp);
	wr16(p + 22, dp);
	p[32] = 0x70;
	p[33] = flags;
	memcpy(p + 40, opt, 8);
	return n;
}

static size_t tpl_udp(uint8_t *p, uint32_t src, uint16_t sp, uint32_t dst, uint16_t dp, size_t pay)
{
	size_t n = tpl_ip(p, 17, src, dst, 8 + pay);
	wr16(p + 20, sp);
	wr16(p + 22, dp);
	wr16(p + 24, (uint16_t)(8 + pay));
	return n;
}

static size_t tpl_echo(uint8_t *p, uint32_t src, uint32_t dst, uint8_t type, uint16_t id)
{
	size_t n = tpl_ip(p, 1, src, dst, 16);
	p[20] = type;
	wr16(p + 24, id);
	return n;
}

// One well-formed record: a packet of a small set of flows, or something the wan side would send back for one.
static size_t make_record(uint8_t *rec, uint32_t seed)
{
	static const uint8_t tcp_flags[8] = { 0x02, 0x12, 0x10, 0x18, 0x11, 0x04, 0x14, 0x02 };
	uint32_t kind = seed % 12;
	uint16_t port = (uint16_t)(4000 + ((seed >> 4) & 3));
	uint8_t fl = tcp_flags[(seed >> 6) & 7], action = 1, *p = rec + 3;
	size_t n;

	switch (kind) {
	case 0:
		action = 0;
		n = tpl_udp(p, TUN, port, REM, 53, 12);
		break;
	case 1:
		n = tpl_udp(p, REM, 53, WAN, port, 12);
		break;
	case 2:
		action = 0;
		n = tpl_tcp(p, TUN, port, REM, 80, fl, 4);
		break;
	case 3:
		n = tpl_tcp(p, REM, 80, WAN, port, fl, 4);
		break;
	case 4:
		action = 0;
		n = tpl_echo(p, TUN, REM, 8, port);
		break;
	case 5:
		n = tpl_echo(p, REM, WAN, 0, port);
		break;
	case 6:
		action = 3;
		n = tpl_ip(p, 1, REM + 1, WAN, 8 + 28);
		p[20] = 3;
		p[21] = 3;
		tpl_udp(p + 28, WAN, port, REM, 53, 0);
		break;
	case 7:
		action = 3;
		n = tpl_ip(p, 1, REM + 1, WAN, 8 + 48);
		p[20] = 11;
		tpl_tcp(p + 28, WAN, port, REM, 80, fl, 0);
		break;
	case 8:
		action = 3;
		n = tpl_ip(p, 1, REM + 1, WAN, 8 + 36);
		p[20] = 12;
		tpl_echo(p + 28, WAN, REM, 8, port);
		break;
	case 9:
		n = tpl_udp(p, REM, 53, WAN, port, MTU);
		break;
	case 10:
		n = tpl_tcp(p, REM, 80, WAN, port, 0x10, MTU);
		break;
	default:
		rec[0] = (uint8_t)(2 | ((seed >> 4) & 7) << 5);
		wr16(rec + 1, 0);
		return 3;
	}
	rec[0] = (uint8_t)(action | F_CSUM | F_ADDR | ((seed >> 9) & 1 ? F_TIGHT : 0) | (((seed >> 10) & 3) << 5));
	wr16(rec + 1, (uint16_t)n);
	return 3 + n;
}

size_t LLVMFuzzerMutate(uint8_t *data, size_t size, size_t max_size);
size_t LLVMFuzzerCustomMutator(uint8_t *data, size_t size, size_t max_size, unsigned int seed);

// There is no seed corpus. One mutation in four puts a well-formed record in front of the input instead, so the
// byte-level mutations have packets to work on that get past the parser and match each other's flows.
size_t LLVMFuzzerCustomMutator(uint8_t *data, size_t size, size_t max_size, unsigned int seed)
{
	if (seed % 4 == 0) {
		uint8_t rec[3 + 20 + 28 + MTU];
		size_t n = make_record(rec, seed / 4);
		if (size + n <= max_size) {
			memmove(data + n, data, size);
			memcpy(data, rec, n);
			return size + n;
		}
	}
	return LLVMFuzzerMutate(data, size, max_size);
}
