#include "tether.h"
#include "pktutil.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int checks;
static const char *where = "";
#define MUST(c) do { if (!(c)) { printf("FAIL %s:%d: %s %s\n", __FILE__, __LINE__, #c, where); exit(1); } } while (0)
#define CHECK(c) do { checks++; MUST(c); } while (0)

#define IP(a, b, c, d) (((uint32_t)(a) << 24) | ((uint32_t)(b) << 16) | ((uint32_t)(c) << 8) | (uint32_t)(d))
#define TEL_PORT 47800
#define ETH 14
#define BOOTP (ETH + 20 + 8)     // offset of the BOOTP header in a frame without IP options
#define OPTS (BOOTP + 240)
#define DAY_MS 86400000u

enum { T_DISCOVER = 1, T_OFFER = 2, T_REQUEST = 3, T_ACK = 5, T_NAK = 6 };

static const uint8_t MAC[6] = { 0x02, 0x11, 0x22, 0x33, 0x44, 0x55 };
static const uint8_t PHONE[6] = { 0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee };
static const uint8_t PHONE2[6] = { 0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x77 };
static const uint8_t BCAST[6] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
static const uint8_t ZERO[6];

// What the fake phone hands out.
struct lease_params {
	uint32_t addr, mask, gw, server, lease, t1, t2;
	bool no_mask, no_router, no_lease, has_t1, has_t2;
};

struct frame {
	uint8_t b[TETHER_FRAME_MAX];
	size_t len;
};

struct env {
	tether_t *t;
	uint32_t now, step;
	bool rnd_fixed;
	uint32_t rnd_val, rnd_state;
	bool tx_fail, sending;
	struct frame dhcp, arp, ip;   // last frame of each kind
	unsigned n_tx, n_dhcp, n_arp, n_ip;
	uint32_t dhcp_at[32];
	uint8_t dhcp_type[32];
	uint8_t sent_hdr[ETH];
	unsigned lease_calls;
	uint32_t l_addr, l_mask, l_gw;
	unsigned ip_calls;
	size_t ip_len, ip_cap;
	uint8_t ip_pkt[TETHER_MTU];
	bool ip_echo, ip_echo_ok;
	unsigned tel_calls;
	size_t tel_len;
	uint8_t tel[64];
	bool phone_dhcp, phone_nak, phone_arp;
	unsigned seen_dhcp, seen_arp;
	struct lease_params p;
	tether_prefix_t forbidden[2];
};

static bool ip_csum_ok(const uint8_t *ip)
{
	return csum_fold(csum_add(0, ip, (size_t)(ip[0] & 15) * 4)) == 0;
}

static uint16_t udp_sum(const uint8_t *ip)
{
	const uint8_t *udp = ip + (ip[0] & 15) * 4;
	size_t ulen = rd16(udp + 4);
	uint32_t sum = csum_add(0, ip + 12, 8);
	sum += 17 + (uint32_t)ulen;
	return csum_fold(csum_add(sum, udp, ulen));
}

// Recomputes the IPv4 header checksum of a frame after it was edited, over hlen bytes.
static void ip_fix(uint8_t *f, size_t hlen)
{
	wr16(f + ETH + 10, 0);
	wr16(f + ETH + 10, csum_fold(csum_add(0, f + ETH, hlen)));
}

// Recomputes both checksums of a UDP frame without IP options.
static void fix(uint8_t *f)
{
	uint8_t *ip = f + ETH, *udp = ip + 20;
	uint16_t ck;

	ip_fix(f, 20);
	wr16(udp + 6, 0);
	ck = udp_sum(ip);
	wr16(udp + 6, ck ? ck : 0xffff);
}

static bool is_dhcp_client(const uint8_t *f, size_t len)
{
	return len >= BOOTP && rd16(f + 12) == 0x0800 && f[ETH] == 0x45 && f[ETH + 9] == 17 && rd16(f + ETH + 20) == 68 &&
	       rd16(f + ETH + 22) == 67;
}

// Every DHCP frame the module sends must be a well-formed BOOTREQUEST from our MAC with nothing in the unused fields.
static void must_dhcp(const uint8_t *f, size_t len)
{
	const uint8_t *ip = f + ETH, *b = f + BOOTP;
	size_t i;

	MUST(len >= OPTS + 1 && rd16(ip + 2) == len - ETH && ip_csum_ok(ip) && ip[8] > 0 && !(rd16(ip + 6) & 0x3fff));
	MUST(rd16(ip + 24) == len - ETH - 20 && rd16(ip + 26) != 0 && udp_sum(ip) == 0);
	MUST(len - BOOTP >= 300 && b[0] == 1 && b[1] == 1 && b[2] == 6 && b[3] == 0 && rd16(b + 10) == 0);
	MUST(rd32(b + 16) == 0 && rd32(b + 20) == 0 && rd32(b + 24) == 0 && !memcmp(b + 28, MAC, 6));
	for (i = 34; i < 236; i++)
		MUST(b[i] == 0);
	MUST(rd32(b + 236) == 0x63825363);
	for (i = OPTS; f[i] != 255; i += 2u + f[i + 1])
		MUST(f[i] != 0 && i + 2 < len && i + 2 + f[i + 1] < len);
	for (i++; i < len; i++)
		MUST(f[i] == 0);
}

static const uint8_t *copt(const struct frame *f, uint8_t code, size_t *len)
{
	for (size_t i = OPTS; f->b[i] != 255; i += 2u + f->b[i + 1]) {
		if (f->b[i] == code) {
			*len = f->b[i + 1];
			return f->b + i + 2;
		}
	}
	return NULL;
}

static size_t copt_codes(const struct frame *f, uint8_t *codes, size_t max)
{
	size_t n = 0;
	for (size_t i = OPTS; f->b[i] != 255; i += 2u + f->b[i + 1]) {
		MUST(n < max);
		codes[n++] = f->b[i];
	}
	return n;
}

// True when a holds exactly the members of b, each once.
static bool same_set(const uint8_t *a, size_t na, const uint8_t *b, size_t nb)
{
	if (na != nb)
		return false;
	for (size_t i = 0; i < nb; i++) {
		size_t hits = 0;
		for (size_t j = 0; j < na; j++)
			hits += a[j] == b[i];
		if (hits != 1)
			return false;
	}
	return true;
}

static bool has_opts(const struct frame *f, const uint8_t *want, size_t n)
{
	uint8_t codes[16];
	return same_set(codes, copt_codes(f, codes, sizeof(codes)), want, n);
}

static bool cb_tx(void *ctx, const uint8_t *f, size_t len)
{
	struct env *e = ctx;
	struct frame *dst;

	MUST(len >= 60 && len <= TETHER_FRAME_MAX);
	MUST(!memcmp(f + 6, MAC, 6));
	if (e->tx_fail)
		return false;
	e->n_tx++;
	if (rd16(f + 12) == 0x0806) {
		MUST(len == 60);
		dst = &e->arp;
		e->n_arp++;
	} else if (!e->sending && is_dhcp_client(f, len)) {
		must_dhcp(f, len);
		dst = &e->dhcp;
		if (e->n_dhcp < 32) {
			e->dhcp_at[e->n_dhcp] = e->now;
			e->dhcp_type[e->n_dhcp] = f[OPTS + 2];
		}
		e->n_dhcp++;
	} else {
		// Anything else may only leave through tether_send_ip.
		MUST(e->sending);
		dst = &e->ip;
		e->n_ip++;
	}
	memcpy(dst->b, f, len);
	dst->len = len;
	return true;
}

static void cb_ip_in(void *ctx, uint8_t *pkt, size_t len, size_t cap)
{
	struct env *e = ctx;

	MUST(len <= cap && cap == TETHER_MTU && ((uintptr_t)pkt & 3) == 0);
	e->ip_calls++;
	e->ip_len = len;
	e->ip_cap = cap;
	memcpy(e->ip_pkt, pkt, len);
	memset(pkt + len, 0xa5, cap - len);
	if (e->ip_echo) {
		uint8_t a[4];
		memcpy(a, pkt + 12, 4);
		memcpy(pkt + 12, pkt + 16, 4);
		memcpy(pkt + 16, a, 4);
		e->sending = true;
		e->ip_echo_ok = tether_send_ip(e->t, pkt, len);
		e->sending = false;
	}
}

static void cb_tel(void *ctx, const uint8_t *payload, size_t len)
{
	struct env *e = ctx;

	MUST(len <= sizeof(e->tel));
	e->tel_calls++;
	e->tel_len = len;
	memcpy(e->tel, payload, len);
}

static void cb_lease(void *ctx, uint32_t addr, uint32_t mask, uint32_t gw)
{
	struct env *e = ctx;

	// The module must already show what it reports.
	MUST(tether_addr(e->t) == addr && tether_gw(e->t) == gw);
	e->lease_calls++;
	e->l_addr = addr;
	e->l_mask = mask;
	e->l_gw = gw;
}

static uint32_t cb_rnd(void *ctx)
{
	struct env *e = ctx;

	if (e->rnd_fixed)
		return e->rnd_val;
	e->rnd_state = e->rnd_state * 1664525u + 1013904223u;
	return e->rnd_state >> 4;
}

static void env_init(struct env *e)
{
	tether_cfg_t cfg = {
		.tx = cb_tx, .ip_in = cb_ip_in, .telemetry = cb_tel, .lease = cb_lease, .rnd = cb_rnd, .ctx = e,
		.telemetry_port = TEL_PORT, .forbidden = e->forbidden, .n_forbidden = 2,
	};

	memset(e, 0, sizeof(*e));
	e->t = malloc(sizeof(tether_t));
	e->now = 1000;
	e->step = 100;
	e->rnd_state = 12345;
	e->p = (struct lease_params){
		.addr = IP(192, 168, 77, 37), .mask = 0xffffff00, .gw = IP(192, 168, 77, 1),
		.server = IP(192, 168, 77, 1), .lease = 3600,
	};
	e->forbidden[0] = (tether_prefix_t){ IP(10, 0, 0, 0), 0xff000000 };
	e->forbidden[1] = (tether_prefix_t){ IP(192, 168, 42, 0), 0xffffff00 };
	tether_init(e->t, &cfg);
}

static void env_free(struct env *e)
{
	free(e->t);
}

// Hands the module an exact-size heap copy so ASan catches reads past len.
static void feed(struct env *e, const uint8_t *f, size_t len)
{
	uint8_t *p = malloc(len ? len : 1);

	memcpy(p, f, len);
	tether_rx(e->t, p, len, e->now);
	free(p);
}

static size_t ip_frame(uint8_t *f, const uint8_t *dmac, const uint8_t *smac, uint8_t proto, uint32_t src, uint32_t dst,
		       const uint8_t *payload, size_t plen)
{
	uint8_t *ip = f + ETH;

	memcpy(f, dmac, 6);
	memcpy(f + 6, smac, 6);
	wr16(f + 12, 0x0800);
	memset(ip, 0, 20);
	ip[0] = 0x45;
	wr16(ip + 2, (uint16_t)(20 + plen));
	ip[8] = 64;
	ip[9] = proto;
	wr32(ip + 12, src);
	wr32(ip + 16, dst);
	wr16(ip + 10, csum_fold(csum_add(0, ip, 20)));
	memcpy(ip + 20, payload, plen);
	return ETH + 20 + plen;
}

static size_t udp_frame(uint8_t *f, const uint8_t *dmac, const uint8_t *smac, uint32_t src, uint16_t sport,
			uint32_t dst, uint16_t dport, const uint8_t *payload, size_t plen)
{
	uint8_t u[TETHER_MTU];
	size_t n;

	wr16(u, sport);
	wr16(u + 2, dport);
	wr16(u + 4, (uint16_t)(8 + plen));
	wr16(u + 6, 0);
	memcpy(u + 8, payload, plen);
	n = ip_frame(f, dmac, smac, 17, src, dst, u, 8 + plen);
	fix(f);
	return n;
}

static size_t arp_frame(uint8_t *f, const uint8_t *dmac, const uint8_t *smac, uint16_t op, const uint8_t *sha,
			uint32_t spa, const uint8_t *tha, uint32_t tpa)
{
	memset(f, 0, 60);
	memcpy(f, dmac, 6);
	memcpy(f + 6, smac, 6);
	wr16(f + 12, 0x0806);
	wr16(f + 14, 1);
	wr16(f + 16, 0x0800);
	f[18] = 6;
	f[19] = 4;
	wr16(f + 20, op);
	memcpy(f + 22, sha, 6);
	wr32(f + 28, spa);
	memcpy(f + 32, tha, 6);
	wr32(f + 38, tpa);
	return 60;
}

// ARP from the gateway address, sent from mac, asking for or answering our address.
static void gw_arp(struct env *e, uint16_t op, const uint8_t *mac)
{
	uint8_t f[60];

	feed(e, f, arp_frame(f, MAC, mac, op, mac, e->p.gw, MAC, e->p.addr));
}

static size_t opt(uint8_t *b, size_t n, uint8_t code, uint8_t len, const uint8_t *v)
{
	b[n] = code;
	b[n + 1] = len;
	memcpy(b + n + 2, v, len);
	return n + 2 + len;
}

static size_t opt32(uint8_t *b, size_t n, uint8_t code, uint32_t v)
{
	uint8_t x[4];

	wr32(x, v);
	return opt(b, n, code, 4, x);
}

static uint32_t client_xid(const struct env *e)
{
	return rd32(e->dhcp.b + BOOTP + 4);
}

// BOOTP reply payload. Options come out as 53, 54, 51, 1, 3, [58], [59], end.
static size_t reply_bootp(uint8_t *b, uint32_t xid, uint8_t type, const struct lease_params *p)
{
	size_t n = 240;

	memset(b, 0, 240);
	b[0] = 2;
	b[1] = 1;
	b[2] = 6;
	wr32(b + 4, xid);
	wr32(b + 16, type == T_NAK ? 0 : p->addr);
	memcpy(b + 28, MAC, 6);
	wr32(b + 236, 0x63825363);
	n = opt(b, n, 53, 1, &type);
	n = opt32(b, n, 54, p->server);
	if (type != T_NAK) {
		if (!p->no_lease)
			n = opt32(b, n, 51, p->lease);
		if (!p->no_mask)
			n = opt32(b, n, 1, p->mask);
		if (!p->no_router)
			n = opt32(b, n, 3, p->gw);
		if (p->has_t1)
			n = opt32(b, n, 58, p->t1);
		if (p->has_t2)
			n = opt32(b, n, 59, p->t2);
	}
	b[n++] = 255;
	return n;
}

static size_t dhcp_frame(uint8_t *f, const struct lease_params *p, const uint8_t *b, size_t n)
{
	return udp_frame(f, MAC, PHONE, p->server, 67, p->addr, 68, b, n);
}

static void send_reply(struct env *e, uint8_t type, const struct lease_params *p)
{
	uint8_t f[TETHER_FRAME_MAX], b[400];

	feed(e, f, dhcp_frame(f, p, b, reply_bootp(b, client_xid(e), type, p)));
}

// The fake phone answers what the module sent since the last call, as far as it is switched on.
static void phone_step(struct env *e)
{
	while (e->seen_dhcp != e->n_dhcp) {
		size_t l;
		uint8_t type = *copt(&e->dhcp, 53, &l);

		e->seen_dhcp = e->n_dhcp;
		if (e->phone_dhcp)
			send_reply(e, type == T_DISCOVER ? T_OFFER : e->phone_nak ? T_NAK : T_ACK, &e->p);
	}
	if (e->seen_arp != e->n_arp) {
		e->seen_arp = e->n_arp;
		if (e->phone_arp && rd16(e->arp.b + 20) == 1 && rd32(e->arp.b + 38) == e->p.gw)
			gw_arp(e, 2, PHONE);
	}
}

static void run(struct env *e, uint32_t ms)
{
	for (uint32_t el = 0; el < ms; el += e->step) {
		e->now += e->step;
		tether_tick(e->t, e->now);
		phone_step(e);
	}
}

static void run_to(struct env *e, uint32_t t)
{
	run(e, t - e->now);
}

static bool run_until_dhcp(struct env *e, uint32_t max_ms)
{
	unsigned n = e->n_dhcp;

	for (uint32_t el = 0; el < max_ms && e->n_dhcp == n; el += e->step)
		run(e, e->step);
	return e->n_dhcp != n;
}

static void to_discover(struct env *e)
{
	tether_link(e->t, true, MAC, e->now);
	MUST(run_until_dhcp(e, 1100));
	MUST(tether_state(e->t) == TETHER_DISCOVER);
}

static void to_request(struct env *e)
{
	to_discover(e);
	send_reply(e, T_OFFER, &e->p);
	MUST(tether_state(e->t) == TETHER_REQUEST);
}

static void to_bound(struct env *e)
{
	to_request(e);
	send_reply(e, T_ACK, &e->p);
	MUST(tether_state(e->t) == TETHER_BOUND);
}

static void to_bound_gw(struct env *e)
{
	to_bound(e);
	gw_arp(e, 2, PHONE);
	e->seen_arp = e->n_arp;
	MUST(tether_gw_age_ms(e->t, e->now) == 0);
}

// Sends through tether_send_ip from an exact-size buffer and keeps the header the module wrote in front of the packet.
static bool send_pkt(struct env *e, const uint8_t *pkt, size_t len)
{
	uint8_t *buf = malloc(ETH + len);
	bool ok;

	memset(buf, 0xee, ETH);
	if (len)
		memcpy(buf + ETH, pkt, len);
	e->sending = true;
	ok = tether_send_ip(e->t, buf + ETH, len);
	e->sending = false;
	memcpy(e->sent_hdr, buf, ETH);
	free(buf);
	return ok;
}

static bool send_small(struct env *e)
{
	uint8_t f[64], payload[8] = { 8, 0, 0xf7, 0xff };

	return send_pkt(e, f + ETH, ip_frame(f, PHONE, MAC, 1, e->p.addr, IP(1, 1, 1, 1), payload, 8) - ETH);
}

// True when the frame was counted as dropped and nothing else happened.
static bool dropped(struct env *e, const uint8_t *f, size_t len)
{
	const tether_stats_t *s = tether_stats(e->t);
	uint32_t d = s->rx_dropped, r = s->rx_frames, dh = s->dhcp_rx;
	unsigned tx = e->n_tx, ip = e->ip_calls, tel = e->tel_calls, lease = e->lease_calls;

	feed(e, f, len);
	return s->rx_dropped == d + 1 && s->rx_frames == r + 1 && s->dhcp_rx == dh && e->n_tx == tx && e->ip_calls == ip &&
	       e->tel_calls == tel && e->lease_calls == lease;
}

static void test_bind(void)
{
	static const uint8_t prl[] = { 1, 3, 51, 54, 58, 59 };
	static const uint8_t disc_opts[] = { 53, 61, 55, 57 }, req_opts[] = { 53, 61, 50, 54, 55 };
	struct env e;
	const tether_stats_t *s;
	const uint8_t *v, *f, *ip, *b;
	uint32_t xid;
	size_t l;

	env_init(&e);
	s = tether_stats(e.t);
	f = e.dhcp.b;
	ip = f + ETH;
	b = f + BOOTP;
	CHECK(tether_state(e.t) == TETHER_DOWN);
	run(&e, 2000);
	CHECK(e.n_tx == 0);
	tether_link(e.t, true, MAC, e.now);
	CHECK(tether_state(e.t) == TETHER_DISCOVER);
	CHECK(e.n_tx == 0);
	CHECK(tether_addr(e.t) == 0 && tether_gw(e.t) == 0);
	CHECK(run_until_dhcp(&e, 1100));

	CHECK(e.n_tx == 1 && e.dhcp.len >= 60 && e.dhcp.len <= TETHER_FRAME_MAX);
	CHECK(!memcmp(f, BCAST, 6) && !memcmp(f + 6, MAC, 6));
	CHECK(rd32(ip + 12) == 0 && rd32(ip + 16) == 0xffffffff);
	CHECK(ip_csum_ok(ip) && rd16(ip + 26) != 0 && udp_sum(ip) == 0);
	CHECK(b[0] == 1 && b[1] == 1 && b[2] == 6);
	CHECK(rd16(b + 8) == 0);
	CHECK(rd16(b + 10) == 0);
	CHECK(rd32(b + 12) == 0);
	CHECK(!memcmp(b + 28, MAC, 6));
	xid = rd32(b + 4);
	CHECK(has_opts(&e.dhcp, disc_opts, sizeof(disc_opts)));
	CHECK(!copt(&e.dhcp, 12, &l) && !copt(&e.dhcp, 60, &l));
	v = copt(&e.dhcp, 53, &l);
	CHECK(v && l == 1 && v[0] == T_DISCOVER);
	v = copt(&e.dhcp, 61, &l);
	CHECK(v && l == 7 && v[0] == 1 && !memcmp(v + 1, MAC, 6));
	v = copt(&e.dhcp, 55, &l);
	CHECK(v && same_set(v, l, prl, sizeof(prl)));
	v = copt(&e.dhcp, 57, &l);
	CHECK(v && l == 2 && rd16(v) == 1500);

	send_reply(&e, T_OFFER, &e.p);
	CHECK(tether_state(e.t) == TETHER_REQUEST);
	CHECK(e.n_tx == 2 && e.n_dhcp == 2);
	CHECK(!memcmp(f, BCAST, 6) && rd32(ip + 12) == 0 && rd32(ip + 16) == 0xffffffff);
	CHECK(rd32(b + 4) == xid && rd32(b + 12) == 0 && rd16(b + 10) == 0);
	CHECK(has_opts(&e.dhcp, req_opts, sizeof(req_opts)));
	v = copt(&e.dhcp, 53, &l);
	CHECK(v && l == 1 && v[0] == T_REQUEST);
	v = copt(&e.dhcp, 61, &l);
	CHECK(v && l == 7 && v[0] == 1 && !memcmp(v + 1, MAC, 6));
	v = copt(&e.dhcp, 50, &l);
	CHECK(v && l == 4 && rd32(v) == e.p.addr);
	v = copt(&e.dhcp, 54, &l);
	CHECK(v && l == 4 && rd32(v) == e.p.server);
	v = copt(&e.dhcp, 55, &l);
	CHECK(v && same_set(v, l, prl, sizeof(prl)));
	CHECK(e.lease_calls == 0 && tether_addr(e.t) == 0);

	send_reply(&e, T_ACK, &e.p);
	CHECK(tether_state(e.t) == TETHER_BOUND);
	CHECK(e.lease_calls == 1 && e.l_addr == e.p.addr && e.l_mask == e.p.mask && e.l_gw == e.p.gw);
	CHECK(tether_addr(e.t) == e.p.addr && tether_gw(e.t) == e.p.gw);
	CHECK(tether_gw_age_ms(e.t, e.now) == UINT32_MAX);
	CHECK(s->dhcp_tx == 2 && s->dhcp_rx == 2 && s->dhcp_bad == 0 && s->leases == 1 && s->lease_refused == 0);
	CHECK(s->rx_frames == 2 && s->rx_dropped == 0 && e.t->fails == 0);
	// A second ACK changes nothing.
	send_reply(&e, T_ACK, &e.p);
	CHECK(e.lease_calls == 1 && s->leases == 1 && s->dhcp_bad == 0 && tether_state(e.t) == TETHER_BOUND);
	env_free(&e);
}

enum { K_XOR, K_SET, K_RELEN, K_PAD, K_NOEND, K_OVERRUN, K_NOLEN, K_OVERLOAD, K_YI0 };
enum { PH_OFFER = 1, PH_ACK = 2, PH_BOTH = 3 };

struct mut {
	const char *name;
	int kind;
	unsigned a, b;
	int phases;
};

// Rewrites the options of a reply with one option's length changed.
static void relen(uint8_t *b, size_t *n, uint8_t code, uint8_t len)
{
	uint8_t old[64], v[16];
	size_t i = 0, m = 240;

	memcpy(old, b + 240, *n - 240);
	while (old[i] != 255) {
		uint8_t c = old[i], l = old[i + 1];
		memset(v, 0, sizeof(v));
		memcpy(v, old + i + 2, l);
		m = opt(b, m, c, c == code ? len : l, v);
		i += 2u + l;
	}
	b[m++] = 255;
	*n = m;
}

static void mutate(const struct mut *m, uint8_t *b, size_t *n)
{
	switch (m->kind) {
	case K_XOR:
		b[m->a] ^= (uint8_t)m->b;
		break;
	case K_SET:
		b[m->a] = (uint8_t)m->b;
		break;
	case K_RELEN:
		relen(b, n, (uint8_t)m->a, (uint8_t)m->b);
		break;
	case K_PAD:
		memset(b + m->a, 0, m->b);
		break;
	case K_NOEND:
		(*n)--;
		break;
	case K_OVERRUN:
		// Option 43 claims ten bytes, one is there.
		b[*n - 1] = 43;
		b[(*n)++] = 10;
		b[(*n)++] = 1;
		break;
	case K_NOLEN:
		b[*n - 1] = 43;
		break;
	case K_OVERLOAD:
		b[*n - 1] = 52;
		b[(*n)++] = 1;
		b[(*n)++] = 1;
		b[(*n)++] = 255;
		break;
	case K_YI0:
		wr32(b + 16, 0);
		break;
	}
}

// Offsets follow the option order of reply_bootp: 53 at 240, 54 at 243, 51 at 249, 1 at 255, 3 at 261.
static const struct mut muts[] = {
	{ "wrong xid", K_XOR, 7, 1, PH_BOTH },
	{ "wrong chaddr", K_XOR, 33, 1, PH_BOTH },
	{ "missing cookie", K_XOR, 238, 0xff, PH_BOTH },
	{ "op is a request", K_SET, 0, 1, PH_BOTH },
	{ "htype", K_SET, 1, 6, PH_BOTH },
	{ "hlen", K_SET, 2, 16, PH_BOTH },
	{ "option past the end", K_OVERRUN, 0, 0, PH_BOTH },
	{ "option without length", K_NOLEN, 0, 0, PH_BOTH },
	{ "overload", K_OVERLOAD, 0, 0, PH_BOTH },
	{ "no end option", K_NOEND, 0, 0, PH_BOTH },
	{ "no message type", K_PAD, 240, 3, PH_BOTH },
	{ "no server id", K_PAD, 243, 6, PH_BOTH },
	{ "type length 2", K_RELEN, 53, 2, PH_BOTH },
	{ "mask length 3", K_RELEN, 1, 3, PH_BOTH },
	{ "router length 0", K_RELEN, 3, 0, PH_BOTH },
	{ "router length 6", K_RELEN, 3, 6, PH_BOTH },
	{ "lease length 2", K_RELEN, 51, 2, PH_BOTH },
	{ "server id length 5", K_RELEN, 54, 5, PH_BOTH },
	{ "yiaddr zero", K_YI0, 0, 0, PH_OFFER },
	{ "yiaddr is not the requested address", K_XOR, 19, 1, PH_ACK },
	{ "other server id", K_XOR, 248, 1, PH_ACK },
};

static void test_reject(void)
{
	for (int phase = PH_OFFER; phase <= PH_ACK; phase++) {
		struct env e;
		const tether_stats_t *s;
		uint8_t f[TETHER_FRAME_MAX], b[400], type = phase == PH_OFFER ? T_OFFER : T_ACK;
		tether_state_t st = phase == PH_OFFER ? TETHER_DISCOVER : TETHER_REQUEST;
		unsigned tx;
		size_t n, len;

		env_init(&e);
		s = tether_stats(e.t);
		if (phase == PH_OFFER)
			to_discover(&e);
		else
			to_request(&e);
		tx = e.n_tx;
		for (size_t i = 0; i < sizeof(muts) / sizeof(muts[0]); i++) {
			uint32_t bad = s->dhcp_bad, rx = s->dhcp_rx;

			if (!(muts[i].phases & phase))
				continue;
			where = muts[i].name;
			n = reply_bootp(b, client_xid(&e), type, &e.p);
			mutate(&muts[i], b, &n);
			feed(&e, f, dhcp_frame(f, &e.p, b, n));
			CHECK(s->dhcp_rx == rx + 1 && s->dhcp_bad == bad + 1);
			CHECK(tether_state(e.t) == st && e.n_tx == tx && e.lease_calls == 0 && s->rx_dropped == 0);
		}
		where = "udp checksum";
		len = dhcp_frame(f, &e.p, b, reply_bootp(b, client_xid(&e), type, &e.p));
		f[len - 2] ^= 0x40;
		n = s->dhcp_bad;
		feed(&e, f, len);
		CHECK(s->dhcp_bad == n + 1 && tether_state(e.t) == st && e.n_tx == tx);
		where = "udp length field past the packet";
		f[len - 2] ^= 0x40;
		wr16(f + ETH + 24, (uint16_t)(rd16(f + ETH + 24) + 1));
		feed(&e, f, len);
		CHECK(s->dhcp_bad == n + 2 && tether_state(e.t) == st && e.n_tx == tx);
		where = "udp length field below the header";
		wr16(f + ETH + 24, 7);
		feed(&e, f, len);
		wr16(f + ETH + 26, 0);
		feed(&e, f, len);
		CHECK(s->dhcp_bad == n + 4 && tether_state(e.t) == st && e.n_tx == tx);
		where = "wrong destination mac";
		len = dhcp_frame(f, &e.p, b, reply_bootp(b, client_xid(&e), type, &e.p));
		f[5] ^= 1;
		CHECK(dropped(&e, f, len) && tether_state(e.t) == st);

		// The same reply without a checksum and with other options around the ones we read is taken.
		where = "good";
		n = reply_bootp(b, client_xid(&e), type, &e.p) - 1;
		b[n++] = 0;
		n = opt32(b, n, 6, IP(8, 8, 8, 8));
		n = opt(b, n, 12, 5, (const uint8_t *)"phone");
		b[n++] = 255;
		len = dhcp_frame(f, &e.p, b, n);
		wr16(f + ETH + 26, 0);
		n = s->dhcp_bad;
		feed(&e, f, len);
		CHECK(tether_state(e.t) == (phase == PH_OFFER ? TETHER_REQUEST : TETHER_BOUND) && s->dhcp_bad == n);
		CHECK(e.lease_calls == (phase == PH_ACK ? 1u : 0u));
		where = "";
		env_free(&e);
	}
}

static void test_truncated(void)
{
	for (int phase = PH_OFFER; phase <= PH_ACK; phase++) {
		struct env e;
		const tether_stats_t *s;
		uint8_t f[TETHER_FRAME_MAX], b[400], type = phase == PH_OFFER ? T_OFFER : T_ACK;
		tether_state_t st = phase == PH_OFFER ? TETHER_DISCOVER : TETHER_REQUEST;
		unsigned tx;
		size_t n, len;

		env_init(&e);
		s = tether_stats(e.t);
		if (phase == PH_OFFER)
			to_discover(&e);
		else
			to_request(&e);
		tx = e.n_tx;
		n = reply_bootp(b, client_xid(&e), type, &e.p);
		len = dhcp_frame(f, &e.p, b, n);

		// The frame cut short as it is.
		for (size_t k = 0; k < len; k++) {
			uint32_t d = s->rx_dropped;

			feed(&e, f, k);
			CHECK(s->rx_dropped == d + 1);
			CHECK(tether_state(e.t) == st && e.n_tx == tx && e.lease_calls == 0);
		}
		// The message cut short with lengths and checksums that agree, so the DHCP parser sees it.
		for (size_t k = 0; k < n; k++) {
			uint32_t bad = s->dhcp_bad;
			uint8_t g[TETHER_FRAME_MAX];

			feed(&e, g, dhcp_frame(g, &e.p, b, k));
			CHECK(s->dhcp_bad == bad + 1);
			CHECK(tether_state(e.t) == st && e.n_tx == tx && e.lease_calls == 0);
		}
		// Whole, with padding after the IP length.
		memset(f + len, 0x5a, 10);
		feed(&e, f, len + 10);
		CHECK(tether_state(e.t) == (phase == PH_OFFER ? TETHER_REQUEST : TETHER_BOUND));
		env_free(&e);
	}
}

struct vet {
	const char *name;
	bool ok;
	struct lease_params p;
};

#define SRV IP(192, 168, 77, 1)
#define L(a, m, g, l) { .addr = a, .mask = m, .gw = g, .server = g, .lease = l }
#define HOME .addr = IP(192, 168, 77, 37), .mask = 0xffffff00, .gw = SRV, .server = SRV, .lease = 3600
static const struct vet vets[] = {
	{ "plain /24", true, { HOME } },
	{ "/16", true, L(IP(172, 20, 5, 37), 0xffff0000, IP(172, 20, 0, 1), 3600) },
	{ "/30", true, L(IP(192, 168, 77, 37), 0xfffffffc, IP(192, 168, 77, 38), 3600) },
	{ "lease 60 s", true, L(IP(192, 168, 77, 37), 0xffffff00, SRV, 60) },
	{ "next to a forbidden prefix", true, L(IP(192, 168, 43, 37), 0xffffff00, IP(192, 168, 43, 1), 3600) },
	{ "mask /8", false, L(IP(172, 20, 5, 37), 0xff000000, IP(172, 20, 0, 1), 3600) },
	{ "mask /15", false, L(IP(172, 20, 5, 37), 0xfffe0000, IP(172, 20, 0, 1), 3600) },
	{ "mask /31", false, L(IP(192, 168, 77, 37), 0xfffffffe, IP(192, 168, 77, 36), 3600) },
	{ "mask /32", false, L(IP(192, 168, 77, 37), 0xffffffff, IP(192, 168, 77, 37), 3600) },
	{ "mask 0", false, L(IP(192, 168, 77, 37), 0, SRV, 3600) },
	{ "non-contiguous mask", false, L(IP(192, 168, 77, 37), 0xffffff0f, IP(192, 168, 77, 21), 3600) },
	{ "gateway outside the subnet", false, L(IP(192, 168, 77, 37), 0xffffff00, IP(192, 168, 78, 1), 3600) },
	{ "gateway is the address", false, L(IP(192, 168, 77, 37), 0xffffff00, IP(192, 168, 77, 37), 3600) },
	{ "gateway is the network address", false, L(IP(192, 168, 77, 37), 0xffffff00, IP(192, 168, 77, 0), 3600) },
	{ "gateway is the broadcast address", false, L(IP(192, 168, 77, 37), 0xffffff00, IP(192, 168, 77, 255), 3600) },
	{ "address is the network address", false, L(IP(192, 168, 77, 0), 0xffffff00, SRV, 3600) },
	{ "address is the broadcast address", false, L(IP(192, 168, 77, 255), 0xffffff00, SRV, 3600) },
	{ "multicast address", false, L(IP(224, 0, 0, 37), 0xffffff00, IP(224, 0, 0, 1), 3600) },
	{ "class E address", false, L(IP(250, 1, 2, 37), 0xffffff00, IP(250, 1, 2, 1), 3600) },
	{ "address in 0/8", false, L(IP(0, 1, 2, 37), 0xffffff00, IP(0, 1, 2, 1), 3600) },
	{ "loopback address", false, L(IP(127, 0, 0, 37), 0xffffff00, IP(127, 0, 0, 1), 3600) },
	{ "inside a forbidden prefix", false, L(IP(10, 1, 2, 37), 0xffffff00, IP(10, 1, 2, 1), 3600) },
	{ "contains a forbidden prefix", false, L(IP(192, 168, 77, 37), 0xffff0000, SRV, 3600) },
	{ "equals a forbidden prefix", false, L(IP(192, 168, 42, 37), 0xffffff00, IP(192, 168, 42, 1), 3600) },
	{ "server id outside the subnet", false,
	  { .addr = IP(192, 168, 77, 37), .mask = 0xffffff00, .gw = SRV, .server = IP(8, 8, 8, 8), .lease = 3600 } },
	{ "no lease time", false, { HOME, .no_lease = true } },
	{ "lease 59 s", false, L(IP(192, 168, 77, 37), 0xffffff00, SRV, 59) },
	{ "lease 0", false, L(IP(192, 168, 77, 37), 0xffffff00, SRV, 0) },
	{ "no mask", false, { HOME, .no_mask = true } },
	{ "no router", false, { HOME, .no_router = true } },
};

static void test_vetting(void)
{
	struct env e;
	const tether_stats_t *s;
	uint8_t b[400], f[TETHER_FRAME_MAX];
	uint32_t xid;
	unsigned n;
	size_t len;

	for (size_t i = 0; i < sizeof(vets) / sizeof(vets[0]); i++) {
		where = vets[i].name;
		env_init(&e);
		s = tether_stats(e.t);
		e.p = vets[i].p;
		to_request(&e);
		send_reply(&e, T_ACK, &e.p);
		CHECK(s->dhcp_bad == 0);
		if (vets[i].ok) {
			CHECK(tether_state(e.t) == TETHER_BOUND && s->lease_refused == 0 && e.lease_calls == 1);
			CHECK(e.l_addr == e.p.addr && e.l_mask == e.p.mask && e.l_gw == e.p.gw);
		} else {
			CHECK(tether_state(e.t) == TETHER_DISCOVER && s->lease_refused == 1 && e.lease_calls == 0);
			CHECK(tether_addr(e.t) == 0 && tether_gw(e.t) == 0 && s->leases == 0 && s->lease_lost == 0);
			CHECK(e.n_arp == 0);
		}
		env_free(&e);
	}

	where = "backoff after a refusal";
	env_init(&e);
	s = tether_stats(e.t);
	e.p.lease = 10;
	to_request(&e);
	xid = client_xid(&e);
	send_reply(&e, T_ACK, &e.p);
	CHECK(tether_state(e.t) == TETHER_DISCOVER && s->lease_refused == 1);
	n = e.n_dhcp;
	// The refused ACK again, and an OFFER, before the new DISCOVER has gone out.
	len = dhcp_frame(f, &e.p, b, reply_bootp(b, xid, T_ACK, &e.p));
	feed(&e, f, len);
	len = dhcp_frame(f, &e.p, b, reply_bootp(b, e.t->xid, T_OFFER, &e.p));
	feed(&e, f, len);
	CHECK(tether_state(e.t) == TETHER_DISCOVER && s->lease_refused == 1 && e.n_dhcp == n);
	run(&e, 1400);
	CHECK(e.n_dhcp == n);
	run(&e, 1200);
	CHECK(e.n_dhcp == n + 1 && e.dhcp_type[n] == T_DISCOVER && client_xid(&e) != xid);
	env_free(&e);

	where = "the first instance of a repeated option counts";
	for (int first_good = 0; first_good < 2; first_good++) {
		env_init(&e);
		to_request(&e);
		len = reply_bootp(b, client_xid(&e), T_ACK, &e.p) - 1;
		len = opt32(b, len, 51, first_good ? 5 : 3600);
		b[len++] = 255;
		if (!first_good)
			wr32(b + 251, 5);
		feed(&e, f, dhcp_frame(f, &e.p, b, len));
		CHECK(tether_state(e.t) == (first_good ? TETHER_BOUND : TETHER_DISCOVER));
		env_free(&e);
	}

	for (int first_ack = 0; first_ack < 2; first_ack++) {
		uint8_t second = first_ack ? T_NAK : T_ACK;

		env_init(&e);
		to_request(&e);
		len = reply_bootp(b, client_xid(&e), T_ACK, &e.p) - 1;
		len = opt(b, len, 53, 1, &second);
		b[len++] = 255;
		b[242] = first_ack ? T_ACK : T_NAK;
		feed(&e, f, dhcp_frame(f, &e.p, b, len));
		CHECK(tether_state(e.t) == (first_ack ? TETHER_BOUND : TETHER_DISCOVER));
		env_free(&e);
	}

	where = "router list";
	env_init(&e);
	to_request(&e);
	len = reply_bootp(b, client_xid(&e), T_ACK, &e.p);
	relen(b, &len, 3, 8);
	wr32(b + 267, IP(192, 168, 77, 9));
	feed(&e, f, dhcp_frame(f, &e.p, b, len));
	CHECK(tether_state(e.t) == TETHER_BOUND && tether_gw(e.t) == e.p.gw);
	env_free(&e);
	where = "";
}

static void test_server_id_and_nak(void)
{
	struct env e;
	const tether_stats_t *s;
	struct lease_params other;
	uint8_t b[400], f[TETHER_FRAME_MAX];
	uint32_t xid;
	unsigned n;

	env_init(&e);
	s = tether_stats(e.t);
	to_request(&e);
	xid = client_xid(&e);
	other = e.p;
	other.server = IP(192, 168, 77, 2);
	send_reply(&e, T_ACK, &other);
	CHECK(tether_state(e.t) == TETHER_REQUEST && s->dhcp_bad == 1 && e.lease_calls == 0);
	send_reply(&e, T_NAK, &other);
	CHECK(tether_state(e.t) == TETHER_REQUEST && s->dhcp_bad == 2);
	// A second OFFER does not move the choice.
	send_reply(&e, T_OFFER, &other);
	CHECK(tether_state(e.t) == TETHER_REQUEST && e.n_dhcp == 2 && e.t->server == e.p.server);

	send_reply(&e, T_NAK, &e.p);
	CHECK(tether_state(e.t) == TETHER_DISCOVER && e.lease_calls == 0 && s->lease_lost == 0);
	n = e.n_dhcp;
	// The ACK that would have bound us is too late.
	feed(&e, f, dhcp_frame(f, &e.p, b, reply_bootp(b, xid, T_ACK, &e.p)));
	CHECK(tether_state(e.t) == TETHER_DISCOVER);
	run(&e, 1400);
	CHECK(e.n_dhcp == n);
	run(&e, 1200);
	CHECK(e.n_dhcp == n + 1 && e.dhcp_type[n] == T_DISCOVER && client_xid(&e) != xid);
	// An ACK or NAK while discovering is not ours.
	send_reply(&e, T_ACK, &e.p);
	send_reply(&e, T_NAK, &e.p);
	CHECK(tether_state(e.t) == TETHER_DISCOVER && e.lease_calls == 0);
	send_reply(&e, T_OFFER, &e.p);
	send_reply(&e, T_ACK, &e.p);
	CHECK(tether_state(e.t) == TETHER_BOUND && e.lease_calls == 1);
	env_free(&e);

	// A phone that NAKs every REQUEST is asked again at 2, 4, 8, 16, 32, 60, 60 s.
	env_init(&e);
	e.rnd_fixed = true;
	e.rnd_val = 500;
	e.phone_dhcp = e.phone_nak = true;
	tether_link(e.t, true, MAC, e.now);
	run(&e, 190000);
	CHECK(e.n_dhcp == 16 && tether_state(e.t) == TETHER_DISCOVER && e.lease_calls == 0);
	for (unsigned i = 0; i < 16; i++)
		CHECK(e.dhcp_type[i] == (i % 2 ? T_REQUEST : T_DISCOVER));
	CHECK(e.dhcp_at[2] - e.dhcp_at[0] == 2000 && e.dhcp_at[4] - e.dhcp_at[2] == 4000);
	CHECK(e.dhcp_at[6] - e.dhcp_at[4] == 8000 && e.dhcp_at[8] - e.dhcp_at[6] == 16000);
	CHECK(e.dhcp_at[10] - e.dhcp_at[8] == 32000 && e.dhcp_at[12] - e.dhcp_at[10] == 60000);
	CHECK(e.dhcp_at[14] - e.dhcp_at[12] == 60000);
	// It stays at one a minute however long that goes on.
	run(&e, 20000000);
	n = e.n_dhcp;
	CHECK(e.t->fails == 255 && tether_state(e.t) == TETHER_DISCOVER && e.lease_calls == 0);
	run(&e, 600000);
	CHECK(e.n_dhcp == n + 20);
	// Once it gives a lease the count starts over.
	e.phone_nak = false;
	run(&e, 61000);
	CHECK(tether_state(e.t) == TETHER_BOUND && e.t->fails == 0);
	env_free(&e);
}

static void test_retransmit(void)
{
	static const uint32_t gaps[] = { 2000, 4000, 8000, 16000, 32000, 60000, 60000 };
	struct env e;
	uint32_t t0, at;

	// rnd 500 is a 500 ms start delay and no jitter.
	env_init(&e);
	e.rnd_fixed = true;
	e.rnd_val = 500;
	t0 = e.now;
	tether_link(e.t, true, MAC, e.now);
	run(&e, 400);
	CHECK(e.n_dhcp == 0);
	// An OFFER for the xid we will use, before we asked.
	{
		uint8_t b[400], f[TETHER_FRAME_MAX];
		feed(&e, f, dhcp_frame(f, &e.p, b, reply_bootp(b, 500, T_OFFER, &e.p)));
		CHECK(tether_state(e.t) == TETHER_DISCOVER && e.n_tx == 0);
	}
	run(&e, 190000);
	CHECK(e.n_dhcp == 8 && e.dhcp_at[0] == t0 + 500);
	for (unsigned i = 0; i < 7; i++) {
		CHECK(e.dhcp_at[i + 1] - e.dhcp_at[i] == gaps[i]);
		CHECK(e.dhcp_type[i + 1] == T_DISCOVER);
	}
	CHECK(client_xid(&e) == 500 && rd16(e.dhcp.b + BOOTP + 8) == 182);
	CHECK(tether_stats(e.t)->dhcp_tx == 8);

	// REQUEST at 0, 2, 6 and 14 s, then DISCOVER again 16 s later.
	send_reply(&e, T_OFFER, &e.p);
	at = e.now;
	CHECK(e.n_dhcp == 9 && tether_state(e.t) == TETHER_REQUEST);
	run(&e, 29900);
	CHECK(e.n_dhcp == 12 && tether_state(e.t) == TETHER_REQUEST);
	CHECK(e.dhcp_at[8] == at && e.dhcp_at[9] == at + 2000 && e.dhcp_at[10] == at + 6000 && e.dhcp_at[11] == at + 14000);
	CHECK(e.dhcp_type[8] == T_REQUEST && e.dhcp_type[9] == T_REQUEST && e.dhcp_type[10] == T_REQUEST);
	CHECK(e.dhcp_type[11] == T_REQUEST);
	run(&e, 100);
	CHECK(e.n_dhcp == 13 && e.dhcp_at[12] == at + 30000 && e.dhcp_type[12] == T_DISCOVER);
	CHECK(tether_state(e.t) == TETHER_DISCOVER && rd16(e.dhcp.b + BOOTP + 8) == 0);
	// The ACK for the abandoned REQUEST no longer binds.
	send_reply(&e, T_ACK, &e.p);
	CHECK(tether_state(e.t) == TETHER_DISCOVER && e.lease_calls == 0);
	env_free(&e);

	// The jitter is 500 ms either way.
	for (uint32_t r = 0; r <= 1000; r += 1000) {
		env_init(&e);
		e.rnd_fixed = true;
		e.rnd_val = r;
		t0 = e.now;
		tether_link(e.t, true, MAC, e.now);
		tether_tick(e.t, e.now);
		run(&e, 10000);
		CHECK(e.n_dhcp == 3 && e.dhcp_at[0] == t0 + r);
		CHECK(e.dhcp_at[1] - e.dhcp_at[0] == 1500 + r && e.dhcp_at[2] - e.dhcp_at[1] == 3500 + r);
		env_free(&e);
	}
	env_init(&e);
	tether_link(e.t, true, MAC, e.now);
	run(&e, 200000);
	CHECK(e.n_dhcp >= 8);
	for (unsigned i = 0; i < 7; i++) {
		uint32_t gap = e.dhcp_at[i + 1] - e.dhcp_at[i];
		CHECK(gap >= gaps[i] - 500 && gap <= gaps[i] + 500 + e.step);
	}
	env_free(&e);

	// After many hours it still asks once a minute and the secs field stays at its maximum.
	env_init(&e);
	e.step = 1000;
	e.rnd_fixed = true;
	e.rnd_val = 500;
	tether_link(e.t, true, MAC, e.now);
	run(&e, 70000000);
	CHECK(e.n_dhcp == 1 + 5 + (70000 - 62) / 60 && e.t->tries == 255 && rd16(e.dhcp.b + BOOTP + 8) == 0xffff);
	run(&e, 120000);
	CHECK(e.n_dhcp == 1 + 5 + (70000 - 62) / 60 + 2 && tether_state(e.t) == TETHER_DISCOVER);
	env_free(&e);

	// A tx that refuses frames is retried by the same timers.
	env_init(&e);
	e.tx_fail = true;
	tether_link(e.t, true, MAC, e.now);
	run(&e, 5000);
	CHECK(e.n_tx == 0 && tether_stats(e.t)->dhcp_tx == 0 && tether_state(e.t) == TETHER_DISCOVER);
	e.tx_fail = false;
	CHECK(run_until_dhcp(&e, 5000));
	env_free(&e);
}

// One lease from bind through renewal, rebinding and expiry, starting at clock value t0.
static void lease_cycle(uint32_t t0)
{
	static const uint8_t renew_opts[] = { 53, 61, 55 };
	struct env e;
	const tether_stats_t *s;
	const uint8_t *f, *ip, *b;
	uint32_t start;
	unsigned n;

	env_init(&e);
	s = tether_stats(e.t);
	f = e.dhcp.b;
	ip = f + ETH;
	b = f + BOOTP;
	e.now = t0;
	e.rnd_fixed = true;
	e.rnd_val = 500;
	e.phone_arp = true;
	to_bound_gw(&e);
	start = e.dhcp_at[1];
	n = e.n_dhcp;

	// T1 is half the lease: a unicast REQUEST to the server through the gateway.
	run_to(&e, start + 1800000 - 100);
	CHECK(tether_state(e.t) == TETHER_BOUND && e.n_dhcp == n);
	run(&e, 100);
	CHECK(tether_state(e.t) == TETHER_RENEW && e.n_dhcp == n + 1);
	CHECK(!memcmp(f, PHONE, 6) && rd32(ip + 12) == e.p.addr && rd32(ip + 16) == e.p.server);
	CHECK(rd32(b + 12) == e.p.addr && rd16(b + 8) == 0 && f[OPTS + 2] == T_REQUEST);
	CHECK(has_opts(&e.dhcp, renew_opts, sizeof(renew_opts)));
	CHECK(tether_addr(e.t) == e.p.addr && send_small(&e));
	run(&e, 1900);
	CHECK(e.n_dhcp == n + 1);
	run(&e, 100);
	CHECK(e.n_dhcp == n + 2 && rd16(b + 8) == 2);
	// An ACK for another address is not an answer.
	e.p.addr ^= 2;
	send_reply(&e, T_ACK, &e.p);
	e.p.addr ^= 2;
	CHECK(tether_state(e.t) == TETHER_RENEW && s->dhcp_bad == 1);
	send_reply(&e, T_ACK, &e.p);
	CHECK(tether_state(e.t) == TETHER_BOUND && e.lease_calls == 1 && s->leases == 1 && send_small(&e));

	// The lease now runs from the REQUEST that was answered.
	start = e.dhcp_at[n + 1];
	n = e.n_dhcp;
	run_to(&e, start + 1800000 - 100);
	CHECK(tether_state(e.t) == TETHER_BOUND && e.n_dhcp == n);
	run(&e, 100);
	CHECK(tether_state(e.t) == TETHER_RENEW && e.n_dhcp == n + 1 && !memcmp(f, PHONE, 6));

	// T2 is 7/8: the same REQUEST by broadcast.
	run_to(&e, start + 3150000 - 100);
	CHECK(tether_state(e.t) == TETHER_RENEW && !memcmp(f, PHONE, 6) && rd32(ip + 16) == e.p.server);
	n = e.n_dhcp;
	run(&e, 100);
	CHECK(e.n_dhcp == n + 1 && !memcmp(f, BCAST, 6) && rd32(ip + 12) == e.p.addr && rd32(ip + 16) == 0xffffffff);
	CHECK(rd32(b + 12) == e.p.addr && has_opts(&e.dhcp, renew_opts, sizeof(renew_opts)));
	CHECK(tether_state(e.t) == TETHER_RENEW && tether_addr(e.t) == e.p.addr);
	run(&e, 2000);
	CHECK(e.n_dhcp == n + 2 && !memcmp(f, BCAST, 6));

	run_to(&e, start + 3600000 - 100);
	CHECK(tether_state(e.t) == TETHER_RENEW && e.lease_calls == 1 && send_small(&e));
	n = e.n_dhcp;
	run(&e, 100);
	CHECK(tether_state(e.t) == TETHER_DISCOVER && e.lease_calls == 2);
	CHECK(e.l_addr == 0 && e.l_mask == 0 && e.l_gw == 0 && s->lease_lost == 1);
	CHECK(tether_addr(e.t) == 0 && tether_gw(e.t) == 0 && tether_gw_age_ms(e.t, e.now) == UINT32_MAX);
	CHECK(!send_small(&e));
	CHECK(e.n_dhcp == n + 1 && f[OPTS + 2] == T_DISCOVER && rd32(ip + 12) == 0 && rd32(b + 12) == 0);
	// No ARP once the lease is gone.
	n = e.n_arp;
	run(&e, 1900);
	CHECK(e.n_arp == n);
	e.phone_dhcp = true;
	run(&e, 200);
	CHECK(tether_state(e.t) == TETHER_BOUND && e.lease_calls == 3 && s->leases == 2);
	env_free(&e);
}

static void test_renew_variants(void)
{
	struct env e;
	const tether_stats_t *s;
	const uint8_t *f, *ip;
	uint32_t start, xid;
	unsigned n;

	// Without a gateway MAC the renewal is broadcast. It is a new exchange with its own xid.
	env_init(&e);
	f = e.dhcp.b;
	ip = f + ETH;
	to_bound(&e);
	start = e.dhcp_at[1];
	xid = client_xid(&e);
	run_to(&e, start + 1800000);
	CHECK(tether_state(e.t) == TETHER_RENEW && !memcmp(f, BCAST, 6) && client_xid(&e) != xid);
	CHECK(rd32(ip + 12) == e.p.addr && rd32(ip + 16) == 0xffffffff && rd32(f + BOOTP + 12) == e.p.addr);
	env_free(&e);

	// The lease runs from the REQUEST, not from an ACK that took its time.
	env_init(&e);
	e.rnd_fixed = true;
	e.rnd_val = 500;
	to_request(&e);
	start = e.dhcp_at[1];
	run(&e, 1500);
	send_reply(&e, T_ACK, &e.p);
	CHECK(tether_state(e.t) == TETHER_BOUND && e.n_dhcp == 2);
	run_to(&e, start + 1800000 - 100);
	CHECK(tether_state(e.t) == TETHER_BOUND);
	run(&e, 100);
	CHECK(tether_state(e.t) == TETHER_RENEW);
	env_free(&e);

	// T1 and T2 from the server.
	env_init(&e);
	e.p.has_t1 = e.p.has_t2 = true;
	e.p.t1 = 100;
	e.p.t2 = 200;
	e.phone_arp = true;
	to_bound_gw(&e);
	start = e.dhcp_at[1];
	n = e.n_dhcp;
	run_to(&e, start + 100000 - 100);
	CHECK(tether_state(e.t) == TETHER_BOUND && e.n_dhcp == n);
	run(&e, 100);
	CHECK(tether_state(e.t) == TETHER_RENEW && e.n_dhcp == n + 1 && !memcmp(f, PHONE, 6));
	run_to(&e, start + 200000 - 100);
	CHECK(!memcmp(f, PHONE, 6));
	run(&e, 100);
	CHECK(!memcmp(f, BCAST, 6) && tether_state(e.t) == TETHER_RENEW);
	env_free(&e);

	// Times that make no sense fall back to 1/2 and 7/8.
	for (int i = 0; i < 4; i++) {
		static const uint32_t t1[] = { 300, 0, 100, 4000 }, t2[] = { 200, 200, 3600, 5000 };
		env_init(&e);
		e.p.has_t1 = e.p.has_t2 = true;
		e.p.t1 = t1[i];
		e.p.t2 = t2[i];
		to_bound(&e);
		start = e.dhcp_at[1];
		run_to(&e, start + 1800000 - 100);
		CHECK(tether_state(e.t) == TETHER_BOUND);
		run(&e, 100);
		CHECK(tether_state(e.t) == TETHER_RENEW);
		CHECK(e.t->t2_ms == 3150000);
		env_free(&e);
	}

	// A lease longer than 7 days counts as 7 days.
	env_init(&e);
	e.step = 1000;
	e.p.lease = 0xffffffff;
	to_bound(&e);
	start = e.dhcp_at[1];
	run_to(&e, start + 7 * (DAY_MS / 2) - 1000);
	CHECK(tether_state(e.t) == TETHER_BOUND);
	run(&e, 1000);
	CHECK(tether_state(e.t) == TETHER_RENEW);
	env_free(&e);

	// The shortest lease: T1 30 s, T2 52 s, gone at 60 s.
	env_init(&e);
	e.p.lease = 60;
	to_bound(&e);
	start = e.dhcp_at[1];
	run_to(&e, start + 29900);
	CHECK(tether_state(e.t) == TETHER_BOUND);
	run(&e, 100);
	CHECK(tether_state(e.t) == TETHER_RENEW && !e.t->rebind);
	run_to(&e, start + 52000);
	CHECK(e.t->rebind);
	run_to(&e, start + 59900);
	CHECK(tether_state(e.t) == TETHER_RENEW);
	run(&e, 100);
	CHECK(tether_state(e.t) == TETHER_DISCOVER && e.lease_calls == 2 && e.l_addr == 0);
	env_free(&e);

	// A renewal that moves the gateway is reported and the new gateway is looked up.
	env_init(&e);
	s = tether_stats(e.t);
	e.phone_arp = true;
	to_bound_gw(&e);
	run_to(&e, e.dhcp_at[1] + 1800000);
	CHECK(tether_state(e.t) == TETHER_RENEW && send_small(&e));
	n = e.n_arp;
	e.p.gw = IP(192, 168, 77, 2);
	send_reply(&e, T_ACK, &e.p);
	CHECK(tether_state(e.t) == TETHER_BOUND && e.lease_calls == 2 && s->leases == 2 && s->lease_lost == 0);
	CHECK(e.l_addr == e.p.addr && e.l_mask == e.p.mask && e.l_gw == IP(192, 168, 77, 2));
	CHECK(tether_gw(e.t) == IP(192, 168, 77, 2) && !send_small(&e));
	CHECK(e.n_arp == n + 1 && rd32(e.arp.b + 38) == IP(192, 168, 77, 2));
	gw_arp(&e, 2, PHONE2);
	CHECK(send_small(&e) && !memcmp(e.sent_hdr, PHONE2, 6));
	env_free(&e);

	// A renewal that only changes the mask is reported and keeps the gateway MAC.
	env_init(&e);
	e.phone_arp = true;
	to_bound_gw(&e);
	run_to(&e, e.dhcp_at[1] + 1800000);
	e.p.mask = 0xffffff80;
	send_reply(&e, T_ACK, &e.p);
	CHECK(tether_state(e.t) == TETHER_BOUND && e.lease_calls == 2 && e.l_mask == 0xffffff80 && send_small(&e));
	env_free(&e);

	// A renewal we must refuse ends the lease.
	env_init(&e);
	s = tether_stats(e.t);
	to_bound_gw(&e);
	run_to(&e, e.dhcp_at[1] + 1800000);
	e.p.mask = 0xff000000;
	send_reply(&e, T_ACK, &e.p);
	CHECK(tether_state(e.t) == TETHER_DISCOVER && s->lease_refused == 1 && s->lease_lost == 1);
	CHECK(e.lease_calls == 2 && e.l_addr == 0 && e.l_mask == 0 && e.l_gw == 0 && tether_addr(e.t) == 0);
	CHECK(!send_small(&e));
	env_free(&e);

	// NAK while renewing ends the lease, NAK while bound does nothing.
	env_init(&e);
	s = tether_stats(e.t);
	to_bound_gw(&e);
	send_reply(&e, T_NAK, &e.p);
	CHECK(tether_state(e.t) == TETHER_BOUND && e.lease_calls == 1);
	run_to(&e, e.dhcp_at[1] + 1800000);
	n = e.n_dhcp;
	send_reply(&e, T_NAK, &e.p);
	CHECK(tether_state(e.t) == TETHER_DISCOVER && e.lease_calls == 2 && e.l_addr == 0 && s->lease_lost == 1);
	run(&e, 1400);
	CHECK(e.n_dhcp == n);
	run(&e, 1200);
	CHECK(e.n_dhcp == n + 1 && e.dhcp_type[n] == T_DISCOVER);
	env_free(&e);
}

static void test_arp(void)
{
	struct env e;
	const tether_stats_t *s;
	uint8_t f[64];
	const uint8_t *a;
	uint32_t at;
	unsigned n;

	env_init(&e);
	s = tether_stats(e.t);
	a = e.arp.b;
	to_request(&e);
	// Nobody is answered before we have an address.
	feed(&e, f, arp_frame(f, BCAST, PHONE, 1, PHONE, e.p.gw, ZERO, e.p.addr));
	CHECK(e.n_arp == 0 && s->arp_rx == 1 && s->rx_dropped == 1);
	send_reply(&e, T_ACK, &e.p);
	CHECK(e.n_arp == 1 && s->arp_tx == 1 && e.arp.len == 60);
	CHECK(!memcmp(a, BCAST, 6) && !memcmp(a + 6, MAC, 6) && rd16(a + 12) == 0x0806);
	CHECK(rd16(a + 14) == 1 && rd16(a + 16) == 0x0800 && a[18] == 6 && a[19] == 4 && rd16(a + 20) == 1);
	CHECK(!memcmp(a + 22, MAC, 6) && rd32(a + 28) == e.p.addr && !memcmp(a + 32, ZERO, 6) && rd32(a + 38) == e.p.gw);
	CHECK(!send_small(&e));
	run(&e, 900);
	CHECK(e.n_arp == 1);
	run(&e, 2100);
	CHECK(e.n_arp == 4);

	// Answers that are not the gateway speaking for itself.
	n = s->rx_dropped;
	feed(&e, f, arp_frame(f, MAC, PHONE, 2, PHONE, IP(192, 168, 77, 9), MAC, e.p.addr));
	feed(&e, f, arp_frame(f, MAC, PHONE, 2, PHONE2, e.p.gw, MAC, e.p.addr));
	feed(&e, f, arp_frame(f, MAC, BCAST, 2, BCAST, e.p.gw, MAC, e.p.addr));
	feed(&e, f, arp_frame(f, MAC, ZERO, 2, ZERO, e.p.gw, MAC, e.p.addr));
	feed(&e, f, arp_frame(f, MAC, PHONE, 3, PHONE, e.p.gw, MAC, e.p.addr));
	arp_frame(f, MAC, PHONE, 2, PHONE, e.p.gw, MAC, e.p.addr);
	f[18] = 5;
	feed(&e, f, 60);
	f[18] = 6;
	f[15] = 6;
	feed(&e, f, 60);
	f[15] = 1;
	f[17] = 6;
	feed(&e, f, 60);
	f[17] = 0;
	f[19] = 16;
	feed(&e, f, 60);
	f[19] = 4;
	feed(&e, f, 41);
	CHECK(s->rx_dropped == n + 10 && tether_gw_age_ms(e.t, e.now) == UINT32_MAX && !send_small(&e));

	// The real answer, at the shortest length an ARP frame can have.
	feed(&e, f, 42);
	CHECK(s->rx_dropped == n + 10 && tether_gw_age_ms(e.t, e.now) == 0 && send_small(&e));
	CHECK(!memcmp(e.sent_hdr, PHONE, 6) && !memcmp(e.sent_hdr + 6, MAC, 6));
	at = e.now;
	n = e.n_arp;
	run(&e, 5000);
	CHECK(e.n_arp == n && tether_gw_age_ms(e.t, e.now) == 5000);

	// Unsolicited: another MAC is not taken, the known one refreshes the age.
	gw_arp(&e, 2, PHONE2);
	feed(&e, f, arp_frame(f, BCAST, PHONE2, 1, PHONE2, e.p.gw, ZERO, IP(192, 168, 77, 99)));
	CHECK(tether_gw_age_ms(e.t, e.now) == 5000 && send_small(&e) && !memcmp(e.sent_hdr, PHONE, 6));
	gw_arp(&e, 2, PHONE);
	CHECK(tether_gw_age_ms(e.t, e.now) == 0);
	run(&e, 1000);
	feed(&e, f, arp_frame(f, BCAST, PHONE, 1, PHONE, e.p.gw, ZERO, IP(192, 168, 77, 99)));
	CHECK(tether_gw_age_ms(e.t, e.now) == 0 && e.n_arp == n);

	// The refresh comes 30 s after the answer to our request and lets the gateway change its MAC.
	run_to(&e, at + 29900);
	CHECK(e.n_arp == n);
	run(&e, 100);
	CHECK(e.n_arp == n + 1 && !memcmp(a, BCAST, 6) && rd16(a + 20) == 1 && rd32(a + 38) == e.p.gw);
	gw_arp(&e, 2, PHONE2);
	CHECK(send_small(&e) && !memcmp(e.sent_hdr, PHONE2, 6) && tether_gw_age_ms(e.t, e.now) == 0);
	gw_arp(&e, 2, PHONE);
	CHECK(send_small(&e) && !memcmp(e.sent_hdr, PHONE2, 6));
	at = e.now;

	// Requests for our address: answered for the gateway only.
	n = e.n_arp;
	feed(&e, f, arp_frame(f, BCAST, PHONE2, 1, PHONE2, e.p.gw, ZERO, e.p.addr));
	CHECK(e.n_arp == n + 1 && e.arp.len == 60 && s->arp_tx == n + 1);
	CHECK(!memcmp(a, PHONE2, 6) && !memcmp(a + 6, MAC, 6) && rd16(a + 12) == 0x0806);
	CHECK(rd16(a + 14) == 1 && rd16(a + 16) == 0x0800 && a[18] == 6 && a[19] == 4 && rd16(a + 20) == 2);
	CHECK(!memcmp(a + 22, MAC, 6) && rd32(a + 28) == e.p.addr && !memcmp(a + 32, PHONE2, 6) && rd32(a + 38) == e.p.gw);
	// The gateway asking from a MAC we do not hold for it is answered, and that MAC is not learned.
	feed(&e, f, arp_frame(f, MAC, PHONE, 1, PHONE, e.p.gw, ZERO, e.p.addr));
	CHECK(e.n_arp == n + 2 && !memcmp(a, PHONE, 6) && send_small(&e) && !memcmp(e.sent_hdr, PHONE2, 6));
	feed(&e, f, arp_frame(f, BCAST, PHONE2, 1, PHONE2, IP(192, 168, 77, 9), ZERO, e.p.addr));
	feed(&e, f, arp_frame(f, BCAST, PHONE2, 1, PHONE2, e.p.gw, ZERO, IP(192, 168, 77, 99)));
	feed(&e, f, arp_frame(f, BCAST, PHONE2, 1, PHONE, e.p.gw, ZERO, e.p.addr));
	feed(&e, f, arp_frame(f, BCAST, PHONE2, 1, PHONE2, 0, ZERO, e.p.addr));
	CHECK(e.n_arp == n + 2);

	// Three refreshes without an answer and the MAC is dropped, the lease is not.
	n = e.n_arp;
	run_to(&e, at + 30000);
	CHECK(e.n_arp == n + 1);
	run_to(&e, at + 60000);
	CHECK(e.n_arp == n + 2);
	run_to(&e, at + 90000);
	CHECK(e.n_arp == n + 3);
	run_to(&e, at + 119900);
	CHECK(e.n_arp == n + 3 && send_small(&e));
	run(&e, 100);
	CHECK(e.n_arp == n + 4 && !send_small(&e));
	CHECK(tether_state(e.t) == TETHER_BOUND && tether_addr(e.t) == e.p.addr && e.lease_calls == 1);
	CHECK(tether_gw_age_ms(e.t, e.now) == 120000);
	run(&e, 3000);
	CHECK(e.n_arp == n + 7);
	gw_arp(&e, 2, PHONE);
	CHECK(send_small(&e) && !memcmp(e.sent_hdr, PHONE, 6));
	at = e.now;

	// One answered refresh starts the count again.
	run_to(&e, at + 60000);
	gw_arp(&e, 2, PHONE);
	run_to(&e, at + 60000 + 119900);
	CHECK(send_small(&e));
	run(&e, 100);
	CHECK(!send_small(&e));
	env_free(&e);
}

static void test_send_ip(void)
{
	struct env e;
	uint8_t f[TETHER_FRAME_MAX + 1], payload[TETHER_MTU];
	size_t len;

	for (size_t i = 0; i < sizeof(payload); i++)
		payload[i] = (uint8_t)(i * 7 + 1);
	f[TETHER_FRAME_MAX] = 0;
	env_init(&e);
	CHECK(!send_small(&e));
	to_discover(&e);
	CHECK(!send_small(&e));
	send_reply(&e, T_OFFER, &e.p);
	CHECK(!send_small(&e));
	send_reply(&e, T_ACK, &e.p);
	CHECK(!send_small(&e) && e.n_ip == 0);
	CHECK(!memcmp(e.sent_hdr, "\xee\xee\xee\xee\xee\xee\xee\xee\xee\xee\xee\xee\xee\xee", ETH));
	gw_arp(&e, 2, PHONE);

	len = ip_frame(f, PHONE, MAC, 17, e.p.addr, IP(1, 1, 1, 1), payload, 100);
	CHECK(send_pkt(&e, f + ETH, len - ETH) && e.n_ip == 1);
	CHECK(!memcmp(e.sent_hdr, PHONE, 6) && !memcmp(e.sent_hdr + 6, MAC, 6) && rd16(e.sent_hdr + 12) == 0x0800);
	CHECK(e.ip.len == len && !memcmp(e.ip.b, f, len));

	// A short packet leaves as a 60-byte frame without touching anything behind the caller's packet.
	len = ip_frame(f, PHONE, MAC, 1, e.p.addr, IP(1, 1, 1, 1), payload, 0);
	CHECK(send_pkt(&e, f + ETH, 20) && e.n_ip == 2 && e.ip.len == 60 && !memcmp(e.ip.b, f, len));
	CHECK(!memcmp(e.sent_hdr, PHONE, 6) && !memcmp(e.sent_hdr + 6, MAC, 6) && rd16(e.sent_hdr + 12) == 0x0800);
	for (size_t i = len; i < 60; i++)
		CHECK(e.ip.b[i] == 0);
	len = ip_frame(f, PHONE, MAC, 1, e.p.addr, IP(1, 1, 1, 1), payload, 25);
	CHECK(send_pkt(&e, f + ETH, 45) && e.ip.len == 60 && !memcmp(e.ip.b, f, len) && e.ip.b[59] == 0);
	len = ip_frame(f, PHONE, MAC, 1, e.p.addr, IP(1, 1, 1, 1), payload, 26);
	CHECK(send_pkt(&e, f + ETH, 46) && e.ip.len == 60 && !memcmp(e.ip.b, f, len));

	len = ip_frame(f, PHONE, MAC, 17, e.p.addr, IP(1, 1, 1, 1), payload, TETHER_MTU - 20);
	CHECK(send_pkt(&e, f + ETH, TETHER_MTU) && e.ip.len == TETHER_FRAME_MAX && !memcmp(e.ip.b, f, len));
	CHECK(!send_pkt(&e, f + ETH, TETHER_MTU + 1) && !send_pkt(&e, f + ETH, 19) && !send_pkt(&e, f + ETH, 0));
	CHECK(e.n_ip == 5);
	e.tx_fail = true;
	CHECK(!send_small(&e));
	e.tx_fail = false;
	CHECK(send_small(&e));
	env_free(&e);
}

static void test_ip_in(void)
{
	struct env e;
	const tether_stats_t *s;
	uint8_t f[TETHER_FRAME_MAX + 1], payload[TETHER_MTU], syn[20] = { 0x30, 0x39, 0, 80, [12] = 0x50, 0x02 };
	uint8_t echo[8] = { 8, 0, 0xf7, 0xff };
	uint32_t peer = IP(8, 8, 4, 4);
	unsigned tx;
	size_t len;

	for (size_t i = 0; i < sizeof(payload); i++)
		payload[i] = (uint8_t)(i * 13 + 5);
	env_init(&e);
	s = tether_stats(e.t);
	to_request(&e);
	// Not ours yet, and neither is the address we do not have.
	len = ip_frame(f, MAC, PHONE, 1, peer, 0, echo, 8);
	CHECK(dropped(&e, f, len));
	len = ip_frame(f, MAC, PHONE, 1, peer, e.p.addr, echo, 8);
	CHECK(dropped(&e, f, len));
	send_reply(&e, T_ACK, &e.p);
	gw_arp(&e, 2, PHONE);
	tx = e.n_tx;

	// Echo request and TCP SYN go up and nothing comes back from the module itself.
	feed(&e, f, len);
	CHECK(e.ip_calls == 1 && e.ip_len == 28 && e.ip_cap == TETHER_MTU && !memcmp(e.ip_pkt, f + ETH, 28));
	len = ip_frame(f, MAC, PHONE, 6, peer, e.p.addr, syn, 20);
	feed(&e, f, len);
	CHECK(e.ip_calls == 2 && e.ip_len == 40 && !memcmp(e.ip_pkt, f + ETH, 40));
	CHECK(e.n_tx == tx && s->rx_dropped == 2);
	// UDP to a closed port: no ICMP either.
	len = udp_frame(f, MAC, PHONE, peer, 53, e.p.addr, 9, payload, 10);
	feed(&e, f, len);
	CHECK(e.ip_calls == 3 && e.ip_len == 38 && e.n_tx == tx);

	// Padding after the IP length is not part of the packet.
	len = ip_frame(f, MAC, PHONE, 1, peer, e.p.addr, echo, 8);
	memset(f + len, 0x77, 60 - len);
	feed(&e, f, 60);
	CHECK(e.ip_calls == 4 && e.ip_len == 28);
	// Largest packet, IP options, and a broadcast frame carrying our unicast address.
	len = ip_frame(f, MAC, PHONE, 17, peer, e.p.addr, payload, TETHER_MTU - 20);
	feed(&e, f, len);
	CHECK(len == TETHER_FRAME_MAX && e.ip_calls == 5 && e.ip_len == TETHER_MTU && !memcmp(e.ip_pkt, f + ETH, TETHER_MTU));
	len = ip_frame(f, MAC, PHONE, 1, peer, e.p.addr, payload, 12);
	f[ETH] = 0x46;
	ip_fix(f, 24);
	feed(&e, f, len);
	CHECK(e.ip_calls == 6 && e.ip_len == 32);
	len = ip_frame(f, BCAST, PHONE, 1, peer, e.p.addr, echo, 8);
	feed(&e, f, len);
	CHECK(e.ip_calls == 7 && s->rx_dropped == 2);

	// What ip_in was given can go straight back out.
	e.ip_echo = true;
	len = ip_frame(f, MAC, PHONE, 1, peer, e.p.addr, payload, 100);
	feed(&e, f, len);
	CHECK(e.ip_calls == 8 && e.ip_echo_ok && e.n_ip == 1 && e.ip.len == len);
	CHECK(!memcmp(e.ip.b, PHONE, 6) && !memcmp(e.ip.b + 6, MAC, 6) && rd16(e.ip.b + 12) == 0x0800);
	CHECK(rd32(e.ip.b + ETH + 12) == e.p.addr && rd32(e.ip.b + ETH + 16) == peer && ip_csum_ok(e.ip.b + ETH));
	CHECK(!memcmp(e.ip.b + ETH + 20, payload, 100));
	len = ip_frame(f, MAC, PHONE, 17, peer, e.p.addr, payload, TETHER_MTU - 20);
	feed(&e, f, len);
	CHECK(e.ip_echo_ok && e.n_ip == 2 && e.ip.len == TETHER_FRAME_MAX);
	CHECK(!memcmp(e.ip.b + ETH + 20, payload, TETHER_MTU - 20));
	len = ip_frame(f, MAC, PHONE, 1, peer, e.p.addr, echo, 8);
	feed(&e, f, len);
	CHECK(e.ip_echo_ok && e.n_ip == 3 && e.ip.len == 60 && !memcmp(e.ip.b + ETH + 20, echo, 8) && e.ip.b[59] == 0);
	e.ip_echo = false;

	len = ip_frame(f, MAC, PHONE, 1, peer, e.p.addr, echo, 8);
	where = "other address";
	wr32(f + ETH + 16, e.p.addr + 1);
	ip_fix(f, 20);
	CHECK(dropped(&e, f, len));
	where = "subnet broadcast";
	wr32(f + ETH + 16, e.p.addr | 0xff);
	ip_fix(f, 20);
	CHECK(dropped(&e, f, len));
	where = "limited broadcast";
	wr32(f + ETH + 16, 0xffffffff);
	ip_fix(f, 20);
	CHECK(dropped(&e, f, len));
	where = "multicast";
	wr32(f + ETH + 16, IP(224, 0, 0, 1));
	ip_fix(f, 20);
	CHECK(dropped(&e, f, len));

	len = ip_frame(f, MAC, PHONE, 1, peer, e.p.addr, echo, 8);
	where = "more fragments";
	wr16(f + ETH + 6, 0x2000);
	ip_fix(f, 20);
	CHECK(dropped(&e, f, len));
	where = "fragment offset";
	wr16(f + ETH + 6, 0x0001);
	ip_fix(f, 20);
	CHECK(dropped(&e, f, len));
	wr16(f + ETH + 6, 0x1fff);
	ip_fix(f, 20);
	CHECK(dropped(&e, f, len));
	where = "don't fragment is fine";
	wr16(f + ETH + 6, 0x4000);
	ip_fix(f, 20);
	CHECK(!dropped(&e, f, len) && e.ip_calls == 11);

	where = "header checksum";
	len = ip_frame(f, MAC, PHONE, 1, peer, e.p.addr, echo, 8);
	f[ETH + 8]--;
	CHECK(dropped(&e, f, len));
	f[ETH + 8]++;
	f[ETH + 10] ^= 0x10;
	CHECK(dropped(&e, f, len));
	where = "version";
	len = ip_frame(f, MAC, PHONE, 1, peer, e.p.addr, echo, 8);
	f[ETH] = 0x55;
	ip_fix(f, 20);
	CHECK(dropped(&e, f, len));
	where = "header length below 5";
	f[ETH] = 0x44;
	ip_fix(f, 16);
	CHECK(dropped(&e, f, len));
	where = "header longer than the packet";
	f[ETH] = 0x4f;
	ip_fix(f, 28);
	CHECK(dropped(&e, f, len));
	where = "total length past the frame";
	len = ip_frame(f, MAC, PHONE, 1, peer, e.p.addr, echo, 8);
	wr16(f + ETH + 2, 29);
	ip_fix(f, 20);
	CHECK(dropped(&e, f, len));
	where = "total length below the header";
	wr16(f + ETH + 2, 19);
	ip_fix(f, 20);
	CHECK(dropped(&e, f, len));
	where = "short header";
	len = ip_frame(f, MAC, PHONE, 1, peer, e.p.addr, echo, 8);
	CHECK(dropped(&e, f, ETH + 19) && dropped(&e, f, ETH));

	where = "ipv6";
	len = ip_frame(f, MAC, PHONE, 1, peer, e.p.addr, echo, 8);
	wr16(f + 12, 0x86dd);
	CHECK(dropped(&e, f, len));
	where = "vlan";
	wr16(f + 12, 0x8100);
	CHECK(dropped(&e, f, len));
	where = "multicast mac";
	len = ip_frame(f, (const uint8_t *)"\x01\x00\x5e\x00\x00\x01", PHONE, 1, peer, e.p.addr, echo, 8);
	CHECK(dropped(&e, f, len));
	len = ip_frame(f, (const uint8_t *)"\x33\x33\x00\x00\x00\x01", PHONE, 1, peer, e.p.addr, echo, 8);
	CHECK(dropped(&e, f, len));
	where = "someone else's mac";
	len = ip_frame(f, PHONE2, PHONE, 1, peer, e.p.addr, echo, 8);
	CHECK(dropped(&e, f, len));
	where = "frame size";
	len = ip_frame(f, MAC, PHONE, 17, peer, e.p.addr, payload, TETHER_MTU - 20);
	f[len] = 0;
	CHECK(dropped(&e, f, len + 1) && dropped(&e, f, 13) && dropped(&e, f, 0));
	CHECK(e.ip_calls == 11 && e.n_tx == tx + 3);

	// UDP too short for a header, and from the DHCP server port to another port, are the caller's business too.
	where = "odd udp";
	len = ip_frame(f, MAC, PHONE, 17, peer, e.p.addr, payload, 4);
	feed(&e, f, len);
	CHECK(e.ip_calls == 12 && e.ip_len == 24);
	len = udp_frame(f, MAC, PHONE, peer, 67, e.p.addr, 69, payload, 10);
	feed(&e, f, len);
	CHECK(e.ip_calls == 13 && e.ip_len == 38 && s->dhcp_rx == 2 && e.n_tx == tx + 3);

	// DHCP ports never reach the caller, even to our own address.
	where = "dhcp ports";
	len = udp_frame(f, MAC, PHONE, peer, 67, e.p.addr, 68, payload, 300);
	feed(&e, f, len);
	CHECK(e.ip_calls == 13 && s->dhcp_rx == 3 && s->dhcp_bad == 1);
	where = "";
	env_free(&e);
}

static void test_telemetry(void)
{
	static const uint8_t msg[] = "rsrp=-97;rat=lte";
	struct env e;
	uint8_t f[TETHER_FRAME_MAX];
	uint32_t bc;
	size_t len;

	env_init(&e);
	bc = e.p.addr | 0xff;
	to_request(&e);
	len = udp_frame(f, BCAST, PHONE, e.p.gw, 4000, 0xffffffff, TEL_PORT, msg, sizeof(msg));
	CHECK(dropped(&e, f, len));
	send_reply(&e, T_ACK, &e.p);

	feed(&e, f, len);
	CHECK(e.tel_calls == 1 && e.tel_len == sizeof(msg) && !memcmp(e.tel, msg, sizeof(msg)) && e.ip_calls == 0);
	len = udp_frame(f, BCAST, PHONE, e.p.gw, 4000, bc, TEL_PORT, msg, 5);
	feed(&e, f, len);
	CHECK(e.tel_calls == 2 && e.tel_len == 5 && !memcmp(e.tel, msg, 5));
	// Unicast frame, empty payload, no checksum, and a length field shorter than the packet.
	len = udp_frame(f, MAC, PHONE, e.p.gw, 4000, 0xffffffff, TEL_PORT, msg, 0);
	feed(&e, f, len);
	CHECK(e.tel_calls == 3 && e.tel_len == 0);
	len = udp_frame(f, BCAST, PHONE, e.p.gw, 4000, 0xffffffff, TEL_PORT, msg, sizeof(msg));
	wr16(f + ETH + 26, 0);
	feed(&e, f, len);
	CHECK(e.tel_calls == 4 && e.tel_len == sizeof(msg));
	wr16(f + ETH + 24, 8 + 4);
	feed(&e, f, len);
	CHECK(e.tel_calls == 5 && e.tel_len == 4 && !memcmp(e.tel, msg, 4));

	where = "other source";
	len = udp_frame(f, BCAST, PHONE, e.p.gw + 1, 4000, 0xffffffff, TEL_PORT, msg, sizeof(msg));
	CHECK(dropped(&e, f, len));
	where = "other port";
	len = udp_frame(f, BCAST, PHONE, e.p.gw, 4000, 0xffffffff, TEL_PORT + 1, msg, sizeof(msg));
	CHECK(dropped(&e, f, len));
	where = "other subnet's broadcast";
	len = udp_frame(f, BCAST, PHONE, e.p.gw, 4000, IP(192, 168, 255, 255), TEL_PORT, msg, sizeof(msg));
	CHECK(dropped(&e, f, len));
	where = "bad checksum";
	len = udp_frame(f, BCAST, PHONE, e.p.gw, 4000, 0xffffffff, TEL_PORT, msg, sizeof(msg));
	f[len - 1] ^= 1;
	CHECK(dropped(&e, f, len));
	where = "length field past the packet";
	f[len - 1] ^= 1;
	wr16(f + ETH + 24, (uint16_t)(8 + sizeof(msg) + 1));
	CHECK(dropped(&e, f, len));
	where = "length field below the header";
	wr16(f + ETH + 24, 7);
	CHECK(dropped(&e, f, len));
	wr16(f + ETH + 26, 0);
	CHECK(dropped(&e, f, len));
	where = "not udp";
	len = ip_frame(f, BCAST, PHONE, 1, e.p.gw, 0xffffffff, msg, sizeof(msg));
	CHECK(dropped(&e, f, len));
	// To our unicast address it is an ordinary packet for the caller.
	where = "unicast";
	len = udp_frame(f, MAC, PHONE, e.p.gw, 4000, e.p.addr, TEL_PORT, msg, sizeof(msg));
	feed(&e, f, len);
	CHECK(e.tel_calls == 5 && e.ip_calls == 1);
	CHECK(e.n_ip == 0);
	env_free(&e);

	where = "port 0 disables";
	env_init(&e);
	e.t->cfg.telemetry_port = 0;
	to_bound(&e);
	len = udp_frame(f, BCAST, PHONE, e.p.gw, 4000, 0xffffffff, 0, msg, sizeof(msg));
	CHECK(dropped(&e, f, len));
	len = udp_frame(f, BCAST, PHONE, e.p.gw, 4000, 0xffffffff, TEL_PORT, msg, sizeof(msg));
	CHECK(dropped(&e, f, len));
	where = "";
	env_free(&e);
}

static void test_link(void)
{
	struct env e;
	const tether_stats_t *s;
	uint8_t f[TETHER_FRAME_MAX], echo[8] = { 8, 0, 0xf7, 0xff };
	uint32_t xid;
	unsigned n;
	size_t len;

	// Down without a lease reports nothing.
	env_init(&e);
	s = tether_stats(e.t);
	tether_link(e.t, false, NULL, e.now);
	CHECK(tether_state(e.t) == TETHER_DOWN && e.lease_calls == 0);
	to_request(&e);
	tether_link(e.t, false, NULL, e.now);
	CHECK(tether_state(e.t) == TETHER_DOWN && e.lease_calls == 0);
	n = e.n_tx;
	run(&e, 120000);
	CHECK(e.n_tx == n);
	env_free(&e);

	env_init(&e);
	s = tether_stats(e.t);
	to_bound_gw(&e);
	xid = client_xid(&e);
	CHECK(send_small(&e));
	tether_link(e.t, false, NULL, e.now);
	CHECK(tether_state(e.t) == TETHER_DOWN && e.lease_calls == 2 && e.l_addr == 0 && e.l_mask == 0 && e.l_gw == 0);
	CHECK(s->lease_lost == 1 && tether_addr(e.t) == 0 && tether_gw(e.t) == 0);
	CHECK(tether_gw_age_ms(e.t, e.now) == UINT32_MAX && !send_small(&e));
	// Deaf and mute while down.
	n = e.n_tx;
	len = ip_frame(f, MAC, PHONE, 1, IP(8, 8, 4, 4), e.p.addr, echo, 8);
	CHECK(dropped(&e, f, len));
	len = arp_frame(f, MAC, PHONE, 1, PHONE, e.p.gw, ZERO, e.p.addr);
	CHECK(dropped(&e, f, len));
	send_reply(&e, T_ACK, &e.p);
	CHECK(s->dhcp_rx == 2 && tether_state(e.t) == TETHER_DOWN);
	run(&e, 4000000);
	CHECK(e.n_tx == n && e.lease_calls == 2 && tether_state(e.t) == TETHER_DOWN);
	tether_link(e.t, false, NULL, e.now);
	CHECK(e.lease_calls == 2);

	// Up starts over with a new xid, and the gateway MAC has to be learned again.
	tether_link(e.t, true, MAC, e.now);
	CHECK(tether_state(e.t) == TETHER_DISCOVER && e.n_tx == n);
	CHECK(run_until_dhcp(&e, 1100));
	CHECK(e.dhcp.b[OPTS + 2] == T_DISCOVER && client_xid(&e) != xid && rd16(e.dhcp.b + BOOTP + 8) == 0);
	send_reply(&e, T_OFFER, &e.p);
	send_reply(&e, T_ACK, &e.p);
	CHECK(tether_state(e.t) == TETHER_BOUND && e.lease_calls == 3 && !send_small(&e));
	gw_arp(&e, 2, PHONE);
	CHECK(send_small(&e));

	// Up while bound drops the lease first.
	tether_link(e.t, true, PHONE2, e.now);
	CHECK(tether_state(e.t) == TETHER_DISCOVER && e.lease_calls == 4 && e.l_addr == 0 && s->lease_lost == 2);
	CHECK(tether_addr(e.t) == 0 && !memcmp(e.t->mac, PHONE2, 6));
	env_free(&e);
}

static void test_wraparound(void)
{
	struct env e;
	uint32_t at;
	unsigned n;

	// Bind just before the wrap, bind so that T1 is before and T2 after it, and so that only expiry is after it.
	lease_cycle(0xfffff000u);
	lease_cycle(0u - 2500000u);
	lease_cycle(0u - 3400000u);
	lease_cycle(0x7ffff000u);

	// DISCOVER retransmission across the wrap.
	env_init(&e);
	e.now = 0u - 300u;
	e.rnd_fixed = true;
	e.rnd_val = 500;
	tether_link(e.t, true, MAC, e.now);
	run(&e, 7000);
	CHECK(e.n_dhcp == 3 && e.dhcp_at[0] == 200 && e.dhcp_at[1] == 2200 && e.dhcp_at[2] == 6200);
	env_free(&e);

	// Gateway ARP refresh and age across the wrap.
	env_init(&e);
	e.now = 0u - 20000u;
	to_bound_gw(&e);
	at = e.now;
	n = e.n_arp;
	run_to(&e, at + 29900);
	CHECK(e.n_arp == n && tether_gw_age_ms(e.t, e.now) == 29900 && send_small(&e));
	run(&e, 100);
	CHECK(e.n_arp == n + 1 && e.now < at);
	gw_arp(&e, 2, PHONE);
	CHECK(tether_gw_age_ms(e.t, e.now) == 0);
	env_free(&e);

	// A gateway silent for more than 12 days reads as never heard rather than wrapping to a small age.
	env_init(&e);
	e.step = 10000;
	e.p.lease = 7 * 86400;
	to_bound_gw(&e);
	e.phone_dhcp = true;
	at = e.now;
	run_to(&e, at + 12 * DAY_MS);
	CHECK(tether_state(e.t) != TETHER_DISCOVER && e.lease_calls == 1);
	CHECK(tether_gw_age_ms(e.t, e.now) == 12 * DAY_MS);
	run_to(&e, at + 13 * DAY_MS);
	CHECK(tether_gw_age_ms(e.t, e.now) == UINT32_MAX && e.lease_calls == 1);
	run_to(&e, at + 52 * DAY_MS);
	CHECK(tether_gw_age_ms(e.t, e.now) == UINT32_MAX && e.lease_calls == 1 && tether_addr(e.t) == e.p.addr);
	env_free(&e);
}

static void test_no_callbacks(void)
{
	tether_cfg_t cfg = { 0 };
	tether_t *t = malloc(sizeof(*t));
	uint8_t f[TETHER_FRAME_MAX], b[400], echo[8] = { 8, 0, 0xf7, 0xff };
	struct lease_params p = { HOME };
	size_t len;

	tether_init(t, NULL);
	tether_tick(t, 5);
	cfg.telemetry_port = TEL_PORT;
	tether_init(t, &cfg);
	tether_link(t, true, NULL, 0);
	CHECK(tether_state(t) == TETHER_DOWN);
	tether_link(t, true, MAC, 0);
	tether_tick(t, 100);
	len = dhcp_frame(f, &p, b, reply_bootp(b, 0, T_OFFER, &p));
	tether_rx(t, f, len, 100);
	CHECK(tether_state(t) == TETHER_REQUEST);
	len = dhcp_frame(f, &p, b, reply_bootp(b, 0, T_ACK, &p));
	tether_rx(t, f, len, 100);
	CHECK(tether_state(t) == TETHER_BOUND && tether_addr(t) == p.addr);
	len = arp_frame(f, MAC, PHONE, 2, PHONE, p.gw, MAC, p.addr);
	tether_rx(t, f, len, 100);
	CHECK(tether_gw_age_ms(t, 150) == 50);
	len = udp_frame(f, BCAST, PHONE, p.gw, 4000, 0xffffffff, TEL_PORT, echo, 8);
	tether_rx(t, f, len, 100);
	len = ip_frame(f, MAC, PHONE, 1, IP(8, 8, 4, 4), p.addr, echo, 8);
	tether_rx(t, f, len, 100);
	CHECK(tether_stats(t)->rx_dropped == 0 && !tether_send_ip(t, f + ETH, len - ETH));
	tether_tick(t, 4000000);
	tether_link(t, false, NULL, 4000000);
	CHECK(tether_state(t) == TETHER_DOWN);
	free(t);
}

int main(void)
{
	test_bind();
	test_reject();
	test_truncated();
	test_vetting();
	test_server_id_and_nak();
	test_retransmit();
	lease_cycle(1000);
	test_renew_variants();
	test_arp();
	test_send_ip();
	test_ip_in();
	test_telemetry();
	test_link();
	test_wraparound();
	test_no_callbacks();
	printf("tether: %d checks ok\n", checks);
	return 0;
}
