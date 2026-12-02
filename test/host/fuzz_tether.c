#include "tether.h"
#include "pktutil.h"
#include <stdlib.h>
#include <string.h>

// The input is three control bytes and a body. One frame is made from the body and fed in the chosen state.
// Byte 0:
//   bits 0-1  state: 0 BOUND, 1 DISCOVER, 2 REQUEST, 3 RENEW
//   0x04      the body is DHCP options (after a 4-byte yiaddr unless 0x40) in a reply the harness builds around them,
//             followed by a scripted set picked by bits 0x18: 0 none, 1 OFFER, 2 ACK, 3 NAK
//   0x08      frame mode: put our MAC in the destination
//   0x10      frame mode: make the IPv4 header checksum right
//   0x20      frame mode: speak as the phone. ARP gets the gateway as sender, IPv4 the gateway as source, our xid
//             and MAC in the BOOTP header and no UDP checksum
//   0x40      built reply: yiaddr is the scripted address
//   0x80      BOUND and RENEW start without a gateway MAC, with our ARP request still unanswered
// Byte 1: low nibble is the number of timer steps run afterwards. In frame mode the high nibble picks a valid frame
//         the body is XORed onto (see template), 0 for the body as it is.
// Byte 2: number of bytes cut from the end of the frame.
#define XID 0x5eed1234u
#define ADDR 0xc0a84d25u
#define MASK 0xffffff00u
#define GW 0xc0a84d01u
#define TEL_PORT 47800
#define ETH 14
#define BOOTP (ETH + 20 + 8)
#define TAIL 28

static const uint8_t MAC[6] = { 0x02, 0x11, 0x22, 0x33, 0x44, 0x55 };
static const uint8_t PHONE[6] = { 0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee };
static const tether_prefix_t forbidden[] = { { 0x0a000000u, 0xff000000u }, { 0xac100000u, 0xfff00000u } };

static volatile uint8_t sink;

struct ctx {
	tether_t *t;
	bool sending;
	unsigned leases;
};

static void touch(const uint8_t *p, size_t n)
{
	uint8_t x = 0;

	for (size_t i = 0; i < n; i++)
		x ^= p[i];
	sink ^= x;
}

static bool cb_tx(void *ctx, const uint8_t *f, size_t len)
{
	struct ctx *c = ctx;

	if (len < 60 || len > TETHER_FRAME_MAX || memcmp(f + 6, MAC, 6))
		abort();
	// On its own the module sends ARP and DHCP from the client port, nothing else.
	if (!c->sending) {
		bool arp = rd16(f + 12) == 0x0806 && len == 60;
		bool dhcp = rd16(f + 12) == 0x0800 && f[ETH] == 0x45 && f[ETH + 9] == 17 && rd16(f + ETH + 20) == 68 &&
			    rd16(f + ETH + 22) == 67 && len == TETHER_TX_MAX;
		if (!arp && !dhcp)
			abort();
	}
	touch(f, len);
	return true;
}

static void cb_ip_in(void *ctx, uint8_t *pkt, size_t len, size_t cap)
{
	struct ctx *c = ctx;

	if (len < 20 || len > cap || cap != TETHER_MTU || ((uintptr_t)pkt & 3))
		abort();
	// Only checked unicast for our address comes up.
	if (pkt[0] >> 4 != 4 || rd16(pkt + 2) != len || rd32(pkt + 16) != tether_addr(c->t) || !tether_addr(c->t) ||
	    csum_fold(csum_add(0, pkt, (size_t)(pkt[0] & 15) * 4)) != 0 || (rd16(pkt + 6) & 0x3fff))
		abort();
	touch(pkt, len);
	memset(pkt + len, 0xa5, cap - len);
	c->sending = true;
	(void)tether_send_ip(c->t, pkt, len);
	(void)tether_send_ip(c->t, pkt, cap);
	c->sending = false;
}

static void cb_tel(void *ctx, const uint8_t *payload, size_t len)
{
	struct ctx *c = ctx;

	if (!tether_addr(c->t) || len > TETHER_MTU - 28)
		abort();
	touch(payload, len);
}

// Whatever lease the module reports must pass the rules it is meant to enforce.
static void cb_lease(void *ctx, uint32_t addr, uint32_t mask, uint32_t gw)
{
	struct ctx *c = ctx;
	uint32_t host = ~mask;

	c->leases++;
	if (addr != tether_addr(c->t) || gw != tether_gw(c->t))
		abort();
	if (!addr) {
		if (mask || gw)
			abort();
		return;
	}
	if (addr >> 24 == 0 || addr >> 24 == 127 || addr >> 24 >= 224 || gw >> 24 == 0 || gw >> 24 == 127 || gw >> 24 >= 224)
		abort();
	if ((host & (host + 1)) || mask < 0xffff0000u || mask > 0xfffffffcu)
		abort();
	if (((addr ^ gw) & mask) || addr == gw || !(addr & host) || (addr & host) == host || !(gw & host) ||
	    (gw & host) == host)
		abort();
	for (size_t i = 0; i < sizeof(forbidden) / sizeof(forbidden[0]); i++) {
		uint32_t fnet = forbidden[i].net & forbidden[i].mask;
		if ((addr & mask & forbidden[i].mask) == fnet || (fnet & mask) == (addr & mask))
			abort();
	}
}

static uint32_t cb_rnd(void *ctx)
{
	(void)ctx;
	return XID;
}

// Ethernet and IPv4 headers around plen bytes already at f + ETH + 20.
static size_t ip_wrap(uint8_t *f, bool bcast, uint8_t proto, uint32_t src, uint32_t dst, size_t plen)
{
	uint8_t *ip = f + ETH;

	if (bcast)
		memset(f, 0xff, 6);
	else
		memcpy(f, MAC, 6);
	memcpy(f + 6, PHONE, 6);
	wr16(f + 12, 0x0800);
	memset(ip, 0, 20);
	ip[0] = 0x45;
	wr16(ip + 2, (uint16_t)(20 + plen));
	ip[8] = 64;
	ip[9] = proto;
	wr32(ip + 12, src);
	wr32(ip + 16, dst);
	wr16(ip + 10, csum_fold(csum_add(0, ip, 20)));
	return ETH + 20 + plen;
}

// The same with a UDP header and its checksum around plen bytes already at f + BOOTP.
static size_t udp_wrap(uint8_t *f, bool bcast, uint32_t src, uint16_t sport, uint32_t dst, uint16_t dport, size_t plen)
{
	uint8_t *udp = f + ETH + 20;
	size_t len = ip_wrap(f, bcast, 17, src, dst, 8 + plen);
	uint32_t sum = csum_add(0, f + ETH + 12, 8) + 17 + 8 + (uint32_t)plen;
	uint16_t ck;

	wr16(udp, sport);
	wr16(udp + 2, dport);
	wr16(udp + 4, (uint16_t)(8 + plen));
	wr16(udp + 6, 0);
	ck = csum_fold(csum_add(sum, udp, 8 + plen));
	wr16(udp + 6, ck ? ck : 0xffff);
	return len;
}

// ARP from the gateway at the phone's MAC, asking for or answering our address.
static size_t arp(uint8_t *f, bool bcast, uint16_t op)
{
	memset(f, 0, 60);
	if (bcast)
		memset(f, 0xff, 6);
	else
		memcpy(f, MAC, 6);
	memcpy(f + 6, PHONE, 6);
	wr16(f + 12, 0x0806);
	wr16(f + 14, 1);
	wr16(f + 16, 0x0800);
	f[18] = 6;
	f[19] = 4;
	wr16(f + 20, op);
	memcpy(f + 22, PHONE, 6);
	wr32(f + 28, GW);
	if (!bcast)
		memcpy(f + 32, MAC, 6);
	wr32(f + 38, ADDR);
	return 60;
}

static size_t bootp(uint8_t *f, uint32_t yiaddr)
{
	uint8_t *b = f + BOOTP;

	memset(b, 0, 240);
	b[0] = 2;
	b[1] = 1;
	b[2] = 6;
	wr32(b + 4, XID);
	wr32(b + 16, yiaddr);
	memcpy(b + 28, MAC, 6);
	wr32(b + 236, 0x63825363);
	return 240;
}

// Message type, server id, lease time, mask, router and end at b.
static void tail(uint8_t *b, uint8_t type)
{
	static const uint8_t opts[TAIL - 3] = {
		54, 4, 0xc0, 0xa8, 0x4d, 0x01, 51, 4, 0, 0, 0x0e, 0x10, 1, 4, 0xff, 0xff, 0xff, 0x00,
		3, 4, 0xc0, 0xa8, 0x4d, 0x01, 255,
	};

	b[0] = 53;
	b[1] = 1;
	b[2] = type;
	memcpy(b + 3, opts, sizeof(opts));
}

static size_t scripted(uint8_t *f, uint8_t type)
{
	size_t n = bootp(f, ADDR);

	tail(f + BOOTP + n, type);
	return udp_wrap(f, false, GW, 67, ADDR, 68, n + TAIL);
}

// Frames that are accepted as they are while the lease is held, to mutate from.
static size_t template(uint8_t *f, unsigned id)
{
	static const uint8_t echo[8] = { 8, 0, 0xf7, 0xff };

	switch (id) {
	case 1:
		return arp(f, true, 1);
	case 2:
		return arp(f, false, 2);
	case 3:
		memcpy(f + ETH + 20, echo, 8);
		return ip_wrap(f, false, 1, 0x08080404u, ADDR, 8);
	case 4:
	case 5:
		memset(f + BOOTP, 0x41, 16);
		return udp_wrap(f, true, GW, 4000, id == 4 ? 0xffffffffu : (ADDR | ~MASK), TEL_PORT, 16);
	case 6:
		return scripted(f, 5);
	case 7:
		memset(f + BOOTP, 0x42, 16);
		return udp_wrap(f, false, 0x08080404u, 53, ADDR, 4000, 16);
	}
	return 0;
}

static void expect(const tether_t *t, tether_state_t st)
{
	if (tether_state(t) != st)
		abort();
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static const uint32_t steps[] = { 100, 900, 2000, 30000, 90000, 1700000, 1400000, 500000 };
	struct ctx c = { 0 };
	tether_cfg_t cfg = {
		.tx = cb_tx, .ip_in = cb_ip_in, .telemetry = cb_tel, .lease = cb_lease, .rnd = cb_rnd, .ctx = &c,
		.telemetry_port = TEL_PORT, .forbidden = forbidden, .n_forbidden = sizeof(forbidden) / sizeof(forbidden[0]),
	};
	uint8_t f[TETHER_FRAME_MAX], sel, *frame;
	uint32_t now = 1000;
	unsigned state, tpl;
	size_t len, nsteps, cut;
	tether_t *t;

	if (size < 3 || size > 4096)
		return 0;
	sel = data[0];
	nsteps = data[1] & 15;
	tpl = data[1] >> 4;
	cut = data[2];
	data += 3;
	size -= 3;
	state = sel & 3;

	// Exact-size heap blocks so ASan sees any access outside the state or the frame.
	t = malloc(sizeof(*t));
	c.t = t;
	tether_init(t, &cfg);
	tether_link(t, true, MAC, 0);
	tether_tick(t, now);
	expect(t, TETHER_DISCOVER);
	if (state != 1) {
		tether_rx(t, f, scripted(f, 2), now);
		expect(t, TETHER_REQUEST);
	}
	if (state == 0 || state == 3) {
		tether_rx(t, f, scripted(f, 5), now);
		expect(t, TETHER_BOUND);
		if (!(sel & 0x80)) {
			tether_rx(t, f, arp(f, false, 2), now);
			if (tether_gw_age_ms(t, now) != 0)
				abort();
		}
		if (c.leases != 1 || tether_addr(t) != ADDR || tether_gw(t) != GW)
			abort();
	}
	if (state == 3) {
		now += 1800000;
		tether_tick(t, now);
		expect(t, TETHER_RENEW);
	}

	if (sel & 0x04) {
		static const uint8_t types[] = { 0, 2, 5, 6 };
		uint8_t type = types[(sel >> 3) & 3];
		uint32_t yiaddr = ADDR;
		size_t n;

		if (!(sel & 0x40) && size >= 4) {
			yiaddr = rd32(data);
			data += 4;
			size -= 4;
		}
		if (size > TETHER_FRAME_MAX - BOOTP - 240 - TAIL)
			size = TETHER_FRAME_MAX - BOOTP - 240 - TAIL;
		n = bootp(f, yiaddr);
		memcpy(f + BOOTP + n, data, size);
		n += size;
		if (type) {
			tail(f + BOOTP + n, type);
			n += TAIL;
		}
		len = udp_wrap(f, false, GW, 67, ADDR, 68, n);
		if (cut <= len)
			len -= cut;
		frame = malloc(len ? len : 1);
		memcpy(frame, f, len);
	} else {
		size_t tlen = template(f, tpl), ihl;
		bool is_arp;

		len = size > tlen ? size : tlen;
		if (cut <= len)
			len -= cut;
		frame = malloc(len ? len : 1);
		for (size_t i = 0; i < len; i++)
			frame[i] = (uint8_t)((i < tlen ? f[i] : 0) ^ (i < size ? data[i] : 0));
		ihl = len > ETH ? (size_t)(frame[ETH] & 15) * 4 : 0;
		is_arp = len >= ETH && rd16(frame + 12) == 0x0806;
		if ((sel & 0x08) && len >= 6)
			memcpy(frame, MAC, 6);
		if ((sel & 0x20) && is_arp && len >= ETH + 18) {
			memcpy(frame + ETH + 8, frame + 6, 6);
			wr32(frame + ETH + 14, GW);
		}
		if ((sel & 0x20) && !is_arp && len >= ETH + 20)
			wr32(frame + ETH + 12, GW);
		if ((sel & 0x20) && !is_arp && ihl >= 20 && len >= ETH + ihl + 8 + 34) {
			wr16(frame + ETH + ihl + 6, 0);
			wr32(frame + ETH + ihl + 8 + 4, XID);
			memcpy(frame + ETH + ihl + 8 + 28, MAC, 6);
		}
		if ((sel & 0x10) && !is_arp && ihl >= 20 && len >= ETH + ihl) {
			wr16(frame + ETH + 10, 0);
			wr16(frame + ETH + 10, csum_fold(csum_add(0, frame + ETH, ihl)));
		}
	}

	tether_rx(t, frame, len, now);
	for (size_t i = 0; i < sizeof(steps) / sizeof(steps[0]) && i < nsteps; i++) {
		now += steps[i];
		tether_tick(t, now);
		(void)tether_gw_age_ms(t, now);
	}
	if ((tether_state(t) == TETHER_BOUND || tether_state(t) == TETHER_RENEW) != (tether_addr(t) != 0))
		abort();
	if ((tether_addr(t) != 0) != (tether_gw(t) != 0) || tether_stats(t)->lease_lost > tether_stats(t)->leases)
		abort();
	tether_link(t, false, NULL, now);
	tether_rx(t, frame, len, now);
	tether_tick(t, now + 1000);
	expect(t, TETHER_DOWN);
	if (c.sending || tether_addr(t))
		abort();
	free(frame);
	free(t);
	return 0;
}
