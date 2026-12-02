// Source NAT between the WireGuard tunnel ("tun") and the tethered phone ("wan"): TCP, UDP and ICMP echo only.
// Pure C, no allocation: all state is in the caller's nat_t. API addresses and ports are host order.
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define NAT_MAX_FLOWS 4096 // power of two
// Longest hash chain. A new flow whose chain is full is refused, so a lookup never walks further than this.
#define NAT_CHAIN_MAX 16

enum { NAT_DROP = 0, NAT_FWD = 1, NAT_REPLY = 2 };
// The two keys of a flow: (proto, port[side], remote, rport).
enum { NAT_TUN = 0, NAT_WAN = 1 };

typedef struct {
	uint32_t tun_src;             // the only inner source address accepted from the tunnel
	uint16_t tun_mtu;             // largest IPv4 packet the tunnel carries
	uint16_t mss;                 // TCP MSS ceiling written into SYNs both ways
	uint32_t (*rnd)(void *ctx);   // random source for port choice and the hash seed
	void *rnd_ctx;
} nat_cfg_t;

// drop_out and drop_in count every packet that was not forwarded; the other drop_* and toobig give the reason.
typedef struct {
	uint64_t out_pkts, out_bytes, in_pkts, in_bytes, drop_out, drop_in, drop_unsolicited, drop_frag, drop_full;
	uint64_t toobig, flows_created, flows_evicted;
	uint32_t flows_active;
} nat_stats_t;

typedef struct {
	uint32_t remote;     // remote address
	uint32_t last_ms;    // time of the last forwarded packet
	uint32_t toobig_ms;  // time of the last fragmentation-needed reply
	uint16_t rport;      // remote port, 0 for ICMP echo
	uint16_t port[2];    // source port or echo id on each side
	uint16_t next[2];    // hash chain links; next[NAT_TUN] also links the free list
	uint8_t proto;       // 0 marks a free entry
	uint8_t state;
} nat_flow_t;

typedef struct nat {
	nat_cfg_t cfg;
	uint32_t wan_ip;
	uint32_t seed[2];
	uint32_t rnd_state;
	uint16_t free_head;
	uint16_t evict_hand;
	uint16_t sweep_pos;
	nat_stats_t stats;
	uint16_t head[2][NAT_MAX_FLOWS];
	nat_flow_t flows[NAT_MAX_FLOWS];
} nat_t;

_Static_assert(sizeof(nat_flow_t) <= 32, "flow entry grew");
_Static_assert((NAT_MAX_FLOWS & (NAT_MAX_FLOWS - 1)) == 0 && NAT_MAX_FLOWS < 0xffff, "flow indexes are 16 bit");

static inline uint32_t nat_rol(uint32_t x, int b) { return (x << b) | (x >> (32 - b)); }
static inline void nat_sipround(uint32_t v[4])
{
	v[0] += v[1]; v[1] = nat_rol(v[1], 5); v[1] ^= v[0]; v[0] = nat_rol(v[0], 16);
	v[2] += v[3]; v[3] = nat_rol(v[3], 8); v[3] ^= v[2];
	v[0] += v[3]; v[3] = nat_rol(v[3], 7); v[3] ^= v[0];
	v[2] += v[1]; v[1] = nat_rol(v[1], 13); v[1] ^= v[2]; v[2] = nat_rol(v[2], 16);
}
// Bucket of a flow key: HalfSipHash-1-3 under the boot seed, so the far side cannot aim at one chain.
static inline uint32_t nat_hash(const nat_t *n, int side, uint8_t proto, uint16_t port, uint32_t remote, uint16_t rport)
{
	uint32_t m[4] = { remote, ((uint32_t)rport << 16) | port, ((uint32_t)side << 8) | proto, 12u << 24 };
	uint32_t v[4] = { n->seed[0], n->seed[1], 0x6c796765u ^ n->seed[0], 0x74656462u ^ n->seed[1] };
	for (int i = 0; i < 4; i++) {
		v[3] ^= m[i];
		nat_sipround(v);
		v[0] ^= m[i];
	}
	v[2] ^= 0xff;
	for (int i = 0; i < 3; i++)
		nat_sipround(v);
	return (v[1] ^ v[3]) & (NAT_MAX_FLOWS - 1);
}

void nat_init(nat_t *n, const nat_cfg_t *cfg);

// Tether address in host order, 0 when the phone link is down. Any change drops every flow.
void nat_set_wan(nat_t *n, uint32_t wan_ip);

// Packet from the tunnel. pkt is writable, *len is the number of valid bytes, cap the buffer size.
// NAT_FWD: rewritten in place, *len is the length to send to the phone.
// NAT_REPLY: the buffer holds an ICMP error to send back into the tunnel. No rule produces one today.
// now_ms wraps. A value a little older than one already passed in is harmless.
int nat_out(nat_t *n, uint8_t *pkt, size_t *len, size_t cap, uint32_t now_ms);

// Packet from the phone addressed to the tether address.
// NAT_FWD: rewritten in place, send into the tunnel. NAT_REPLY: the buffer holds an ICMP error to send to the phone.
int nat_in(nat_t *n, uint8_t *pkt, size_t *len, size_t cap, uint32_t now_ms);

// Expire flows. Call about once a second; each call sweeps one slice of the table.
void nat_tick(nat_t *n, uint32_t now_ms);

const nat_stats_t *nat_stats(const nat_t *n);
