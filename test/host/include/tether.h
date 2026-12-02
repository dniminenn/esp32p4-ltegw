// Phone side of the gateway: Ethernet, ARP for the gateway, a DHCP client and hand-off of unicast IPv4 to the caller.
// The phone is untrusted and this is the whole stack on that side. Pure C, no allocation, no globals, not reentrant:
// a callback may read the accessors and ip_in may call tether_send_ip, nothing else may be called from a callback.
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define TETHER_FRAME_MAX 1514
#define TETHER_MTU 1500
// Room tether_send_ip needs in front of the packet.
#define TETHER_HEADROOM 14
// Size of the frames the module builds itself (DHCP is padded to the 300-byte BOOTP minimum).
#define TETHER_TX_MAX 342

typedef enum { TETHER_DOWN, TETHER_DISCOVER, TETHER_REQUEST, TETHER_BOUND, TETHER_RENEW } tether_state_t;

typedef struct { uint32_t net, mask; } tether_prefix_t;   // host order

typedef struct {
	// Send one Ethernet frame to the phone. Returns false if it could not be queued.
	bool (*tx)(void *ctx, const uint8_t *frame, size_t len);
	// A unicast IPv4 packet addressed to our leased address arrived (Ethernet header stripped). pkt is writable scratch
	// of size cap, valid for the duration of the call only.
	void (*ip_in)(void *ctx, uint8_t *pkt, size_t len, size_t cap);
	// A UDP datagram to the limited or subnet broadcast address with destination port telemetry_port arrived from the
	// gateway address (payload only).
	void (*telemetry)(void *ctx, const uint8_t *payload, size_t len);
	// Lease gained, changed or lost. addr 0 means lost.
	void (*lease)(void *ctx, uint32_t addr, uint32_t mask, uint32_t gw);
	uint32_t (*rnd)(void *ctx);
	void *ctx;
	uint16_t telemetry_port;                 // 0 disables
	const tether_prefix_t *forbidden;        // a lease whose subnet overlaps any of these is refused; not copied
	size_t n_forbidden;
} tether_cfg_t;

// rx_dropped: frames that failed a check or matched nothing. dhcp_rx: UDP 67->68 datagrams. dhcp_bad: those rejected as
// malformed or not matching our exchange. leases: lease callbacks with an address. lease_lost: lease callbacks with 0.
typedef struct {
	uint32_t rx_frames, rx_dropped, arp_rx, arp_tx, dhcp_tx, dhcp_rx, dhcp_bad, leases, lease_refused, lease_lost;
} tether_stats_t;

typedef struct tether {
	tether_cfg_t cfg;
	tether_stats_t stats;
	tether_state_t state;
	uint32_t xid;
	uint32_t timer_ms;        // next DHCP transmission
	uint32_t start_ms;        // start of the acquisition or renewal, for the secs field
	uint32_t req_ms;          // last REQUEST sent; the lease runs from it
	uint32_t offer_addr, server;
	uint32_t addr, mask, gw;  // zero unless BOUND or RENEW
	uint32_t lease_start_ms, lease_ms, t1_ms, t2_ms;
	uint32_t arp_ms;          // next gateway ARP request
	uint32_t gw_seen_ms;
	uint8_t mac[6];
	uint8_t gw_mac[6];
	uint8_t tries;            // transmissions in the current DHCP series
	uint8_t fails;            // acquisitions refused or NAKed in a row, drives the restart backoff
	uint8_t arp_missed;
	bool gw_mac_ok, gw_seen;
	bool arp_wait;            // an ARP request to the gateway is unanswered
	bool rebind;              // RENEW has passed T2
	uint8_t tx[TETHER_TX_MAX];
	// The packet handed to ip_in starts at rx + 2 + TETHER_HEADROOM, which is 4-byte aligned. Keep this member last.
	_Alignas(4) uint8_t rx[2 + TETHER_HEADROOM + TETHER_MTU];
} tether_t;

void tether_init(tether_t *t, const tether_cfg_t *cfg);
// Link came up with this host MAC (given by the phone through RNDIS), or went down. Up restarts DHCP from scratch.
void tether_link(tether_t *t, bool up, const uint8_t mac[6], uint32_t now_ms);
// One Ethernet frame from the phone.
void tether_rx(tether_t *t, const uint8_t *frame, size_t len, uint32_t now_ms);
// Timers: DHCP retransmit/renew/expiry, gateway ARP refresh. Call every 100 ms or so.
void tether_tick(tether_t *t, uint32_t now_ms);
// Send an IPv4 packet (no Ethernet header) to the gateway's MAC. Every packet goes to the gateway, on-link or not.
// frame_buf must have 14 bytes of headroom BEFORE pkt: the function writes the Ethernet header at pkt-14.
// Returns false when there is no lease, the gateway MAC is unknown, len < 20, len > TETHER_MTU or tx refused.
bool tether_send_ip(tether_t *t, uint8_t *pkt, size_t len);
tether_state_t tether_state(const tether_t *t);
uint32_t tether_addr(const tether_t *t);      // 0 unless bound
uint32_t tether_gw(const tether_t *t);
// Milliseconds since the gateway last answered ARP, UINT32_MAX if never (or not for the last 12 days).
uint32_t tether_gw_age_ms(const tether_t *t, uint32_t now_ms);
const tether_stats_t *tether_stats(const tether_t *t);
