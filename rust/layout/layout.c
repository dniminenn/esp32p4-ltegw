// Prints the size, alignment and field offsets of every struct the Rust port shares with C, one per line.
// rust/ltegw-core/src/ffi/layout.rs holds the same list in the same order; its test compares the two.
// With LAYOUT_VALUES_ONLY only the numbers are compiled, into the section .ltegw_layout, for a target that cannot run.
#include <stdalign.h>
#include <stddef.h>
#include <stdint.h>
#include "adbmsg.h"
#include "nat.h"
#include "ncm.h"
#include "phonetel.h"
#include "rndis.h"
#include "tether.h"
#include "usbdesc.h"
#include "wgclock.h"

#define LAYOUT(S, F) \
	S(wgclock_t) F(wgclock_t, base_s) F(wgclock_t, mono0_s) F(wgclock_t, persisted_s) F(wgclock_t, last_s) \
	  F(wgclock_t, last_ns) F(wgclock_t, wall_set) \
	S(phonetel_t) F(phonetel_t, present) F(phonetel_t, v) \
	S(rndis_init_t) F(rndis_init_t, max_transfer) F(rndis_init_t, align_shift) F(rndis_init_t, max_packets) \
	S(rndis_rx_t) F(rndis_rx_t, buf) F(rndis_rx_t, len) F(rndis_rx_t, pos) \
	S(usbdesc_rndis_t) F(usbdesc_rndis_t, config_value) F(usbdesc_rndis_t, ctrl_if) F(usbdesc_rndis_t, data_if) \
	  F(usbdesc_rndis_t, ep_notify) F(usbdesc_rndis_t, ep_in) F(usbdesc_rndis_t, ep_out) \
	  F(usbdesc_rndis_t, notify_mps) F(usbdesc_rndis_t, bulk_mps) \
	S(tether_state_t) \
	S(tether_prefix_t) F(tether_prefix_t, net) F(tether_prefix_t, mask) \
	S(tether_cfg_t) F(tether_cfg_t, tx) F(tether_cfg_t, ip_in) F(tether_cfg_t, telemetry) \
	  F(tether_cfg_t, lease) F(tether_cfg_t, rnd) F(tether_cfg_t, ctx) F(tether_cfg_t, telemetry_port) \
	  F(tether_cfg_t, forbidden) F(tether_cfg_t, n_forbidden) \
	S(tether_stats_t) F(tether_stats_t, rx_frames) F(tether_stats_t, rx_dropped) F(tether_stats_t, arp_rx) \
	  F(tether_stats_t, arp_tx) F(tether_stats_t, dhcp_tx) F(tether_stats_t, dhcp_rx) \
	  F(tether_stats_t, dhcp_bad) F(tether_stats_t, leases) F(tether_stats_t, lease_refused) \
	  F(tether_stats_t, lease_lost) \
	S(tether_t) F(tether_t, cfg) F(tether_t, stats) F(tether_t, state) F(tether_t, xid) F(tether_t, timer_ms) \
	  F(tether_t, start_ms) F(tether_t, req_ms) F(tether_t, offer_addr) F(tether_t, server) F(tether_t, addr) \
	  F(tether_t, mask) F(tether_t, gw) F(tether_t, lease_start_ms) F(tether_t, lease_ms) F(tether_t, t1_ms) \
	  F(tether_t, t2_ms) F(tether_t, arp_ms) F(tether_t, gw_seen_ms) F(tether_t, mac) F(tether_t, gw_mac) \
	  F(tether_t, tries) F(tether_t, fails) F(tether_t, arp_missed) F(tether_t, gw_mac_ok) F(tether_t, gw_seen) \
	  F(tether_t, arp_wait) F(tether_t, rebind) F(tether_t, tx) F(tether_t, rx) \
	S(nat_cfg_t) F(nat_cfg_t, tun_src) F(nat_cfg_t, tun_mtu) F(nat_cfg_t, mss) F(nat_cfg_t, rnd) \
	  F(nat_cfg_t, rnd_ctx) \
	S(nat_stats_t) F(nat_stats_t, out_pkts) F(nat_stats_t, out_bytes) F(nat_stats_t, in_pkts) \
	  F(nat_stats_t, in_bytes) F(nat_stats_t, drop_out) F(nat_stats_t, drop_in) \
	  F(nat_stats_t, drop_unsolicited) F(nat_stats_t, drop_frag) F(nat_stats_t, drop_full) \
	  F(nat_stats_t, toobig) F(nat_stats_t, flows_created) F(nat_stats_t, flows_evicted) \
	  F(nat_stats_t, flows_active) \
	S(nat_flow_t) F(nat_flow_t, remote) F(nat_flow_t, last_ms) F(nat_flow_t, toobig_ms) F(nat_flow_t, rport) \
	  F(nat_flow_t, port) F(nat_flow_t, next) F(nat_flow_t, proto) F(nat_flow_t, state) \
	S(nat_t) F(nat_t, cfg) F(nat_t, wan_ip) F(nat_t, seed) F(nat_t, rnd_state) F(nat_t, free_head) \
	  F(nat_t, evict_hand) F(nat_t, sweep_pos) F(nat_t, stats) F(nat_t, head) F(nat_t, flows) \
	S(ncm_params_t) F(ncm_params_t, out_max) F(ncm_params_t, out_div) F(ncm_params_t, out_rem) F(ncm_params_t, out_align) \
	S(ncm_rx_t) F(ncm_rx_t, buf) F(ncm_rx_t, block) F(ncm_rx_t, ndp) F(ncm_rx_t, ent) F(ncm_rx_t, ndps) \
	S(usbdesc_ncm_t) F(usbdesc_ncm_t, config_value) F(usbdesc_ncm_t, ctrl_if) F(usbdesc_ncm_t, data_if) F(usbdesc_ncm_t, data_alt) F(usbdesc_ncm_t, ep_notify) F(usbdesc_ncm_t, ep_in) F(usbdesc_ncm_t, ep_out) F(usbdesc_ncm_t, notify_mps) F(usbdesc_ncm_t, bulk_mps) F(usbdesc_ncm_t, mac_string) \
	S(usbdesc_adb_t) F(usbdesc_adb_t, ifnum) F(usbdesc_adb_t, ep_in) F(usbdesc_adb_t, ep_out) F(usbdesc_adb_t, mps) \
	S(adb_hdr_t) F(adb_hdr_t, cmd) F(adb_hdr_t, arg0) F(adb_hdr_t, arg1) F(adb_hdr_t, len)

#define VAL_S(t) sizeof(t), alignof(t),
#define VAL_F(t, f) offsetof(t, f),
__attribute__((section(".ltegw_layout"), used)) const uint32_t ltegw_layout[] = { LAYOUT(VAL_S, VAL_F) };

#ifndef LAYOUT_VALUES_ONLY
#include <stdio.h>

#define NAME_S(t) "sizeof " #t, "alignof " #t,
#define NAME_F(t, f) "offsetof " #t "." #f,
static const char *const names[] = { LAYOUT(NAME_S, NAME_F) };

int main(void)
{
	for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++)
		printf("%s %u\n", names[i], (unsigned)ltegw_layout[i]);
	return 0;
}
#endif
