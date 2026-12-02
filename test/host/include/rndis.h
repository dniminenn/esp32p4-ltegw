// RNDIS message building and parsing for a USB host. The device is untrusted: every parser checks each device-supplied
// length and offset against the bytes actually received. No I/O here.
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define RNDIS_MSG_PACKET        0x00000001u
#define RNDIS_MSG_INIT          0x00000002u
#define RNDIS_MSG_QUERY         0x00000004u
#define RNDIS_MSG_SET           0x00000005u
#define RNDIS_MSG_INDICATE      0x00000007u
#define RNDIS_MSG_KEEPALIVE     0x00000008u
#define RNDIS_MSG_CMPLT         0x80000000u

#define RNDIS_OID_GEN_CURRENT_PACKET_FILTER 0x0001010eu
#define RNDIS_OID_802_3_PERMANENT_ADDRESS   0x01010101u

#define RNDIS_FILTER_DIRECTED  0x00000001u
#define RNDIS_FILTER_BROADCAST 0x00000008u

#define RNDIS_STATUS_MEDIA_CONNECT    0x4001000bu
#define RNDIS_STATUS_MEDIA_DISCONNECT 0x4001000cu

#define RNDIS_PKT_HDR 44
#define RNDIS_ETH_MIN 14
#define RNDIS_ETH_MAX 1514
// What we tell the device it may send in one bulk transfer, and the size of the bulk-in buffer. A multiple of 512.
#define RNDIS_RX_XFER 8192
// Largest control message we build or accept.
#define RNDIS_CTRL_MAX 128

typedef struct {
	uint32_t max_transfer; // largest transfer the device accepts from us
	uint32_t align_shift;
	uint32_t max_packets;
} rndis_init_t;

// Builders return the message length, 0 if cap is too small.
size_t rndis_build_init(uint8_t *buf, size_t cap, uint32_t req_id);
size_t rndis_build_query(uint8_t *buf, size_t cap, uint32_t req_id, uint32_t oid);
size_t rndis_build_set(uint8_t *buf, size_t cap, uint32_t req_id, uint32_t oid, const uint8_t *val, size_t vlen);
size_t rndis_build_keepalive(uint8_t *buf, size_t cap, uint32_t req_id);
// Reply to a keepalive the device sent.
size_t rndis_build_keepalive_cmplt(uint8_t *buf, size_t cap, uint32_t req_id);

// Validates the 8-byte header of a control message of len received bytes and returns its type through *type.
bool rndis_ctrl_type(const uint8_t *buf, size_t len, uint32_t *type);
// Each returns true only for a complete, successful completion that carries req_id.
bool rndis_parse_init_cmplt(const uint8_t *buf, size_t len, uint32_t req_id, rndis_init_t *out);
// *val points into buf.
bool rndis_parse_query_cmplt(const uint8_t *buf, size_t len, uint32_t req_id, const uint8_t **val, size_t *vlen);
bool rndis_parse_set_cmplt(const uint8_t *buf, size_t len, uint32_t req_id);
bool rndis_parse_keepalive(const uint8_t *buf, size_t len, uint32_t *req_id);
bool rndis_parse_indicate(const uint8_t *buf, size_t len, uint32_t *status);

// Writes the 44-byte data header for an Ethernet frame of frame_len bytes that follows it.
void rndis_pkt_hdr(uint8_t hdr[RNDIS_PKT_HDR], size_t frame_len);

typedef struct {
	const uint8_t *buf;
	size_t len, pos;
} rndis_rx_t;

enum { RNDIS_RX_END = 0, RNDIS_RX_FRAME = 1, RNDIS_RX_SKIP = 2, RNDIS_RX_BAD = -1 };

// Walks the messages of one bulk-in transfer. RNDIS_RX_FRAME sets *frame and *flen (inside buf).
// RNDIS_RX_SKIP is a well-formed message that carries no usable frame. RNDIS_RX_BAD ends the walk.
static inline void rndis_rx_begin(rndis_rx_t *it, const uint8_t *buf, size_t len) { it->buf = buf; it->len = len; it->pos = 0; }
int rndis_rx_next(rndis_rx_t *it, const uint8_t **frame, size_t *flen);

// True for a MAC a host interface may use: not multicast, not all zero.
bool rndis_mac_ok(const uint8_t mac[6]);
