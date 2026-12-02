#include "rndis.h"
#include "pktutil.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int checks;
#define CHECK(c) do { checks++; if (!(c)) { printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); exit(1); } } while (0)

// Runs fn on an exact-size heap copy so ASan catches reads past len.
static uint8_t *dup(const uint8_t *b, size_t n)
{
	uint8_t *p = malloc(n ? n : 1);
	memcpy(p, b, n);
	return p;
}

static size_t init_cmplt(uint8_t *b, uint32_t req, uint32_t max_transfer, uint32_t align)
{
	memset(b, 0, 52);
	wr32le(b, RNDIS_MSG_INIT | RNDIS_MSG_CMPLT);
	wr32le(b + 4, 52);
	wr32le(b + 8, req);
	wr32le(b + 16, 1);
	wr32le(b + 32, 1);
	wr32le(b + 36, max_transfer);
	wr32le(b + 40, align);
	return 52;
}

static size_t query_cmplt(uint8_t *b, uint32_t req, const uint8_t *val, uint32_t vlen, uint32_t off)
{
	memset(b, 0, 24 + vlen);
	wr32le(b, RNDIS_MSG_QUERY | RNDIS_MSG_CMPLT);
	wr32le(b + 4, 24 + vlen);
	wr32le(b + 8, req);
	wr32le(b + 16, vlen);
	wr32le(b + 20, off);
	memcpy(b + 24, val, vlen);
	return 24 + vlen;
}

// Appends one data message with pad bytes between header and frame.
static size_t pkt(uint8_t *b, const uint8_t *frame, size_t flen, size_t pad)
{
	rndis_pkt_hdr(b, flen);
	wr32le(b + 4, (uint32_t)(RNDIS_PKT_HDR + pad + flen));
	wr32le(b + 8, (uint32_t)(RNDIS_PKT_HDR - 8 + pad));
	memset(b + RNDIS_PKT_HDR, 0xee, pad);
	memcpy(b + RNDIS_PKT_HDR + pad, frame, flen);
	return RNDIS_PKT_HDR + pad + flen;
}

int main(void)
{
	uint8_t b[4096], f[RNDIS_ETH_MAX + 10];
	rndis_init_t ini;
	const uint8_t *v;
	size_t n, vl;
	uint32_t x;

	for (size_t i = 0; i < sizeof(f); i++)
		f[i] = (uint8_t)(i * 7 + 1);

	// Builders.
	CHECK(rndis_build_init(b, sizeof(b), 7) == 24 && rd32le(b) == RNDIS_MSG_INIT && rd32le(b + 4) == 24 && rd32le(b + 8) == 7);
	CHECK(rd32le(b + 20) == RNDIS_RX_XFER && RNDIS_RX_XFER % 512 == 0);
	CHECK(rndis_build_init(b, 23, 7) == 0);
	CHECK(rndis_build_query(b, sizeof(b), 8, RNDIS_OID_802_3_PERMANENT_ADDRESS) == 28 && rd32le(b + 12) == RNDIS_OID_802_3_PERMANENT_ADDRESS);
	uint8_t filt[4] = { 9, 0, 0, 0 };
	CHECK(rndis_build_set(b, sizeof(b), 9, RNDIS_OID_GEN_CURRENT_PACKET_FILTER, filt, 4) == 32 && rd32le(b + 16) == 4 && b[28] == 9);
	CHECK(rndis_build_set(b, 31, 9, 1, filt, 4) == 0);
	CHECK(rndis_build_keepalive(b, sizeof(b), 3) == 12);
	CHECK(rndis_build_keepalive_cmplt(b, sizeof(b), 3) == 16 && rd32le(b) == (RNDIS_MSG_KEEPALIVE | RNDIS_MSG_CMPLT));

	// Init completion.
	n = init_cmplt(b, 7, 16384, 2);
	CHECK(rndis_parse_init_cmplt(b, n, 7, &ini) && ini.max_transfer == 16384 && ini.align_shift == 2);
	CHECK(!rndis_parse_init_cmplt(b, n, 8, &ini));           // wrong request id
	CHECK(!rndis_parse_init_cmplt(b, n - 1, 7, &ini));       // message longer than the bytes received
	wr32le(b + 12, 0xc0000001u);
	CHECK(!rndis_parse_init_cmplt(b, n, 7, &ini));           // failure status
	n = init_cmplt(b, 7, RNDIS_PKT_HDR + RNDIS_ETH_MAX - 1, 0);
	CHECK(!rndis_parse_init_cmplt(b, n, 7, &ini));           // cannot take one frame
	n = init_cmplt(b, 7, 16384, 8);
	CHECK(!rndis_parse_init_cmplt(b, n, 7, &ini));           // absurd alignment
	n = init_cmplt(b, 7, 16384, 0);
	wr32le(b + 28, 1);
	CHECK(!rndis_parse_init_cmplt(b, n, 7, &ini));           // not 802.3
	n = init_cmplt(b, 7, 16384, 0);
	wr32le(b + 4, 51);
	CHECK(!rndis_parse_init_cmplt(b, n, 7, &ini));           // short message length

	// Query completion.
	uint8_t mac[6] = { 0x96, 0x50, 0xb8, 0x7c, 0x69, 0x23 };
	n = query_cmplt(b, 8, mac, 6, 16);
	CHECK(rndis_parse_query_cmplt(b, n, 8, &v, &vl) && vl == 6 && memcmp(v, mac, 6) == 0);
	CHECK(!rndis_parse_query_cmplt(b, n - 1, 8, &v, &vl));
	n = query_cmplt(b, 8, mac, 6, 17);
	CHECK(!rndis_parse_query_cmplt(b, n, 8, &v, &vl));       // value runs past the message
	n = query_cmplt(b, 8, mac, 6, 0);
	CHECK(!rndis_parse_query_cmplt(b, n, 8, &v, &vl));       // value inside the header
	n = query_cmplt(b, 8, mac, 6, 16);
	wr32le(b + 16, 0xffffffffu);
	CHECK(!rndis_parse_query_cmplt(b, n, 8, &v, &vl));       // length overflow
	wr32le(b + 16, 6);
	wr32le(b + 20, 0xfffffff8u);
	CHECK(!rndis_parse_query_cmplt(b, n, 8, &v, &vl));       // offset overflow

	// Set completion, keepalive, indication.
	memset(b, 0, 16);
	wr32le(b, RNDIS_MSG_SET | RNDIS_MSG_CMPLT);
	wr32le(b + 4, 16);
	wr32le(b + 8, 9);
	CHECK(rndis_parse_set_cmplt(b, 16, 9) && !rndis_parse_set_cmplt(b, 15, 9) && !rndis_parse_set_cmplt(b, 16, 10));
	n = rndis_build_keepalive(b, sizeof(b), 77);
	CHECK(rndis_parse_keepalive(b, n, &x) && x == 77 && !rndis_parse_keepalive(b, n - 1, &x));
	memset(b, 0, 20);
	wr32le(b, RNDIS_MSG_INDICATE);
	wr32le(b + 4, 20);
	wr32le(b + 8, RNDIS_STATUS_MEDIA_DISCONNECT);
	CHECK(rndis_parse_indicate(b, 20, &x) && x == RNDIS_STATUS_MEDIA_DISCONNECT);
	wr32le(b + 4, 4);
	CHECK(!rndis_ctrl_type(b, 20, &x));

	// Every truncation of each control message is rejected without reading past the end.
	n = init_cmplt(b, 7, 16384, 2);
	for (size_t i = 0; i < n; i++) {
		uint8_t *p = dup(b, i);
		CHECK(!rndis_parse_init_cmplt(p, i, 7, &ini));
		free(p);
	}
	n = query_cmplt(b, 8, mac, 6, 16);
	for (size_t i = 0; i < n; i++) {
		uint8_t *p = dup(b, i);
		CHECK(!rndis_parse_query_cmplt(p, i, 8, &v, &vl));
		free(p);
	}

	// Data path: one frame.
	rndis_rx_t it;
	const uint8_t *fr;
	size_t fl;
	n = pkt(b, f, 60, 0);
	uint8_t *p = dup(b, n);
	rndis_rx_begin(&it, p, n);
	CHECK(rndis_rx_next(&it, &fr, &fl) == RNDIS_RX_FRAME && fl == 60 && memcmp(fr, f, 60) == 0);
	CHECK(rndis_rx_next(&it, &fr, &fl) == RNDIS_RX_END);
	free(p);

	// Three frames in one transfer, padding inside a message, zero padding at the end.
	n = pkt(b, f, 60, 0);
	n += pkt(b + n, f + 1, RNDIS_ETH_MAX, 4);
	n += pkt(b + n, f + 2, RNDIS_ETH_MIN, 0);
	memset(b + n, 0, 3);
	n += 3;
	p = dup(b, n);
	rndis_rx_begin(&it, p, n);
	CHECK(rndis_rx_next(&it, &fr, &fl) == RNDIS_RX_FRAME && fl == 60);
	CHECK(rndis_rx_next(&it, &fr, &fl) == RNDIS_RX_FRAME && fl == RNDIS_ETH_MAX && memcmp(fr, f + 1, fl) == 0);
	CHECK(rndis_rx_next(&it, &fr, &fl) == RNDIS_RX_FRAME && fl == RNDIS_ETH_MIN && memcmp(fr, f + 2, fl) == 0);
	CHECK(rndis_rx_next(&it, &fr, &fl) == RNDIS_RX_END);
	free(p);

	// Runt and oversize frames are skipped and the walk continues.
	n = pkt(b, f, RNDIS_ETH_MIN - 1, 0);
	n += pkt(b + n, f, RNDIS_ETH_MAX + 1, 0);
	n += pkt(b + n, f, 0, 0);
	n += pkt(b + n, f, 100, 0);
	rndis_rx_begin(&it, b, n);
	CHECK(rndis_rx_next(&it, &fr, &fl) == RNDIS_RX_SKIP);
	CHECK(rndis_rx_next(&it, &fr, &fl) == RNDIS_RX_SKIP);
	CHECK(rndis_rx_next(&it, &fr, &fl) == RNDIS_RX_SKIP);
	CHECK(rndis_rx_next(&it, &fr, &fl) == RNDIS_RX_FRAME && fl == 100);
	CHECK(rndis_rx_next(&it, &fr, &fl) == RNDIS_RX_END);

	// A non-data message in the stream is skipped.
	n = pkt(b, f, 60, 0);
	wr32le(b, RNDIS_MSG_INDICATE);
	n += pkt(b + n, f, 60, 0);
	rndis_rx_begin(&it, b, n);
	CHECK(rndis_rx_next(&it, &fr, &fl) == RNDIS_RX_SKIP);
	CHECK(rndis_rx_next(&it, &fr, &fl) == RNDIS_RX_FRAME);

	// Malformed headers.
	struct { int off; uint32_t val; } bad[] = {
		{ 4, 0 }, { 4, 43 }, { 4, 0xffffffffu }, { 4, RNDIS_PKT_HDR + 61 }, // message length
		{ 8, 0 }, { 8, 35 }, { 8, 0xffffffffu }, { 8, 97 },                 // data offset
		{ 12, 0xffffffffu }, { 12, 61 }, { 12, 0x80000000u },               // data length
	};
	for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
		n = pkt(b, f, 60, 0);
		wr32le(b + bad[i].off, bad[i].val);
		p = dup(b, n);
		rndis_rx_begin(&it, p, n);
		CHECK(rndis_rx_next(&it, &fr, &fl) == RNDIS_RX_BAD);
		free(p);
	}

	// Non-zero trailing bytes shorter than a header are a broken message; a split packet is not reassembled.
	n = pkt(b, f, 60, 0);
	b[n] = 1;
	rndis_rx_begin(&it, b, n + 1);
	CHECK(rndis_rx_next(&it, &fr, &fl) == RNDIS_RX_FRAME && rndis_rx_next(&it, &fr, &fl) == RNDIS_RX_BAD);
	n = pkt(b, f, 600, 0);
	rndis_rx_begin(&it, b, 512);
	CHECK(rndis_rx_next(&it, &fr, &fl) == RNDIS_RX_BAD);

	// Every truncation of a multi-frame transfer terminates without reading past the end.
	n = pkt(b, f, 60, 0);
	n += pkt(b + n, f, 200, 8);
	for (size_t i = 0; i <= n; i++) {
		p = dup(b, i);
		rndis_rx_begin(&it, p, i);
		int r, steps = 0;
		while ((r = rndis_rx_next(&it, &fr, &fl)) > 0)
			CHECK(++steps < 10 && (r != RNDIS_RX_FRAME || (fr >= p && fr + fl <= p + i)));
		free(p);
	}
	rndis_rx_begin(&it, b, 0);
	CHECK(rndis_rx_next(&it, &fr, &fl) == RNDIS_RX_END);

	// Header written for transmit parses back.
	rndis_pkt_hdr(b, 1514);
	memcpy(b + RNDIS_PKT_HDR, f, 1514);
	rndis_rx_begin(&it, b, RNDIS_PKT_HDR + 1514);
	CHECK(rndis_rx_next(&it, &fr, &fl) == RNDIS_RX_FRAME && fl == 1514 && fr == b + RNDIS_PKT_HDR);
	CHECK(RNDIS_PKT_HDR + RNDIS_ETH_MAX <= RNDIS_RX_XFER);

	uint8_t m1[6] = { 0 }, m2[6] = { 1, 2, 3, 4, 5, 6 }, m3[6] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
	CHECK(rndis_mac_ok(mac) && !rndis_mac_ok(m1) && !rndis_mac_ok(m2) && !rndis_mac_ok(m3));

	printf("rndis: %d checks ok\n", checks);
	return 0;
}
