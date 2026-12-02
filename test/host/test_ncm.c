#include "ncm.h"
#include "pktutil.h"
#include "usbdesc.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int checks;
#define CHECK(c) do { checks++; if (!(c)) { printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); exit(1); } } while (0)

static uint8_t *dup(const uint8_t *b, size_t n)
{
	uint8_t *p = malloc(n ? n : 1);
	memcpy(p, b, n);
	return p;
}

static void params(uint8_t *b, uint32_t out_max, uint16_t div, uint16_t rem, uint16_t align)
{
	memset(b, 0, 28);
	b[0] = 28;
	b[2] = 1;
	wr32le(b + 4, 16384);
	wr32le(b + 16, out_max);
	b[20] = (uint8_t)div;
	b[22] = (uint8_t)rem;
	b[24] = (uint8_t)align;
}

// The layout a Pixel presents when tethering over NCM with debugging on: adb, NCM control, NCM data.
static const uint8_t phone[] = {
	9, 2, 0, 0, 3, 1, 0, 0x80, 250,
	9, 4, 0, 0, 2, 0xff, 0x42, 0x01, 0,
	7, 5, 0x01, 0x02, 0x00, 0x02, 0,
	7, 5, 0x81, 0x02, 0x00, 0x02, 0,
	8, 0x0b, 1, 2, 0x02, 0x0d, 0x00, 0,
	9, 4, 1, 0, 1, 0x02, 0x0d, 0x00, 0,
	5, 0x24, 0x00, 0x10, 0x01,
	5, 0x24, 0x06, 0x01, 0x02,
	13, 0x24, 0x0f, 7, 0, 0, 0, 0, 0xea, 0x05, 0, 0, 0,
	6, 0x24, 0x1a, 0x00, 0x01, 0x11,
	7, 5, 0x82, 0x03, 16, 0, 9,
	9, 4, 2, 0, 0, 0x0a, 0x00, 0x01, 0,
	9, 4, 2, 1, 2, 0x0a, 0x00, 0x01, 0,
	7, 5, 0x83, 0x02, 0x00, 0x02, 0,
	7, 5, 0x02, 0x02, 0x00, 0x02, 0,
};

int main(void)
{
	uint8_t b[4096], f[NCM_ETH_MAX + 2], pb[28];
	ncm_params_t p;
	ncm_rx_t it;
	const uint8_t *fr;
	size_t fl, n;

	for (size_t i = 0; i < sizeof(f); i++)
		f[i] = (uint8_t)(i * 5 + 3);

	// Parameters.
	params(pb, 16384, 4, 0, 4);
	CHECK(ncm_parse_params(pb, 28, &p) && p.out_max == 16384 && p.out_div == 4 && p.out_align == 4);
	CHECK(!ncm_parse_params(pb, 27, &p));
	params(pb, NCM_OUT_MAX - 1, 4, 0, 4);  CHECK(!ncm_parse_params(pb, 28, &p)); // cannot take a frame
	params(pb, 16384, 3, 0, 4);            CHECK(!ncm_parse_params(pb, 28, &p)); // divisor not a power of two
	params(pb, 16384, 0, 0, 4);            CHECK(!ncm_parse_params(pb, 28, &p));
	params(pb, 16384, 4, 4, 4);            CHECK(!ncm_parse_params(pb, 28, &p)); // remainder not below divisor
	params(pb, 16384, 4, 0, 2);            CHECK(!ncm_parse_params(pb, 28, &p)); // alignment below 4
	params(pb, 16384, 128, 0, 4);          CHECK(!ncm_parse_params(pb, 28, &p));
	params(pb, 16384, 4, 0, 4); pb[2] = 2; CHECK(!ncm_parse_params(pb, 28, &p)); // 32-bit blocks only

	// Build and parse back, for several alignments and every frame length class.
	static const uint16_t divs[] = { 1, 4, 8, 64 }, aligns[] = { 4, 8, 32 };
	for (size_t d = 0; d < 4; d++)
		for (size_t a = 0; a < 3; a++)
			for (size_t len = NCM_ETH_MIN; len <= NCM_ETH_MAX; len += (len < 600 ? 1 : 131)) {
				params(pb, 16384, divs[d], (uint16_t)(divs[d] > 1 ? 2 % divs[d] : 0), aligns[a]);
				CHECK(ncm_parse_params(pb, 28, &p));
				n = ncm_build(b, NCM_OUT_MAX, &p, 7, 512, f, len);
				CHECK(n && n <= NCM_OUT_MAX && n % 512 != 0 && rd16le(b + 8) == n);
				uint8_t *h = dup(b, n);
				CHECK(ncm_rx_begin(&it, h, n));
				CHECK(ncm_rx_next(&it, &fr, &fl) == NCM_RX_FRAME && fl == len && memcmp(fr, f, len) == 0);
				// The payload after the Ethernet header sits where the device asked.
				CHECK(((size_t)(fr - h) + 14) % p.out_div == p.out_rem);
				CHECK(ncm_rx_next(&it, &fr, &fl) == NCM_RX_END);
				free(h);
			}
	params(pb, 16384, 4, 0, 4);
	ncm_parse_params(pb, 28, &p);
	CHECK(ncm_build(b, NCM_OUT_MAX, &p, 0, 512, f, NCM_ETH_MIN - 1) == 0);
	CHECK(ncm_build(b, NCM_OUT_MAX, &p, 0, 512, f, NCM_ETH_MAX + 1) == 0);
	CHECK(ncm_build(b, 100, &p, 0, 512, f, 200) == 0);

	// A block with two frames, a second pointer table, and a zero block length.
	memset(b, 0, 600);
	wr32le(b, 0x484d434e); b[4] = 12; b[8] = 0; b[9] = 0; b[10] = 12;
	wr32le(b + 12, 0x304d434e); b[16] = 16; b[18] = 200;               // next table at 200
	b[20] = 40; b[22] = 60;                                             // frame 1 at 40, 60 bytes
	wr32le(b + 200, 0x304d434e); b[204] = 20;
	b[208] = 0x2c; b[209] = 1; b[210] = 100;                            // frame 2 at 300, 100 bytes
	b[212] = 0x90; b[213] = 1; b[214] = 5;                              // runt at 400
	uint8_t *h = dup(b, 600);
	CHECK(ncm_rx_begin(&it, h, 600));
	CHECK(ncm_rx_next(&it, &fr, &fl) == NCM_RX_FRAME && fr == h + 40 && fl == 60);
	CHECK(ncm_rx_next(&it, &fr, &fl) == NCM_RX_FRAME && fr == h + 300 && fl == 100);
	CHECK(ncm_rx_next(&it, &fr, &fl) == NCM_RX_SKIP);
	CHECK(ncm_rx_next(&it, &fr, &fl) == NCM_RX_END);
	free(h);

	// Malformed blocks.
	struct { int off; uint8_t val; int want_begin; } bad[] = {
		{ 0, 'X', 0 }, { 4, 13, 0 }, { 9, 0x10, 0 },      // signature, header length, block longer than the transfer
		{ 10, 4, 0 }, { 11, 0x10, 0 },                    // table inside the header, table beyond the block
		{ 12, 'X', 0 }, { 16, 15, 0 }, { 16, 18, 0 }, { 17, 0x10, 0 }, // table signature and lengths
		{ 21, 0x10, 1 }, { 23, 0x10, 1 }, { 20, 4, 1 },   // frame beyond the block, frame inside the header
		{ 18, 12, 1 }, { 18, 8, 1 },                      // chain pointing backwards
	};
	for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
		params(pb, 16384, 4, 0, 4);
		ncm_parse_params(pb, 28, &p);
		n = ncm_build(b, NCM_OUT_MAX, &p, 1, 512, f, 100);
		if (bad[i].off == 18) { b[20] = 0; b[22] = 0; }   // empty table so the chain pointer is followed
		b[bad[i].off] = bad[i].val;
		h = dup(b, n);
		bool ok = ncm_rx_begin(&it, h, n);
		CHECK(ok == (bad[i].want_begin != 0));
		if (ok)
			CHECK(ncm_rx_next(&it, &fr, &fl) == NCM_RX_BAD);
		free(h);
	}

	// A chain that keeps going forward is cut off.
	memset(b, 0, 2048);
	wr32le(b, 0x484d434e); b[4] = 12; b[9] = 8; b[10] = 12;
	for (int i = 0; i < 20; i++) {
		size_t at = 12 + (size_t)i * 16;
		wr32le(b + at, 0x304d434e); b[at + 4] = 16; b[at + 6] = (uint8_t)(at + 16); b[at + 7] = (uint8_t)((at + 16) >> 8);
	}
	CHECK(ncm_rx_begin(&it, b, 2048) && ncm_rx_next(&it, &fr, &fl) == NCM_RX_BAD);

	// Every truncation of a valid block terminates without reading past the end.
	n = ncm_build(b, NCM_OUT_MAX, &p, 1, 512, f, 300);
	for (size_t i = 0; i <= n; i++) {
		h = dup(b, i);
		if (ncm_rx_begin(&it, h, i)) {
			int r, steps = 0;
			while ((r = ncm_rx_next(&it, &fr, &fl)) > 0)
				CHECK(++steps < 600 && (r != NCM_RX_FRAME || (fr >= h && fr + fl <= h + i)));
		}
		free(h);
		checks++;
	}

	// MAC string descriptor.
	uint8_t sd[26] = { 26, 3 }, mac[6];
	const char *m = "3A1b2C3d4E5f";
	for (int i = 0; i < 12; i++)
		sd[2 + i * 2] = (uint8_t)m[i];
	CHECK(ncm_parse_mac(sd, 26, mac) && mac[0] == 0x3a && mac[1] == 0x1b && mac[5] == 0x5f);
	CHECK(!ncm_parse_mac(sd, 25, mac));
	sd[2] = 'g'; CHECK(!ncm_parse_mac(sd, 26, mac));
	sd[2] = '3'; sd[3] = 1; CHECK(!ncm_parse_mac(sd, 26, mac));
	sd[3] = 0; sd[4] = '1'; CHECK(!ncm_parse_mac(sd, 26, mac));   // multicast
	sd[4] = 'A'; sd[1] = 2; CHECK(!ncm_parse_mac(sd, 26, mac));

	// Descriptor layout.
	uint8_t d[sizeof(phone)];
	usbdesc_ncm_t u;
	usbdesc_rndis_t r;
	memcpy(d, phone, sizeof(d));
	d[2] = (uint8_t)sizeof(d);
	CHECK(usbdesc_find_ncm(d, sizeof(d), &u));
	CHECK(u.ctrl_if == 1 && u.data_if == 2 && u.data_alt == 1 && u.mac_string == 7);
	CHECK(u.ep_notify == 0x82 && u.ep_in == 0x83 && u.ep_out == 0x02 && u.bulk_mps == 512 && u.notify_mps == 16);
	CHECK(!usbdesc_find_rndis(d, sizeof(d), &r)); // the production parser refuses this phone
	for (size_t i = 0; i < sizeof(d); i++) {
		h = dup(d, i);
		CHECK(!usbdesc_find_ncm(h, i, &u));
		if (i >= 9) {
			h[2] = (uint8_t)i;
			(void)usbdesc_find_ncm(h, i, &u);
		}
		free(h);
	}
	memcpy(d, phone, sizeof(d)); d[2] = (uint8_t)sizeof(d);
	d[sizeof(d) - 14 - 9 + 4] = 3;  CHECK(!usbdesc_find_ncm(d, sizeof(d), &u)); // data setting with 3 endpoints

	printf("ncm: %d checks ok\n", checks);
	return 0;
}
