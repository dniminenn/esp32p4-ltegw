#include "adbmsg.h"
#include "pktutil.h"
#include "usbdesc.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int checks;
#define CHECK(c) do { checks++; if (!(c)) { printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); exit(1); } } while (0)

// The backup phone's layout: RNDIS control and data, then adb.
static const uint8_t phone[] = {
	9, 2, 0, 0, 3, 1, 0, 0x80, 250,
	9, 4, 0, 0, 1, 0xe0, 0x01, 0x03, 0,
	7, 5, 0x81, 0x03, 8, 0, 9,
	9, 4, 1, 0, 2, 0x0a, 0x00, 0x00, 0,
	7, 5, 0x8e, 0x02, 0x00, 0x02, 0,
	7, 5, 0x0f, 0x02, 0x00, 0x02, 0,
	9, 4, 2, 0, 2, 0xff, 0x42, 0x01, 0,
	7, 5, 0x03, 0x02, 0x00, 0x02, 0,
	7, 5, 0x83, 0x02, 0x00, 0x02, 0,
};

int main(void)
{
	uint8_t h[ADB_HDR], d[sizeof(phone)];
	adb_hdr_t m;
	usbdesc_adb_t a;
	usbdesc_rndis_t r;

	adb_build(h, ADB_OPEN, 7, 0, (const uint8_t *)"ab", 2);
	CHECK(rd32le(h) == ADB_OPEN && rd32le(h + 4) == 7 && rd32le(h + 12) == 2 && rd32le(h + 16) == 'a' + 'b');
	CHECK(rd32le(h + 20) == (ADB_OPEN ^ 0xffffffffu));
	CHECK(!adb_parse(h, ADB_HDR, &m));              // a host never receives OPEN
	adb_build(h, ADB_WRTE, 3, 7, NULL, 0);
	wr32le(h + 12, 100);
	CHECK(adb_parse(h, ADB_HDR, &m) && m.cmd == ADB_WRTE && m.arg0 == 3 && m.arg1 == 7 && m.len == 100);
	CHECK(!adb_parse(h, ADB_HDR - 1, &m) && !adb_parse(h, ADB_HDR + 1, &m));
	wr32le(h + 12, ADB_MAX_DATA);
	CHECK(adb_parse(h, ADB_HDR, &m));
	wr32le(h + 12, ADB_MAX_DATA + 1);
	CHECK(!adb_parse(h, ADB_HDR, &m));              // payload larger than our buffer
	wr32le(h + 12, 0xffffffffu);
	CHECK(!adb_parse(h, ADB_HDR, &m));
	wr32le(h + 12, 0);
	h[20] ^= 1;
	CHECK(!adb_parse(h, ADB_HDR, &m));              // bad magic
	static const uint32_t ok[] = { ADB_CNXN, ADB_AUTH, ADB_OKAY, ADB_WRTE, ADB_CLSE };
	for (size_t i = 0; i < 5; i++) {
		adb_build(h, ok[i], 0, 0, NULL, 0);
		CHECK(adb_parse(h, ADB_HDR, &m));
	}
	adb_build(h, 0x434e5953u, 0, 0, NULL, 0);       // SYNC
	CHECK(!adb_parse(h, ADB_HDR, &m));

	memcpy(d, phone, sizeof(d));
	d[2] = (uint8_t)sizeof(d);
	CHECK(usbdesc_find_adb(d, sizeof(d), &a) && a.ifnum == 2 && a.ep_in == 0x83 && a.ep_out == 0x03 && a.mps == 512);
	CHECK(usbdesc_find_rndis(d, sizeof(d), &r) && r.ep_in == 0x8e && r.ep_out == 0x0f && r.ep_notify == 0x81);
	for (size_t i = 0; i < sizeof(d); i++) {
		uint8_t *p = malloc(i ? i : 1);
		memcpy(p, d, i);
		CHECK(!usbdesc_find_adb(p, i, &a));
		if (i >= 9) {
			p[2] = (uint8_t)i;
			(void)usbdesc_find_adb(p, i, &a);
		}
		free(p);
	}
	memcpy(d, phone, sizeof(d)); d[2] = (uint8_t)sizeof(d);
	d[sizeof(d) - 14 - 9 + 4] = 3;  CHECK(!usbdesc_find_adb(d, sizeof(d), &a));   // three endpoints
	memcpy(d, phone, sizeof(d)); d[2] = (uint8_t)sizeof(d);
	d[sizeof(d) - 14 + 3] = 0x03;   CHECK(!usbdesc_find_adb(d, sizeof(d), &a));   // interrupt endpoint
	memcpy(d, phone, sizeof(d)); d[2] = (uint8_t)sizeof(d);
	d[sizeof(d) - 7 + 2] = 0x03;    CHECK(!usbdesc_find_adb(d, sizeof(d), &a));   // two OUT endpoints
	d[2] = (uint8_t)(sizeof(d) - 23);
	CHECK(!usbdesc_find_adb(d, sizeof(d) - 23, &a));                               // no adb interface

	printf("adbmsg: %d checks ok\n", checks);
	return 0;
}
