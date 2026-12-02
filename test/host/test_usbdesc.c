#include "usbdesc.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int checks;
#define CHECK(c) do { checks++; if (!(c)) { printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); exit(1); } } while (0)

// The phone's layout as the gateway reads it: IAD, RNDIS control with CDC functional descriptors, RNDIS data, adb.
static const uint8_t phone[] = {
	9, 2, 0, 0, 3, 1, 0, 0x80, 250,
	8, 0x0b, 0, 2, 0xe0, 0x01, 0x03, 0,
	9, 4, 0, 0, 1, 0xe0, 0x01, 0x03, 0,
	5, 0x24, 0x00, 0x10, 0x01,
	5, 0x24, 0x01, 0x00, 0x01,
	4, 0x24, 0x02, 0x00,
	5, 0x24, 0x06, 0x00, 0x01,
	7, 5, 0x82, 0x03, 8, 0, 9,
	9, 4, 1, 0, 2, 0x0a, 0x00, 0x00, 0,
	7, 5, 0x81, 0x02, 0x00, 0x02, 0,
	7, 5, 0x01, 0x02, 0x00, 0x02, 0,
	9, 4, 2, 0, 2, 0xff, 0x42, 0x01, 0,
	7, 5, 0x03, 0x02, 0x00, 0x02, 0,
	7, 5, 0x83, 0x02, 0x00, 0x02, 0,
};

static uint8_t d[sizeof(phone) + 64];
static size_t dl;

static void reset(void)
{
	memcpy(d, phone, sizeof(phone));
	dl = sizeof(phone);
	d[2] = (uint8_t)dl;
	d[3] = (uint8_t)(dl >> 8);
}

static bool find(usbdesc_rndis_t *r)
{
	// Exact-size heap copy so ASan catches reads past the end.
	uint8_t *p = malloc(dl ? dl : 1);
	memcpy(p, d, dl);
	bool ok = usbdesc_find_rndis(p, dl, r);
	free(p);
	return ok;
}

int main(void)
{
	usbdesc_rndis_t r;

	reset();
	CHECK(find(&r));
	CHECK(r.config_value == 1 && r.ctrl_if == 0 && r.data_if == 1);
	CHECK(r.ep_notify == 0x82 && r.ep_in == 0x81 && r.ep_out == 0x01 && r.bulk_mps == 512 && r.notify_mps == 8);

	// Offsets into phone[] of the fields the cases below change.
	enum { IF0 = 17, EP_N = 45, IF1 = 52, EP_I = 61, EP_O = 68, IF2 = 75 };

	reset(); d[IF0 + 5] = 0xff;                         CHECK(!find(&r)); // control class
	reset(); d[IF0 + 7] = 0x01;                         CHECK(!find(&r)); // control protocol
	reset(); d[IF0 + 4] = 2;                            CHECK(!find(&r)); // control endpoint count
	reset(); d[IF1 + 5] = 0xff;                         CHECK(!find(&r)); // data class
	reset(); d[IF1 + 4] = 3;                            CHECK(!find(&r)); // data endpoint count
	reset(); d[EP_N + 3] = 0x02;                        CHECK(!find(&r)); // notify not interrupt
	reset(); d[EP_N + 2] = 0x02;                        CHECK(!find(&r)); // notify not IN
	reset(); d[EP_N + 4] = 0; d[EP_N + 5] = 4;          CHECK(!find(&r)); // notify packet size 1024
	reset(); d[EP_I + 3] = 0x03;                        CHECK(!find(&r)); // data endpoint not bulk
	reset(); d[EP_I + 4] = 0x01; d[EP_I + 5] = 0x02;    CHECK(!find(&r)); // packet size 513
	reset(); d[EP_O + 4] = 0x40; d[EP_O + 5] = 0;       CHECK(!find(&r)); // IN and OUT sizes differ
	reset(); d[EP_O + 2] = 0x84;                        CHECK(!find(&r)); // two IN endpoints
	reset(); d[EP_I + 2] = 0x80;                        CHECK(!find(&r)); // endpoint number 0
	reset(); d[EP_I + 2] = 0x82;                        CHECK(!find(&r)); // same address as notify
	reset(); d[IF2 + 2] = 1;                            CHECK(!find(&r)); // adb interface posing as interface 1
	reset(); d[IF2 + 2] = 0;                            CHECK(!find(&r)); // or as interface 0
	reset(); d[IF0 + 2] = 2; d[IF2 + 2] = 0;            CHECK(!find(&r)); // adb numbered 0, RNDIS control numbered 2
	reset(); d[IF1 + 3] = 1;                            CHECK(!find(&r)); // alternate setting on the data interface
	reset(); d[0] = 8;                                  CHECK(!find(&r));
	reset(); d[1] = 4;                                  CHECK(!find(&r));
	reset(); d[9] = 0;                                  CHECK(!find(&r)); // zero-length descriptor
	reset(); d[9] = 1;                                  CHECK(!find(&r));
	reset(); d[EP_O] = 6;                               CHECK(!find(&r)); // short endpoint descriptor
	reset(); d[IF1] = 8;                                CHECK(!find(&r)); // short interface descriptor
	reset(); d[2] = 0xff; d[3] = 0xff;                  CHECK(!find(&r)); // total length beyond the bytes read
	reset(); d[2] = 8; d[3] = 0;                        CHECK(!find(&r));

	// Full speed fallback is accepted, and so is the layout without the adb interface.
	reset(); d[EP_I + 4] = 0x40; d[EP_I + 5] = 0; d[EP_O + 4] = 0x40; d[EP_O + 5] = 0;
	CHECK(find(&r) && r.bulk_mps == 64);
	reset(); dl = IF2; d[2] = (uint8_t)dl;
	CHECK(find(&r));

	// Trailing bytes after wTotalLength are ignored.
	reset(); dl += 10; memset(d + sizeof(phone), 0xff, 10);
	CHECK(find(&r));

	// Every truncation is rejected or accepted without reading past the end.
	for (size_t i = 0; i < sizeof(phone); i++) {
		reset();
		dl = i;
		bool ok = find(&r);
		CHECK(!ok); // wTotalLength still says the full size
		if (i >= 9) {
			d[2] = (uint8_t)i;
			d[3] = (uint8_t)(i >> 8);
			(void)find(&r);
		}
	}
	reset();
	CHECK(find(&r));

	printf("usbdesc: %d checks ok\n", checks);
	return 0;
}
