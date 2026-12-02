#include "wgclock.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int checks;
#define CHECK(c) do { checks++; if (!(c)) { printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); exit(1); } } while (0)

#define NS 1000000000ULL

static uint8_t last[12];

// Stamps once and checks the TAI64N label is bytewise greater than every earlier one, as a WireGuard responder does.
static void stamp(wgclock_t *c, uint64_t mono_ns)
{
	uint64_t s;
	uint32_t ns;
	uint8_t l[12];
	wgclock_stamp(c, mono_ns, &s, &ns);
	wgclock_tai64n(s, ns, l);
	CHECK(memcmp(l, last, 12) > 0);
	memcpy(last, l, 12);
}

// One boot: persist as the firmware does, then handshake a few times. Returns the value left in flash.
static uint64_t boot(uint64_t flash, uint64_t floor, uint64_t uptime_s, bool power_cut_before_write)
{
	wgclock_t c;
	uint64_t v;
	wgclock_init(&c, flash, floor, 0);
	CHECK(!wgclock_ready(&c, 0));
	CHECK(wgclock_need_persist(&c, 0, &v));
	if (power_cut_before_write)
		return flash;
	flash = v;
	wgclock_persisted(&c, v);
	CHECK(wgclock_ready(&c, 0));
	for (uint64_t t = 0; t <= uptime_s; t += 5) {
		if (wgclock_need_persist(&c, t, &v)) {
			flash = v;
			wgclock_persisted(&c, v);
		}
		CHECK(wgclock_ready(&c, t));
		stamp(&c, t * NS + 123);
	}
	return flash;
}

int main(void)
{
	uint64_t floor = 1796000000, flash = 0;

	// First boot with empty flash starts at the floor.
	flash = boot(flash, floor, 60, false);
	CHECK(flash >= floor + WGCLOCK_RESERVE_S);

	// 20 power cuts after seconds of uptime, some before the flash write lands.
	for (int i = 0; i < 20; i++)
		flash = boot(flash, floor, 7, i % 3 == 0);

	// Long uptime crosses several reservations.
	uint64_t before = flash;
	flash = boot(flash, floor, 3 * WGCLOCK_RESERVE_S, false);
	CHECK(flash > before + 3 * WGCLOCK_RESERVE_S);

	// Real time moves the clock forward only.
	wgclock_t c;
	uint64_t v, s;
	uint32_t ns;
	wgclock_init(&c, flash, floor, 100);
	CHECK(wgclock_need_persist(&c, 100, &v));
	wgclock_persisted(&c, v);
	wgclock_stamp(&c, 100 * NS, &s, &ns);
	CHECK(s == flash);
	wgclock_set_wall(&c, floor - 1000, 101);
	wgclock_stamp(&c, 101 * NS, &s, &ns);
	CHECK(s == flash + 1);
	wgclock_set_wall(&c, flash + 500000, 102);
	CHECK(!wgclock_ready(&c, 102));
	CHECK(wgclock_need_persist(&c, 102, &v) && v == flash + 500000 + WGCLOCK_RESERVE_S);
	wgclock_persisted(&c, v);
	wgclock_stamp(&c, 102 * NS, &s, &ns);
	CHECK(s == flash + 500000);
	// A time source claiming an absurd date is ignored.
	wgclock_set_wall(&c, UINT64_MAX / 2, 103);
	wgclock_stamp(&c, 103 * NS, &s, &ns);
	CHECK(s == flash + 500001);

	// Two stamps in the same nanosecond still differ.
	uint64_t s2;
	uint32_t ns2;
	wgclock_stamp(&c, 104 * NS + 999999999, &s, &ns);
	wgclock_stamp(&c, 104 * NS + 999999999, &s2, &ns2);
	CHECK(s2 == s + 1 && ns2 == 0);

	// Label layout.
	uint8_t l[12];
	wgclock_tai64n(1, 2, l);
	CHECK(l[0] == 0x40 && l[7] == 0x0b && l[11] == 2);

	printf("wgclock: %d checks ok\n", checks);
	return 0;
}
