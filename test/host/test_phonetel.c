#include "phonetel.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int checks;
#define CHECK(c) do { checks++; if (!(c)) { printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); exit(1); } } while (0)

static bool parse(const char *s, phonetel_t *t)
{
	// Copy to an exact-size heap block so ASan catches any read past the end.
	size_t n = strlen(s);
	uint8_t *b = malloc(n ? n : 1);
	memcpy(b, s, n);
	bool ok = phonetel_parse(b, n, t);
	free(b);
	return ok;
}

int main(void)
{
	phonetel_t t;
	const char *full = "v=1\nup=86400\nbl=55\nbt=-35\nbv=3850\nbs=2\nbh=2\nrsrp=-108\nrsrq=-12\nrssnr=4\n"
			   "heat=2\nfw=1\nhard=1\nreg=1\nplmn=99999\nnt=13\nroam=1\n";

	CHECK(parse(full, &t));
	CHECK(t.present == (1u << PT_NFIELDS) - 1);
	CHECK(t.v[PT_UPTIME] == 86400 && t.v[PT_BAT_TEMP] == -35 && t.v[PT_PLMN] == 99999 && t.v[PT_RSRP] == -108);

	CHECK(parse("v=1\nup=5\n", &t) && t.present == 1u << PT_UPTIME);
	// Out-of-range values drop the field, not the datagram.
	CHECK(parse("v=1\nup=5\nrsrp=2147483647\nbl=101\nbt=-401\n", &t) && t.present == 1u << PT_UPTIME);

	CHECK(!parse("", &t));
	CHECK(!parse("up=5\nv=1\n", &t));          // version must come first
	CHECK(!parse("v=2\nup=5\n", &t));
	CHECK(!parse("v=1\n", &t));                // uptime is required
	CHECK(!parse("v=1\nup=5", &t));            // no final newline
	CHECK(!parse("v=1\nup=5\n\n", &t));
	CHECK(!parse("v=1\nup=5\nup=6\n", &t));    // duplicate
	CHECK(!parse("v=1\nup=5\nbogus=1\n", &t)); // unknown key
	CHECK(!parse("v=1\nup=5\nbl=\n", &t));
	CHECK(!parse("v=1\nup=5\nbl=-\n", &t));
	CHECK(!parse("v=1\nup=5\nbl=5 \n", &t));
	CHECK(!parse("v=1\nup=5\nbl=+5\n", &t));
	CHECK(!parse("v=1\nup=5\nBL=5\n", &t));
	CHECK(!parse("v=1\r\nup=5\r\n", &t));
	CHECK(!parse("v=1\nup=12345678901\n", &t)); // more digits than allowed
	CHECK(!parse("v=1\nup=5\nabcdefghi=1\n", &t));
	CHECK(!parse("v=1\nup=5\n=1\n", &t));

	// Oversize input is rejected before any parsing.
	static uint8_t big[PHONETEL_MAX_LEN + 1];
	memset(big, 'a', sizeof(big));
	CHECK(!phonetel_parse(big, sizeof(big), &t));

	// Every truncation of a valid datagram either parses or is rejected, and never reads past the end.
	for (size_t n = 0; n <= strlen(full); n++) {
		uint8_t *b = malloc(n ? n : 1);
		memcpy(b, full, n);
		(void)phonetel_parse(b, n, &t);
		free(b);
		checks++;
	}

	printf("phonetel: %d checks ok\n", checks);
	return 0;
}
