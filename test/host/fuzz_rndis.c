#include "rndis.h"
#include <stdlib.h>
#include <string.h>

static volatile uint8_t sink;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	rndis_init_t ini;
	const uint8_t *v, *fr;
	size_t vl, fl;
	uint32_t x;

	(void)rndis_parse_init_cmplt(data, size, 1, &ini);
	if (rndis_parse_query_cmplt(data, size, 1, &v, &vl)) {
		if (v < data || v + vl > data + size)
			abort();
		for (size_t i = 0; i < vl; i++)
			sink ^= v[i];
	}
	(void)rndis_parse_set_cmplt(data, size, 1);
	(void)rndis_parse_keepalive(data, size, &x);
	(void)rndis_parse_indicate(data, size, &x);

	rndis_rx_t it;
	rndis_rx_begin(&it, data, size);
	int r, steps = 0;
	while ((r = rndis_rx_next(&it, &fr, &fl)) > 0) {
		// Each step consumes at least a header, so the walk is bounded by the transfer size.
		if (++steps > (int)(size / RNDIS_PKT_HDR) + 1)
			abort();
		if (r == RNDIS_RX_FRAME) {
			if (fr < data || fr + fl > data + size || fl < RNDIS_ETH_MIN || fl > RNDIS_ETH_MAX)
				abort();
			for (size_t i = 0; i < fl; i++)
				sink ^= fr[i];
		}
	}
	return 0;
}
