#include "ncm.h"
#include "usbdesc.h"
#include <stdlib.h>

static volatile uint8_t sink;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	ncm_rx_t it;
	ncm_params_t p;
	usbdesc_ncm_t u;
	const uint8_t *fr;
	size_t fl;
	uint8_t mac[6];

	(void)ncm_parse_params(data, size, &p);
	(void)ncm_parse_mac(data, size, mac);
	if (usbdesc_find_ncm(data, size, &u) && (!(u.ep_in & 0x80) || (u.ep_out & 0x80) || !u.mac_string))
		abort();
	if (ncm_rx_begin(&it, data, size)) {
		int r, steps = 0;
		while ((r = ncm_rx_next(&it, &fr, &fl)) > 0) {
			if (++steps > 20000)
				abort();
			if (r == NCM_RX_FRAME) {
				if (fr < data || fr + fl > data + size || fl < NCM_ETH_MIN || fl > NCM_ETH_MAX)
					abort();
				for (size_t i = 0; i < fl; i++)
					sink ^= fr[i];
			}
		}
	}
	return 0;
}
