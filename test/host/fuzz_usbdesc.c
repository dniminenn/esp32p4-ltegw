#include "usbdesc.h"
#include <stdlib.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	usbdesc_rndis_t r;
	if (usbdesc_find_rndis(data, size, &r)) {
		if (r.ctrl_if != 0 || r.data_if != 1 || !(r.ep_in & 0x80) || (r.ep_out & 0x80) || !(r.ep_notify & 0x80))
			abort();
		if (r.bulk_mps != 512 && r.bulk_mps != 64)
			abort();
	}
	return 0;
}
