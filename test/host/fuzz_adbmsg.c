#include "adbmsg.h"
#include "usbdesc.h"
#include <stdlib.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	adb_hdr_t m;
	usbdesc_adb_t a;
	if (adb_parse(data, size, &m) && m.len > ADB_MAX_DATA)
		abort();
	if (usbdesc_find_adb(data, size, &a) && (!(a.ep_in & 0x80) || (a.ep_out & 0x80) || (a.mps != 512 && a.mps != 64)))
		abort();
	return 0;
}
