#include "phonetel.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	phonetel_t t;
	if (phonetel_parse(data, size, &t))
		for (int f = 0; f < PT_NFIELDS; f++)
			if (phonetel_has(&t, f) && t.v[f] == INT32_MIN)
				__builtin_trap();
	return 0;
}
