// Between shim.c and profile.c, for `make build PROF=1`. Nothing here is called from Rust.
#pragma once
#include <stdint.h>

// Starts the processor-share log and the sampling profile.
void profile_start(void);
