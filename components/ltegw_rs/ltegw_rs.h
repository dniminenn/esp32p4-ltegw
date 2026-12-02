// Entry points of the Rust static library.
#pragma once
#include <stdint.h>

uint32_t ltegw_rs_selftest(void);
// Runs the gateway in the calling task and never returns.
void ltegw_rs_main(void) __attribute__((noreturn));
