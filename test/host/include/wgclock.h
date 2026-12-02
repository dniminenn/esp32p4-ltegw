// Clock for WireGuard handshake timestamps. It never repeats or goes back, across reboots and power cuts.
// Pure C, no platform calls: the caller supplies monotonic time and does the flash write.
#pragma once
#include <stdbool.h>
#include <stdint.h>

// Seconds reserved ahead in flash at a time. One flash write per boot and one per this many seconds of uptime.
#define WGCLOCK_RESERVE_S 86400u

typedef struct {
	uint64_t base_s;      // clock value at mono0_s
	uint64_t mono0_s;
	uint64_t persisted_s; // value known to be in flash; every issued second is below it once the first write succeeded
	uint64_t last_s;
	uint32_t last_ns;
	bool wall_set;
} wgclock_t;

// stored_s is the value read from flash (0 if none), floor_s a compiled or provisioned lower bound.
void wgclock_init(wgclock_t *c, uint64_t stored_s, uint64_t floor_s, uint64_t mono_s);

// Real time from a trusted source. Moves the clock forward only.
void wgclock_set_wall(wgclock_t *c, uint64_t wall_s, uint64_t mono_s);

// Returns true when *value must be written to flash before the next wgclock_stamp. Call wgclock_persisted after the write.
bool wgclock_need_persist(const wgclock_t *c, uint64_t mono_s, uint64_t *value);
void wgclock_persisted(wgclock_t *c, uint64_t value);

// False while the current second is not yet covered by flash. Do not start a handshake then.
bool wgclock_ready(const wgclock_t *c, uint64_t mono_s);

// Next timestamp, strictly greater than every earlier one from this clock.
void wgclock_stamp(wgclock_t *c, uint64_t mono_ns, uint64_t *sec, uint32_t *nsec);

// 12-byte TAI64N label for sec and nsec.
void wgclock_tai64n(uint64_t sec, uint32_t nsec, uint8_t out[12]);
