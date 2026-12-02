// Parser for the phone's status datagram. The sender is the untrusted phone: nothing here trusts a length or a value.
// Format and ranges: docs/phone-telemetry.md.
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define PHONETEL_PORT 9106
#define PHONETEL_MAX_LEN 400

enum {
	PT_UPTIME,     // seconds
	PT_BAT_LEVEL,  // percent
	PT_BAT_TEMP,   // tenths of a degree C
	PT_BAT_MV,
	PT_BAT_STATUS, // Android BatteryManager status, 2 is charging
	PT_BAT_HEALTH,
	PT_RSRP,
	PT_RSRQ,
	PT_RSSNR,
	PT_HEAT,       // heater loops running
	PT_FW,         // firewall loaded
	PT_HARD,       // hardening applied
	PT_REG,        // registered on a network
	PT_PLMN,
	PT_NETTYPE,    // Android TelephonyManager network type, 13 is LTE
	PT_ROAMING,
	PT_NFIELDS
};

typedef struct {
	uint32_t present; // bit per field
	int32_t v[PT_NFIELDS];
} phonetel_t;

// Returns true and fills *out when buf is a well-formed version 1 datagram.
// A field whose value is outside its range is left out; any syntax error rejects the whole datagram.
bool phonetel_parse(const uint8_t *buf, size_t len, phonetel_t *out);

static inline bool phonetel_has(const phonetel_t *t, int f) { return (t->present >> f) & 1u; }
