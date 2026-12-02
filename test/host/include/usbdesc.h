// Finds the RNDIS interfaces in a configuration descriptor sent by an untrusted device.
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define USBDESC_VID 0x18d1
#define USBDESC_PID 0x4ee4

typedef struct {
	uint8_t config_value;
	uint8_t ctrl_if, data_if;
	uint8_t ep_notify, ep_in, ep_out; // endpoint addresses
	uint16_t notify_mps, bulk_mps;
} usbdesc_rndis_t;

// True only when interface 0 is RNDIS control (e0/01/03, one interrupt-in endpoint) and interface 1 is RNDIS data
// (0a/00/00, one bulk-in and one bulk-out endpoint of the same packet size). Other interfaces are ignored.
bool usbdesc_find_rndis(const uint8_t *cfg, size_t len, usbdesc_rndis_t *out);

typedef struct {
	uint8_t config_value;
	uint8_t ctrl_if, data_if, data_alt;
	uint8_t ep_notify, ep_in, ep_out;
	uint16_t notify_mps, bulk_mps;
	uint8_t mac_string; // index of the string descriptor holding the MAC address
} usbdesc_ncm_t;

// True when the configuration has one CDC NCM function: a control interface (02/0d/00, one
// interrupt-in endpoint, an Ethernet functional descriptor) followed by its data interface (0a/00/01) whose
// alternate setting 1 has one bulk-in and one bulk-out endpoint. Other interfaces are ignored.
bool usbdesc_find_ncm(const uint8_t *cfg, size_t len, usbdesc_ncm_t *out);

typedef struct {
	uint8_t ifnum, ep_in, ep_out;
	uint16_t mps;
} usbdesc_adb_t;

// True when the configuration has exactly one adb interface (ff/42/01) with one bulk-in and one bulk-out endpoint.
bool usbdesc_find_adb(const uint8_t *cfg, size_t len, usbdesc_adb_t *out);
