// CDC NCM (16-bit transfer blocks) building and parsing for a USB host. Used for phones that tether over NCM.
// The device is untrusted: every length and index it supplies is checked against the bytes received. No I/O here.
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define NCM_ETH_MIN 14
#define NCM_ETH_MAX 1514
// The largest block we let the device send us, and the size of the bulk-in buffer. The specification's minimum.
#define NCM_IN_MAX 2048
// Room one outgoing frame needs: block header, one pointer table, alignment, frame, pad byte.
#define NCM_OUT_MAX (12 + 16 + 64 + NCM_ETH_MAX + 1)
#define NCM_PARAMS_LEN 28

typedef struct {
	uint32_t out_max;                  // largest block the device accepts
	uint16_t out_div, out_rem, out_align;
} ncm_params_t;

// Parses the GET_NTB_PARAMETERS answer. False when the device cannot take one full frame in 16-bit format.
bool ncm_parse_params(const uint8_t *buf, size_t len, ncm_params_t *p);

// Builds one block carrying one frame. mps is the bulk-out packet size. Returns the block length, 0 if it does not fit.
size_t ncm_build(uint8_t *buf, size_t cap, const ncm_params_t *p, uint16_t seq, uint16_t mps, const uint8_t *frame,
		 size_t flen);

typedef struct {
	const uint8_t *buf;
	size_t block, ndp;
	unsigned ent, ndps;
} ncm_rx_t;

enum { NCM_RX_END = 0, NCM_RX_FRAME = 1, NCM_RX_SKIP = 2, NCM_RX_BAD = -1 };

// Walks the frames of one bulk-in transfer. Begin returns false for a transfer that is not a block.
bool ncm_rx_begin(ncm_rx_t *it, const uint8_t *buf, size_t len);
int ncm_rx_next(ncm_rx_t *it, const uint8_t **frame, size_t *flen);

// MAC address from the string descriptor the Ethernet functional descriptor points to: 12 hex digits in UTF-16.
bool ncm_parse_mac(const uint8_t *strdesc, size_t len, uint8_t mac[6]);
