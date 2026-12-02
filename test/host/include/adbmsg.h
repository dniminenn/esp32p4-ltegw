// Just enough of the adb wire protocol for a host to run one command on the phone and read its output.
// The phone is untrusted: every header it sends is checked here before any payload is read. No I/O here.
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define ADB_HDR 24
// The largest payload we tell the phone it may send, and the size of our receive buffer.
#define ADB_MAX_DATA 4096
#define ADB_VERSION 0x01000001u // payload checksums are not checked from this version on
#define ADB_TOKEN_LEN 20

#define ADB_CNXN 0x4e584e43u
#define ADB_AUTH 0x48545541u
#define ADB_OPEN 0x4e45504fu
#define ADB_OKAY 0x59414b4fu
#define ADB_WRTE 0x45545257u
#define ADB_CLSE 0x45534c43u

#define ADB_AUTH_TOKEN 1
#define ADB_AUTH_SIGNATURE 2

typedef struct {
	uint32_t cmd, arg0, arg1, len;
} adb_hdr_t;

// Writes a 24-byte header for a message with len payload bytes at data (data may be NULL when len is 0).
void adb_build(uint8_t out[ADB_HDR], uint32_t cmd, uint32_t arg0, uint32_t arg1, const uint8_t *data, size_t len);

// Parses a header of exactly ADB_HDR bytes. False unless the magic matches, the command is one we know
// and the payload length is within ADB_MAX_DATA.
bool adb_parse(const uint8_t *buf, size_t len, adb_hdr_t *h);
