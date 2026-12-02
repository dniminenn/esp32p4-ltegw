// Byte-order and checksum helpers shared by the packet code. Packet bytes are network order; API values are host order.
#pragma once
#include <stddef.h>
#include <stdint.h>

static inline uint16_t rd16(const uint8_t *p) { return (uint16_t)((p[0] << 8) | p[1]); }
static inline uint32_t rd32(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}
static inline void wr16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static inline void wr32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v;
}
static inline uint16_t rd16le(const uint8_t *p) { return (uint16_t)(p[0] | (p[1] << 8)); }
static inline uint32_t rd32le(const uint8_t *p)
{
	return p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static inline void wr32le(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}

// Ones-complement sum of len bytes added to sum. Fold with csum_fold.
static inline uint32_t csum_add(uint32_t sum, const uint8_t *p, size_t len)
{
	while (len > 1) {
		sum += (uint32_t)((p[0] << 8) | p[1]);
		p += 2;
		len -= 2;
	}
	if (len)
		sum += (uint32_t)(p[0] << 8);
	return sum;
}
static inline uint16_t csum_fold(uint32_t sum)
{
	while (sum >> 16)
		sum = (sum & 0xffff) + (sum >> 16);
	return (uint16_t)~sum;
}

// RFC 1624 update of the checksum field at ck when a 16-bit or 32-bit value in the covered data changes.
static inline void csum_upd16(uint8_t *ck, uint16_t oldv, uint16_t newv)
{
	uint32_t s = (uint16_t)~rd16(ck);
	s += (uint16_t)~oldv;
	s += newv;
	while (s >> 16)
		s = (s & 0xffff) + (s >> 16);
	wr16(ck, (uint16_t)~s);
}
static inline void csum_upd32(uint8_t *ck, uint32_t oldv, uint32_t newv)
{
	csum_upd16(ck, (uint16_t)(oldv >> 16), (uint16_t)(newv >> 16));
	csum_upd16(ck, (uint16_t)oldv, (uint16_t)newv);
}
