// Copying on the ESP32-P4's vector unit ("PIE", ISA extension xespv2p1, chip revisions below 3): sixteen bytes in
// three instructions, where the C library's memcpy takes about one cycle a byte. Called only by shim.c's memcpy
// wrapper, which says when it may be used.
//
//   uint32_t ltegw_copy16(void *dst, const void *src, uint32_t n);
//   uint32_t ltegw_zero16(void *dst, uint32_t n);
//
// ltegw_zero16 zeroes 16 * n bytes at dst, which must be 16-byte aligned, and returns n.
// ltegw_copy16 copies 16 * n bytes. dst must be 16-byte aligned; src may sit anywhere. It reads src in whole 16-byte aligned
// blocks, up to the block that holds byte 16 * n of src, so the caller must own at least sixteen bytes of src beyond
// what is copied here. Returns n. Built for another revision it is a stub that copies nothing and returns 0.
//
// Facts this relies on, measured on revision 1.3 silicon with a probe image:
//   [L] esp.vld.128.ip and esp.vst.128.ip ignore the low four address bits.
//   [U] esp.ld.128.usar.ip q, r, 16 loads the aligned block r points into and sets SAR_BYTES to r's low four bits.
//   [Q] esp.src.q qz, qx, qy gives the sixteen bytes that start SAR_BYTES bytes into qx and run on into qy.
// q0-q2 and SAR_BYTES are clobbered and left holding copied bytes. No stack is used.

#include "sdkconfig.h"

	.section .iram1.ltegw_copy16,"ax",@progbits
	.global ltegw_copy16
	.type ltegw_copy16,@function
	.balign 4

#if CONFIG_ESP32P4_SELECTS_REV_LESS_V3

ltegw_copy16:
	mv a3, a2
	beqz a2, 3f
	// The first block, and where in it the bytes start [U]. From here on the pointer is the aligned one.
	esp.ld.128.usar.ip q0, a1, 16
	andi a1, a1, -16
	srli a4, a2, 1
	beqz a4, 2f
1:
	esp.vld.128.ip q1, a1, 16
	esp.src.q q2, q0, q1
	esp.vst.128.ip q2, a0, 16
	esp.vld.128.ip q0, a1, 16
	esp.src.q q2, q1, q0
	esp.vst.128.ip q2, a0, 16
	addi a4, a4, -1
	bnez a4, 1b
2:
	andi a2, a2, 1
	beqz a2, 3f
	esp.vld.128.ip q1, a1, 16
	esp.src.q q2, q0, q1
	esp.vst.128.ip q2, a0, 16
3:
	mv a0, a3
	ret
	.size ltegw_copy16, .-ltegw_copy16

	.section .iram1.ltegw_zero16,"ax",@progbits
	.global ltegw_zero16
	.type ltegw_zero16,@function
	.balign 4
ltegw_zero16:
	mv a2, a1
	beqz a1, 3f
	esp.zero.q q0
1:
	esp.vst.128.ip q0, a0, 16
	addi a1, a1, -1
	bnez a1, 1b
3:
	mv a0, a2
	ret
	.size ltegw_zero16, .-ltegw_zero16

#else

// Revision 3 and later assemble PIE differently (xespv2p2); nothing above has been checked there.
ltegw_copy16:
	li a0, 0
	ret
	.size ltegw_copy16, .-ltegw_copy16

	.section .iram1.ltegw_zero16,"ax",@progbits
	.global ltegw_zero16
	.type ltegw_zero16,@function
	.balign 4
ltegw_zero16:
	li a0, 0
	ret
	.size ltegw_zero16, .-ltegw_zero16

#endif
