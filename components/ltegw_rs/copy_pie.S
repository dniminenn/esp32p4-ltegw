// Copying on the ESP32-P4's vector unit ("PIE", ISA extension xespv2p1, chip revisions below 3): sixteen bytes in
// two instructions in the main loop, where the C library's memcpy takes about one cycle a byte. Called only by shim.c's memcpy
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
//   [F] esp.src.q.ld.ip qu, r, 16, qx, qy replaces qx with that splice and loads the next aligned block into qu.
//       Checked against the C library at all source/destination alignments by the boot copy test. The loop keeps
//       one output pending, so its fused loads stay within the same one-block lookahead as the unfused version.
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
	// Keep the current and next aligned blocks in q0/q1. A fused splice
	// replaces the consumed source with output while loading the next block.
	esp.ld.128.usar.ip q0, a1, 16
	andi a1, a1, -16
	esp.vld.128.ip q1, a1, 16
	li a4, 13
1:
	bltu a2, a4, 2f
	// Four groups of three return the live pair to q0/q1 and amortize loop control over 192 bytes.
	.rept 4
	esp.src.q.ld.ip q2, a1, 16, q0, q1
	esp.vst.128.ip q0, a0, 16
	esp.src.q.ld.ip q0, a1, 16, q1, q2
	esp.vst.128.ip q1, a0, 16
	esp.src.q.ld.ip q1, a1, 16, q2, q0
	esp.vst.128.ip q2, a0, 16
	.endr
	addi a2, a2, -12
	j 1b
2:
	li a4, 4
4:
	bltu a2, a4, 5f
	esp.src.q.ld.ip q2, a1, 16, q0, q1
	esp.vst.128.ip q0, a0, 16
	esp.src.q.ld.ip q0, a1, 16, q1, q2
	esp.vst.128.ip q1, a0, 16
	esp.src.q.ld.ip q1, a1, 16, q2, q0
	esp.vst.128.ip q2, a0, 16
	addi a2, a2, -3
	j 4b
5:
	// One to three outputs remain. No load may pass the final lookahead block.
	esp.src.q q2, q0, q1
	esp.vst.128.ip q2, a0, 16
	addi a2, a2, -1
	beqz a2, 3f
	esp.vld.128.ip q0, a1, 16
	esp.src.q q2, q1, q0
	esp.vst.128.ip q2, a0, 16
	addi a2, a2, -1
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
	// Eight stores per branch for the packet and cipher-stack wipes; finish the exact remainder below.
	srli a3, a1, 3
	beqz a3, 2f
1:
	.rept 8
	esp.vst.128.ip q0, a0, 16
	.endr
	addi a3, a3, -1
	bnez a3, 1b
2:
	andi a1, a1, 7
	beqz a1, 3f
4:
	esp.vst.128.ip q0, a0, 16
	addi a1, a1, -1
	bnez a1, 4b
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
