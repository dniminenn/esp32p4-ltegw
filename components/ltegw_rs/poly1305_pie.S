// Poly1305 four blocks at a time on the ESP32-P4's vector unit ("PIE", ISA extension xespv2p1, chip revisions below
// 3). Called from Rust through rust/ltegw-fw/src/sys.rs.
//
//   uint32_t ltegw_poly1305_chunks(uint32_t h[5], const void *table, const uint8_t *data, uint32_t n);
//
// Absorbs n 64-byte chunks at data into the accumulator h, each as four blocks with their 2^128 bit, and returns n.
// table is a ltegw_aead::poly4::Table (624 bytes, 16-byte aligned); data may sit anywhere, and the caller must own
// sixteen bytes of it past the chunks, because whole aligned blocks are read. Built for another revision this is a
// stub that touches nothing and returns 0.
//
// What it computes is written out, and tested against Poly1305 on a workstation, in
// rust/ltegw-aead/src/poly4.rs (`chunks`); this is that function, step for step. Every number is cut into 16-bit
// lanes: the accumulator's four low words and each block are eight lanes, and lane i is multiplied by the table's
// row i for the power of r that belongs to it. The unit adds the lane products up in its wide accumulator, the bits
// from 2^128 up in its scalar one, and one carry pass in ordinary registers brings the sum back to five words.
//
// Facts this relies on were measured on revision 1.3 silicon with a probe image:
//   [V] esp.vsmulas.u16.qacc qx, qy, k adds qx's lane i times qy's lane k to lane i of QACC, for the eight unsigned
//       16-bit lanes. The form with .ld.incp also loads sixteen bytes at r into qu and moves r on by sixteen.
//   [W] QACC's lanes hold more than 41 bits without saturating; the sums here stay below 2^38.
//   [S] The four esp.st.qacc stores write the eight lanes as eight little-endian 64-bit numbers, lanes 0 and 1 first.
//   [X] esp.vmulas.u16.xacc qx, qy adds the eight lane products of qx and qy to XACC, which saturates at 2^40 - 1;
//       the sums here stay below 2^25.
//   [M] esp.movi.32.q q, r, k writes r into 32-bit lane k of q only.
//   [L] esp.vld.128.ip and the stores ignore the low four address bits.
//   [U] esp.ld.128.usar.ip q, r, 16 loads the aligned block r points into and sets SAR_BYTES to r's low four bits.
//   [Q] esp.src.q qz, qx, qy gives the sixteen bytes that start SAR_BYTES bytes into qx and run on into qy.
// The assembler accepts only x8-x15 and x24-x31 as scalar operands of a vector instruction.
//
// Registers:
//   q0       the eight lanes being multiplied: the accumulator, then each block.
//   q1, q2   table rows, loaded one ahead by the multiply before [V].
//   q3, q4   aligned blocks of data, kept in turn so that each block is read once.
//   q5       the bits from 2^128 up of the r^4 rows; q6 those of the other powers.
//   s0 = table, s1 = aligned data pointer, a1 = row pointer, a2 = pointer for the other loads and the stores.
//   t3..t6 = h0..h3, s8 = h4, a6 = chunks left, s9 = n, a7 = h.
//   a3 = the sum from 2^128 up, t0 = carry, a4/a5/t1/t2 = the carry pass's 64-bit sums.
// The frame is 96 bytes: 64 for QACC's lanes, 16-byte aligned as the stack pointer is, and the saved registers.
// Everything derived from the key is zeroed before returning: the vector registers, both accumulators and the frame.

#include "sdkconfig.h"

	.section .text.ltegw_poly1305_chunks,"ax",@progbits
	.global ltegw_poly1305_chunks
	.type ltegw_poly1305_chunks,@function
	.balign 4

#if CONFIG_ESP32P4_SELECTS_REV_LESS_V3

// The eight lanes of q0 times the eight rows at a1, which moves on to the next power's rows [V].
.macro ROWS
	esp.vld.128.ip q1, a1, 16
	esp.vsmulas.u16.qacc.ld.incp q2, a1, q1, q0, 0
	esp.vsmulas.u16.qacc.ld.incp q1, a1, q2, q0, 1
	esp.vsmulas.u16.qacc.ld.incp q2, a1, q1, q0, 2
	esp.vsmulas.u16.qacc.ld.incp q1, a1, q2, q0, 3
	esp.vsmulas.u16.qacc.ld.incp q2, a1, q1, q0, 4
	esp.vsmulas.u16.qacc.ld.incp q1, a1, q2, q0, 5
	esp.vsmulas.u16.qacc.ld.incp q2, a1, q1, q0, 6
	esp.vsmulas.u16.qacc q2, q0, 7
.endm

// The same for the bits from 2^128 up, which are at \off in the table [X].
.macro TOPS off
	addi a2, s0, \off
	esp.vld.128.ip q6, a2, 0
	esp.vmulas.u16.xacc q6, q0
.endm

// One word of the carry pass: lanes 2j and 2j + 1 from the frame, the table's word j, and the carry; the low word
// goes to \out and the rest is the next carry.
.macro WORD j, out
	lw a4, 16*\j(sp)
	lw a5, 16*\j+4(sp)
	lw t1, 16*\j+8(sp)
	lw t2, 16*\j+12(sp)
	slli a2, t1, 16
	srli t1, t1, 16
	slli t2, t2, 16
	or t1, t1, t2
	add a4, a4, a2
	sltu a2, a4, a2
	add a5, a5, t1
	add a5, a5, a2
	lw a2, 592+4*\j(s0)
	add a4, a4, a2
	sltu a2, a4, a2
	add a5, a5, a2
	add a4, a4, t0
	sltu a2, a4, t0
	add t0, a5, a2
	mv \out, a4
.endm

ltegw_poly1305_chunks:
	beqz a3, 3f
	addi sp, sp, -96
	sw s0, 64(sp)
	sw s1, 68(sp)
	sw s8, 72(sp)
	sw s9, 76(sp)
	mv a7, a0
	mv s0, a1
	mv a6, a3
	mv s9, a3
	lw t3, 0(a7)
	lw t4, 4(a7)
	lw t5, 8(a7)
	lw t6, 12(a7)
	lw s8, 16(a7)
	// The first aligned block of the data, and where in it the bytes start [U].
	mv s1, a2
	esp.ld.128.usar.ip q3, s1, 16
	andi s1, s1, -16
	addi a2, s0, 512
	esp.vld.128.ip q5, a2, 0
1:
	esp.zero.qacc
	esp.zero.xacc
	// The accumulator's low four words, times r^4 [M].
	esp.movi.32.q q0, t3, 0
	esp.movi.32.q q0, t4, 1
	esp.movi.32.q q0, t5, 2
	esp.movi.32.q q0, t6, 3
	mv a1, s0
	ROWS
	esp.vmulas.u16.xacc q5, q0
	// The first block, times r^4 as well [Q].
	esp.vld.128.ip q4, s1, 16
	esp.src.q q0, q3, q4
	mv a1, s0
	ROWS
	esp.vmulas.u16.xacc q5, q0
	// The second, times r^3: the row pointer is already there.
	esp.vld.128.ip q3, s1, 16
	esp.src.q q0, q4, q3
	ROWS
	TOPS 528
	// The third, times r^2.
	esp.vld.128.ip q4, s1, 16
	esp.src.q q0, q3, q4
	ROWS
	TOPS 544
	// The fourth, times r. Its second aligned block is the next chunk's first.
	esp.vld.128.ip q3, s1, 16
	esp.src.q q0, q4, q3
	ROWS
	TOPS 560
	// The accumulator's fifth word, times r^4 2^128: lane 0 of q0 is all that is used.
	esp.movi.32.q q0, s8, 0
	addi a2, s0, 576
	esp.vld.128.ip q1, a2, 0
	esp.vsmulas.u16.qacc q1, q0, 0
	esp.movx.r.xacc.l a3
	lw a2, 612(s0)
	mul a2, a2, s8
	add a3, a3, a2
	// The lanes into the frame [S], and the carry pass.
	mv a2, sp
	esp.st.qacc.l.l.128.ip a2, 16
	esp.st.qacc.l.h.128.ip a2, 16
	esp.st.qacc.h.l.128.ip a2, 16
	esp.st.qacc.h.h.128.ip a2, 16
	li t0, 0
	WORD 0, t3
	WORD 1, t4
	WORD 2, t5
	WORD 3, t6
	// From 2^128 up: the carry, the scalar sum and the table's fifth word. What is above 2^130 comes back in five
	// times over.
	lw a2, 608(s0)
	add t0, t0, a3
	add t0, t0, a2
	srli a2, t0, 2
	slli a4, a2, 2
	add a2, a2, a4
	andi s8, t0, 3
	add t3, t3, a2
	sltu a2, t3, a2
	add t4, t4, a2
	sltu a2, t4, a2
	add t5, t5, a2
	sltu a2, t5, a2
	add t6, t6, a2
	sltu a2, t6, a2
	add s8, s8, a2
	addi a6, a6, -1
	bnez a6, 1b

	sw t3, 0(a7)
	sw t4, 4(a7)
	sw t5, 8(a7)
	sw t6, 12(a7)
	sw s8, 16(a7)
	esp.zero.qacc
	esp.zero.xacc
	esp.zero.q q0
	esp.zero.q q1
	esp.zero.q q2
	esp.zero.q q3
	esp.zero.q q4
	esp.zero.q q5
	esp.zero.q q6
	mv a2, sp
	esp.vst.128.ip q0, a2, 16
	esp.vst.128.ip q0, a2, 16
	esp.vst.128.ip q0, a2, 16
	esp.vst.128.ip q0, a2, 16
	mv a0, s9
	lw s0, 64(sp)
	lw s1, 68(sp)
	lw s8, 72(sp)
	lw s9, 76(sp)
	addi sp, sp, 96
	ret
3:
	li a0, 0
	ret
	.size ltegw_poly1305_chunks, .-ltegw_poly1305_chunks

#else

// Revision 3 and later assemble PIE differently (xespv2p2); nothing above has been checked there. The firmware
// sees 0 and stays on the scalar code.
ltegw_poly1305_chunks:
	li a0, 0
	ret
	.size ltegw_poly1305_chunks, .-ltegw_poly1305_chunks

#endif
