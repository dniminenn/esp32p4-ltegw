// ChaCha20 keystream (RFC 8439 section 2.3) on the ESP32-P4's vector unit ("PIE", ISA extension xespv2p1, chip
// revisions below 3). Called from Rust through rust/ltegw-fw/src/sys.rs; declared in shim.h.
//
//   uint32_t ltegw_chacha20_blocks(const uint32_t state[16], uint32_t out[][16], uint32_t n);
//
// state: the 16-word input block (constants, key, counter, nonce), 16-byte aligned. out: n blocks, 16-byte aligned.
// Writes the keystream of blocks state[12], state[12] + 1, ... (the counter wraps at 2^32) and returns n. Built for
// another revision it is a stub that writes nothing and returns 0, and the caller keeps to the scalar code.
//
// Facts this relies on were measured on revision 1.3 silicon with a probe image, not taken from documentation (which
// contradicts itself on [A]):
//   [A] esp.vadd.u32, esp.vadd.s32 and esp.vsub.s32 SATURATE (0xffffffff + 2 = 0xffffffff) under every cfg value
//       tried, so ChaCha20's wrapping add is emulated below (ADD). Nothing here reads or writes cfg, which FreeRTOS
//       does not save per task.
//   [S] esp.vsr.u32 shifts every lane right by SAR, filling with zeros; SAR_BYTES has no effect on it.
//   [D] esp.vsld.32 qz, qx, qy shifts each lane of qx left by the amount in the same lane of qy.
//   [I] esp.vsub.s32.ld.incp qu, r, qz, qx, qy subtracts like esp.vsub.s32 and in the same instruction loads the
//       sixteen bytes at r into qu and moves r on by sixteen.
//   [Z] esp.vunzip.16 qa, qb leaves the even 16-bit lanes of qa (then of qb) in qa and the odd ones in qb;
//       esp.vzip.16 qa, qb leaves qa's and qb's low four lanes interleaved in qa, qa's lane first.
//   [Q] esp.src.q qz, qx, qx with SAR_BYTES = 4k puts the old lane i+k (mod 4) in lane i: lane 0 is the lowest
//       address, as loaded by esp.vld.128.ip.
//   [M] esp.movi.32.q q, r, k writes r into lane k only.
//   [L] esp.vld.128.ip ignores the low four address bits (a load from p+4 reads p). Both pointers must therefore be
//       16-byte aligned, which the Rust types guarantee; a misaligned pointer would silently read the wrong words.
//   [T] Almost every instruction here takes one cycle and a dependent one can follow at once (0.96 cycles each).
//   [F] q0-q7, SAR and SAR_BYTES survive preemption: FreeRTOS saves them lazily, per task, on first use after a
//       switch (about 400 cycles then). Tested with two tasks per core and preemption on both cores.
// The assembler accepts only x8-x15 and x24-x31 (s0, s1, a0-a5, s8-s11, t3-t6) as scalar operands of a vector
// instruction, which shapes the register choice.
//
// Register allocation:
//   q0..q3   the state rows: q0 = words 0-3 (constants), q1 = 4-7, q2 = 8-11, q3 = 12-15. Lane j of each row is
//            column j, so one vector quarter-round step does the four column (or, turned, diagonal) steps at once.
//   q4       temporary of the rotations; q7 temporary of ADD.
//   q5       the left shift of the next rotation in every lane (12, 8 or 7), loaded by the add before it [I].
//   q6       0x7fffffff in every lane (the mask of ADD).
//   t5 = 20, a5 = 24, a1 = 25: SAR values for the right half of the rotations by 12, 8 and 7.
//   a2 = 4, t6 = 8, t4 = 12: SAR_BYTES values for turning rows by 1, 2 and 3 lanes.
//   t3 = the table of left shifts, a0 = the place in it.
//   a7 = state, t0 = out (next block), t1 = blocks left, a6 = n, a3 = this block's counter, a4 = load/store pointer,
//   t2 = the end of the shift table, where the round loop stops.
// Round structure, per block: load the four rows, put the block's counter into row 3 lane 0 [M], then ten double
// rounds. Each is ROUND on the columns; rows 1, 2, 3 turned left by one, two, three lanes [Q] so the diagonals line
// up as columns; ROUND again; and the rows turned back. Then each input row is added back (the counter again) and
// the four rows are stored as the block's sixteen keystream words. A vector quarter-round step costs 9 or 11
// instructions (ADD 5, then XOR and the rotation: 3 for the one by 16, 5 for the others).
//
// No stack and no callee-saved register is used. q0-q7 hold key-derived values and are zeroed before returning; SAR
// and SAR_BYTES hold only the constants above. There are no branches or addresses that depend on the key or data.

#include "sdkconfig.h"

	.section .text.ltegw_chacha20_blocks,"ax",@progbits
	.global ltegw_chacha20_blocks
	.type ltegw_chacha20_blocks,@function
	.balign 4

#if CONFIG_ESP32P4_SELECTS_REV_LESS_V3

// a += b modulo 2^32 [A], through the signed subtract, which is exact when its operands' signs agree. With
// v = (a ^ b) | 0x7fffffff, a ^ v is the complement of a with its top bit made equal to b's: that is -a - 1, plus
// 2^31 where the signs of a and b agree. Taking b from it cannot overflow, and the XOR with v afterwards complements
// again and takes the 2^31 back out: -(-a - 1 - b) - 1 = a + b. Five instructions. q7 is clobbered, b is kept.
.macro ADD a, b
	esp.xorq q7, \a, \b
	esp.orq q7, q7, q6
	esp.xorq \a, \a, q7
	esp.vsub.s32 \a, \a, \b
	esp.xorq \a, \a, q7
.endm

// The same, and the subtract instruction loads the next rotation's left shifts into q5 [I].
.macro ADDL a, b
	esp.xorq q7, \a, \b
	esp.orq q7, q7, q6
	esp.xorq \a, \a, q7
	esp.vsub.s32.ld.incp q5, a0, \a, \a, \b
	esp.xorq \a, \a, q7
.endm

// x <<<= n: left by the lane amounts in q5 into q4 [D], right by SAR = 32 - n in place [S], then OR.
.macro ROT x, r
	esp.movx.w.sar \r
	esp.vsld.32 q4, \x, q5
	esp.vsr.u32 \x, \x
	esp.orq \x, \x, q4
.endm

// The four quarter rounds of a column (or diagonal) round, as RFC 8439 2.1 writes one of them. A rotation by 16
// only changes the places of the two halves of each lane [Z]: the XOR goes to q4, its even halves stay there and
// its odd halves go to q3, and interleaving them the other way round leaves the result in q3.
.macro ROUND
	ADD q0, q1
	esp.xorq q4, q3, q0
	esp.vunzip.16 q4, q3
	esp.vzip.16 q3, q4
	ADDL q2, q3
	esp.xorq q1, q1, q2
	ROT q1, t5
	ADDL q0, q1
	esp.xorq q3, q3, q0
	ROT q3, a5
	ADDL q2, q3
	esp.xorq q1, q1, q2
	ROT q1, a1
.endm

// One keystream block for the state at a7 with the counter a3, left in q0..q3: the rows are loaded, the ten double
// rounds run, and the input rows are added back. Needs the registers as the header lists them; clobbers a0, a4, q4,
// q5, q7 and SAR_BYTES.
.macro KEYSTREAM
	// The input rows, with this block's counter in lane 0 of row 3 [L].
	mv a4, a7
	esp.vld.128.ip q0, a4, 16
	esp.vld.128.ip q1, a4, 16
	esp.vld.128.ip q2, a4, 16
	esp.vld.128.ip q3, a4, 0
	esp.movi.32.q q3, a3, 0
	mv a0, t3
	esp.movx.w.sar.bytes a2
20:
	ROUND
	// Diagonals into columns [Q]: row 1 by one lane, row 2 by two, row 3 by three.
	esp.src.q q1, q1, q1
	esp.movx.w.sar.bytes t6
	esp.src.q q2, q2, q2
	esp.movx.w.sar.bytes t4
	esp.src.q q3, q3, q3
	ROUND
	// And back: row 1 by three lanes (SAR_BYTES is still 12), row 2 by two, row 3 by one.
	esp.src.q q1, q1, q1
	esp.movx.w.sar.bytes t6
	esp.src.q q2, q2, q2
	esp.movx.w.sar.bytes a2
	esp.src.q q3, q3, q3
	// Ten double rounds are done when the adds have loaded the last of the table's sixty shifts.
	bne a0, t2, 20b
	// Add the input block, row by row, again with this block's counter.
	mv a4, a7
	esp.vld.128.ip q4, a4, 16
	ADD q0, q4
	esp.vld.128.ip q4, a4, 16
	ADD q1, q4
	esp.vld.128.ip q4, a4, 16
	ADD q2, q4
	esp.vld.128.ip q4, a4, 0
	esp.movi.32.q q4, a3, 0
	ADD q3, q4
.endm

ltegw_chacha20_blocks:
	mv a7, a0
	mv t0, a1
	mv t1, a2
	mv a6, a2
	beqz t1, 3f
	lw a3, 48(a7)
	li t4, 12
	li t5, 20
	li t6, 8
	li a5, 24
	li a1, 25
	li a2, 4
	la a4, consts
	esp.vld.128.ip q6, a4, 16
	mv t3, a4
	addi t2, t3, 960
1:
	KEYSTREAM
	mv a4, t0
	esp.vst.128.ip q0, a4, 16
	esp.vst.128.ip q1, a4, 16
	esp.vst.128.ip q2, a4, 16
	esp.vst.128.ip q3, a4, 16
	mv t0, a4
	addi a3, a3, 1
	addi t1, t1, -1
	bnez t1, 1b
	esp.zero.q q0
	esp.zero.q q1
	esp.zero.q q2
	esp.zero.q q3
	esp.zero.q q4
	esp.zero.q q5
	esp.zero.q q6
	esp.zero.q q7
3:
	mv a0, a6
	ret
	.size ltegw_chacha20_blocks, .-ltegw_chacha20_blocks

	.section .text.ltegw_chacha20_xor,"ax",@progbits
	.global ltegw_chacha20_xor
	.type ltegw_chacha20_xor,@function
	.balign 4
// uint32_t ltegw_chacha20_xor(const uint32_t state[16], const uint8_t *in, uint8_t *out, uint32_t n,
//                             uint32_t edge[32], uint32_t tail);
//
// A whole packet in one call. The block for the state's counter goes to edge[0..16] (it holds the Poly1305 key);
// the n blocks after it are XORed with the 64 n bytes at in and the result is written at out; and when tail is not
// zero the block after those goes to edge[16..32], for the caller to finish a last partial block with. Returns n.
// out and edge must be 16-byte aligned; in may sit anywhere [U][Q], and the caller must own sixteen bytes of it
// past the 64 n, because whole aligned blocks are read. s0 = aligned input pointer, s8 = where in its block the
// input starts, s1 = out, s9 = edge, s10 = tail, s11 = which block this is (0 the first, 1 data, -1 the last).
ltegw_chacha20_xor:
	addi sp, sp, -32
	sw s0, 0(sp)
	sw s1, 4(sp)
	sw s8, 8(sp)
	sw s9, 12(sp)
	sw s10, 16(sp)
	sw s11, 20(sp)
	mv a7, a0
	andi s8, a1, 15
	andi s0, a1, -16
	mv s1, a2
	mv t1, a3
	mv a6, a3
	mv s9, a4
	mv s10, a5
	li s11, 0
	lw a3, 48(a7)
	li t4, 12
	li t5, 20
	li t6, 8
	li a5, 24
	li a1, 25
	li a2, 4
	la a4, consts
	esp.vld.128.ip q6, a4, 16
	mv t3, a4
	addi t2, t3, 960
1:
	KEYSTREAM
	addi a3, a3, 1
	beqz s11, 4f
	bltz s11, 5f
	beqz s8, 8f
	// A data block: sixteen input bytes at a time, from two aligned blocks [Q], XORed and stored. The fifth
	// aligned block is read without moving on: it is the next data block's first.
	esp.movx.w.sar.bytes s8
	esp.vld.128.ip q4, s0, 16
	esp.vld.128.ip q5, s0, 16
	esp.src.q q7, q4, q5
	esp.xorq q0, q0, q7
	esp.vst.128.ip q0, s1, 16
	esp.vld.128.ip q4, s0, 16
	esp.src.q q7, q5, q4
	esp.xorq q1, q1, q7
	esp.vst.128.ip q1, s1, 16
	esp.vld.128.ip q5, s0, 16
	esp.src.q q7, q4, q5
	esp.xorq q2, q2, q7
	esp.vst.128.ip q2, s1, 16
	esp.vld.128.ip q4, s0, 0
	esp.src.q q7, q5, q4
	esp.xorq q3, q3, q7
	esp.vst.128.ip q3, s1, 16
	j 9f
8:
	// Aligned input needs neither a fifth load nor byte splices.
	esp.vld.128.ip q4, s0, 16
	esp.xorq q0, q0, q4
	esp.vst.128.ip q0, s1, 16
	esp.vld.128.ip q4, s0, 16
	esp.xorq q1, q1, q4
	esp.vst.128.ip q1, s1, 16
	esp.vld.128.ip q4, s0, 16
	esp.xorq q2, q2, q4
	esp.vst.128.ip q2, s1, 16
	esp.vld.128.ip q4, s0, 16
	esp.xorq q3, q3, q4
	esp.vst.128.ip q3, s1, 16
9:
	addi t1, t1, -1
	bnez t1, 1b
6:
	// The data is done: one more block if the caller wants it.
	beqz s10, 7f
	li s11, -1
	j 1b
4:
	// The first block, to the start of edge.
	mv a4, s9
	esp.vst.128.ip q0, a4, 16
	esp.vst.128.ip q1, a4, 16
	esp.vst.128.ip q2, a4, 16
	esp.vst.128.ip q3, a4, 16
	li s11, 1
	bnez t1, 1b
	j 6b
5:
	// The last block, to the second half of edge.
	addi a4, s9, 64
	esp.vst.128.ip q0, a4, 16
	esp.vst.128.ip q1, a4, 16
	esp.vst.128.ip q2, a4, 16
	esp.vst.128.ip q3, a4, 16
7:
	esp.zero.q q0
	esp.zero.q q1
	esp.zero.q q2
	esp.zero.q q3
	esp.zero.q q4
	esp.zero.q q5
	esp.zero.q q6
	esp.zero.q q7
	mv a0, a6
	lw s0, 0(sp)
	lw s1, 4(sp)
	lw s8, 8(sp)
	lw s9, 12(sp)
	lw s10, 16(sp)
	lw s11, 20(sp)
	addi sp, sp, 32
	ret
	.size ltegw_chacha20_xor, .-ltegw_chacha20_xor

	.section .rodata.ltegw_chacha20_consts,"a",@progbits
	.balign 16
// The mask of ADD, then the left shifts of the three rotations of a round, for each of the twenty rounds: the
// round loop counts by where the adds' loads have got to in this table.
consts:
	.word 0x7fffffff, 0x7fffffff, 0x7fffffff, 0x7fffffff
	.rept 20
	.word 12, 12, 12, 12
	.word 8, 8, 8, 8
	.word 7, 7, 7, 7
	.endr

#else

// Revision 3 and later assemble PIE differently (xespv2p2) and change its saturation behaviour; nothing above has
// been checked there. The firmware sees 0 and stays on the scalar code.
ltegw_chacha20_blocks:
	li a0, 0
	ret
	.size ltegw_chacha20_blocks, .-ltegw_chacha20_blocks

	.section .text.ltegw_chacha20_xor,"ax",@progbits
	.global ltegw_chacha20_xor
	.type ltegw_chacha20_xor,@function
	.balign 4
// 0 is never the n of a call that did anything: the caller asks for at least one block.
ltegw_chacha20_xor:
	li a0, 0
	ret
	.size ltegw_chacha20_xor, .-ltegw_chacha20_xor

#endif
