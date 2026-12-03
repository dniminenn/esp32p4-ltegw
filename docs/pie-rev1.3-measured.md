# ESP32-P4 revision 1.3 vector unit: measured behaviour

What the vector unit ("PIE", ISA extension `xespv2p1`) does on revision 1.3 silicon, measured with a probe image.
Nothing here is taken from documentation. Every documented instruction form the assembler accepts (517 forms) was
run from several operand values and SAR settings (13,879 cases), and the registers it left were compared with
candidate functions. The table at the end has one row per form: what it writes and reads for all 517, and the
measured function for 114 of them. The rest are the fused load and store variants of those, and the accumulator
(QACC, XACC), complex-multiply, FFT and ReLU families, whose arithmetic has not been worked out here.

The probe image and the scripts that classify its log are not in this repository.

## State

| register | size | notes |
|---|---|---|
| q0-q7 | 128 bits each | lane 0 is the lowest address, as `esp.vld.128.ip` loads it |
| QACC | 512 bits | two 256-bit halves |
| XACC | 40 bits | |
| SAR | 6 bits | `esp.movx.w.sar` keeps the low six bits |
| SAR_BYTES | 4 bits | `esp.movx.w.sar.bytes` keeps the low four bits |
| CFG | | reads 1 |
| FFT bit width | | reads 0 |

A vector instruction takes its scalar operands only from x8-x15 and x24-x31.

## Arithmetic saturates

- `esp.vadd` and `esp.vsub`, signed and unsigned, 8-, 16- and 32-bit lanes: all saturate. There is no wrapping add.
- `esp.vabs.8/16/32` wraps (the most negative value stays).
- `esp.vmin`, `esp.vmax`, `esp.vcmp.eq/lt/gt`: as named; a true compare is all ones in the lane.
- `esp.vsadds`, `esp.vssubs` (8- and 16-bit lanes): saturating add or subtract of the scalar operand.
- `esp.vsat.s/u 8/16/32 qz, qx, ra, rb`: clamps each lane to [min(ra, rb), max(ra, rb)], bounds cut to the lane.
- `esp.vclamp.s16 qz, qx, imm`: clamps each lane to [-2^imm, 2^imm - 1].

## Shifts

- `esp.vsl.32`, `esp.vsr.u32`, `esp.vsr.s32`: every lane by SAR & 31.
- `esp.vsld.N qz, qx, qy` (N = 8, 16, 32): per lane, n = the low log2(N)+1 bits of qy's lane, signed. n >= 0 shifts
  left by n; n < 0 shifts right arithmetically by -n (n = -N leaves the sign in every bit).
- `esp.vsrd.N qz, qx, qy`: n >= 0 shifts right arithmetically; n < 0 shifts left by -n (n = -N gives 0).
- No instruction shifts right logically by a per-lane amount, and none rotates.
- `esp.src.q qz, qx, qy`: qz = the low 128 bits of {qy:qx} >> 8 * SAR_BYTES. With all three the same register it
  rotates the register by SAR_BYTES bytes. `esp.src.q.qup` also copies qy to qx.
- `esp.slci.2q qa, qb, imm` and `esp.srci.2q`: shift the 256 bits {qa:qb} by imm + 1 BYTES, filling with zeros.
  `esp.slcxxp.2q` and `esp.srcxxp.2q qa, qb, ra, rb`: the same by (ra & 15) + 1 bytes.

## Multiplies

- `esp.vmul.s16`, `esp.vmul.u16`: sat((x * y) >> SAR), all six bits of SAR.
- `esp.vmul.s8`, `esp.vmul.u8`: sat((x * y) >> (SAR & 31)).
- `esp.vmul.s32.s16xs16 qa, qb, qx, qy`: the 16-bit lanes of qx times qy, >> SAR, as 32-bit lanes: the low four in
  qa, the high four in qb. `esp.vmul.s16.s8xs8` is the same one size down, with SAR & 31.

## Forms that trap

The vector unit raises exception cause 0x1f (mtval 0) for an encoding or operand combination it rejects:

- any instruction that names the same q register for two results: `esp.vzip.N`, `esp.vunzip.N`, `esp.vzipt.N`,
  `esp.vunzipt.N`, `esp.vext.*`, `esp.slci.2q`, `esp.srci.2q`, `esp.slcxxp.2q`, `esp.srcxxp.2q`,
  `esp.vmul.s32.s16xs16`, and `esp.src.q.qup qx, qx, qx`;
- `esp.fft.cmul.s16.st.xp` with selector 0-4 (selector 7 does not trap), `esp.fft.cmul.s16.ld.xp` with selector 7;
- `esp.abs ra, rb`.

The scalar `xespdsp` mnemonics the assembler also accepts belong to another chip: their encodings are `xespv2p1`
vector instructions here (`esp.lb.xp` is `esp.fft.ams.s16.ld.incp.uaup q5, s11, ...`).

## Memory and caches

- `esp.vld.128.ip` ignores the low four address bits.
- Main memory (0x4ff00000 up) is behind the level-one caches. Code written into it at run time is seen by the
  instruction fetch only after `Cache_WriteBack_Addr(CACHE_MAP_L1_DCACHE, ...)` and
  `Cache_Invalidate_Addr(CACHE_MAP_L1_ICACHE_MASK, ...)`; without them a stale instruction runs.
- With `CONFIG_ESP_SYSTEM_MEMPROT` the data part of main memory is not executable (instruction access fault).
- A heap block with `MALLOC_CAP_INTERNAL` can come from the low-power memory at 0x50108000, which is tens of
  times slower to read.

## Undocumented encodings

The decoder accepts far more words than the assembler knows. Tried: every word one or two bit flips away from a
documented instruction form, in the eight major opcodes the vector unit uses, that the assembler's table does not
have (83,016 words). Each was run from a rewritten stub in main memory, first from small values to see what it
touches, then, if it kept to the vector unit's own registers, from three sets of real values, and compared with
its documented neighbour.

Across the neighbourhoods of the 512 vector instruction forms (the other five documented forms are scalar, in another major opcode):
83,016 words run, of which 19,298 trap (cause 0x1f),
11,064 do exactly what the documented neighbour does, and 52,654 do something else (the log lines of 34 of those
were lost):

| words | what they do |
|---|---|
| 32,399 | writes scalar registers or memory (inserts, extracts, loads, stores) (for example `000001df`) |
| 10,783 | a documented lane function with other operands (saturating add and subtract, min, max, compare, AND, OR, XOR, NOT, absolute value, shifts, clamps, saturating multiply) |
| 2,785 | writes only accumulator, SAR or other state (for example `000000db`) |
| 2,759 | writes q registers, function not matched (for example `02c1855f`) |
| 1,547 | one lane replaced from a scalar register or memory (for example `0080215f`) |
| 1,485 | byte shuffle of q registers (zip, unzip, byte shifts, moves) (for example `0008505f`) |
| 862 | zero (for example `0040045b`) |

Encodings that write a q register and also a scalar register, CFG or memory were first run from the small values
only, which cannot tell a wrapping add from a saturating one. A second pass ran those 29,238 from the three sets
of real values: 4,268 do exactly what the documented neighbour does, 281 trap, and the rest leave something else
in a q register (24,653 logged; the log lines of 36 were lost).

Every q register result either pass recorded (48,647 results from 36,972 encodings) was then compared directly,
for every register and pair of registers and for 8-, 16-, 32- and 64-bit lanes, with: wrapping x + y, x + y + 1
and x - y; a rotate by any fixed amount or by the other register's lanes; a left or logical right shift by any
fixed amount; a logical right shift by the other register's lanes. The results:

| results | what they are |
|---|---|
| 322 | 32-bit lanes shifted left by SAR: `esp.vsl.32` under another encoding |
| 41 | 32-bit lanes shifted right by SAR: `esp.vsr.u32` under another encoding |
| 13,210 | the same value whatever the registers held: a load from memory or a constant |
| 1,307 | zero |
| 201 | a copy of another q register |
| 193 | NOT of a register |
| 33,373 | none of the above |

So among these encodings there is no wrapping add or subtract, no rotate, no logical right shift by a per-lane
amount, and no shift by an amount that does not come from SAR. No encoding writes SAR together with a q
register. 1,032 write SAR_BYTES together with a q register, and in every one the q register is a plain load:
they are `esp.ld.128.usar.ip/xp` under other encodings.

The 33,373 other results were only shown not to be one of the functions above. Of the 32,577 seen on all three
value sets, the classifier names 25,755 as a documented lane function with other operands, a byte shuffle or a
lane insert. The 6,822 it does not name write half a register (next to `esp.cmul.*`), look like the ReLU family
(next to `esp.vrelu.*`, `esp.vprelu.*`), or write two registers (next to the widening multiplies, the FFT
butterfly and the accumulator instructions); those have not been identified one by one. Results that take a scalar register as an operand
depend on the addresses the probe put there, which moved between the two passes.

Not covered: words more than two bit flips from every documented form, other major opcodes, and any behaviour
that depends on CFG, on the accumulators' contents or on a SAR value other than the one tested (3).

## What this means for ChaCha20

`components/ltegw_rs/chacha20_pie.S` spends 87 vector instructions on a double round: 40 on the eight wrapping adds
(five each), 8 on XORs, 28 on rotations, 10 on turning the rows, and one branch. Searches over the measured
instruction set for anything shorter:

| piece | now | result | how it was checked |
|---|---|---|---|
| a + b (wrapping, 32-bit) | 5 | no program of 4; exactly two of 5: the one in use and its mirror image | every program of 4 and of 5, 39 lane operations and 7 constants, on a 4-bit model of the lane; survivors checked at 6, 8 and 16 bits (every input) and 32 bits (sampled) |
| d ^ (a + b), which a 5-instruction add-and-XOR needs | 5 + 1 | no program of 4 | every program of 4, three inputs, same operations |
| rotate left by 12, 8, 7, 16 | 3 + a SAR write (16: 2) | no program of 2, whatever SAR each instruction sees | every program of 2 over 53 operations (8-, 16- and 32-bit lanes, multiplies, per-lane shifts) and 27 constants, 32-bit lanes |
| XOR and rotate | 4 + a SAR write | none found of 3 | stochastic search only: not a proof |
| whole step (add, XOR, rotate) | 10 (8 for 16) | none found of 9 (7) | stochastic search only: not a proof |

The stochastic search (Metropolis over programs, 20 to 45 million programs a second on sixteen threads) finds the
rotation at once, but from nothing it finds neither the known five-instruction add (2.9 billion programs) nor the
known ten-instruction step (3 billion). A miss from it on the longer pieces is weak evidence.

The add searches' operation set: XOR, AND, OR, NOT, saturating add and subtract, minimum, maximum, the compares,
absolute value (each on the 32-bit lane and on its 16-bit halves), and shifts by one bit, half the lane and all
but one bit. Not in it: 8-bit lanes, the multiplies, shifts by other amounts or by a data register, the clamps with
two scalar bounds, and anything that goes through QACC or XACC.

## Every documented form

| instruction | operands as tested | writes | also reads | measured |
|---|---|---|---|---|
| `esp.vcmulas.s16.qacc.h` | `q0,q1` | QACC, UA state | accumulators / UA state, SAR, SAR_BYTES |  |
| `esp.vcmulas.s16.qacc.h.ld.ip` | `q0,a0,16,q1,q2` | QACC, a0 (pointer), q0 | accumulators / UA state |  |
| `esp.vcmulas.s16.qacc.h.ld.xp` | `q0,a0,a1,q1,q2` | QACC, a0 (pointer), q0 | accumulators / UA state, a0-a2 |  |
| `esp.vcmulas.s16.qacc.l` | `q0,q1` | QACC | accumulators / UA state |  |
| `esp.vcmulas.s16.qacc.l.ld.ip` | `q0,a0,16,q1,q2` | QACC, a0 (pointer), q0 | accumulators / UA state |  |
| `esp.vcmulas.s16.qacc.l.ld.xp` | `q0,a0,a1,q1,q2` | QACC, a0 (pointer), q0 | accumulators / UA state, a0-a2 |  |
| `esp.vcmulas.s8.qacc.h` | `q0,q1` | QACC | accumulators / UA state |  |
| `esp.vcmulas.s8.qacc.h.ld.ip` | `q0,a0,16,q1,q2` | QACC, a0 (pointer), q0 | accumulators / UA state |  |
| `esp.vcmulas.s8.qacc.h.ld.xp` | `q0,a0,a1,q1,q2` | QACC, a0 (pointer), q0 | accumulators / UA state, a0-a2 |  |
| `esp.vcmulas.s8.qacc.l` | `q0,q1` | QACC | accumulators / UA state |  |
| `esp.vcmulas.s8.qacc.l.ld.ip` | `q0,a0,16,q1,q2` | QACC, a0 (pointer), q0 | accumulators / UA state |  |
| `esp.vcmulas.s8.qacc.l.ld.xp` | `q0,a0,a1,q1,q2` | QACC, a0 (pointer), q0 | accumulators / UA state, a0-a2 |  |
| `esp.vmulas.s16.qacc` | `q0,q1` | QACC | accumulators / UA state |  |
| `esp.vmulas.s16.qacc.ld.ip` | `q0,a0,16,q1,q2` | QACC, a0 (pointer), q0 | accumulators / UA state |  |
| `esp.vmulas.s16.qacc.ld.xp` | `q0,a0,a1,q1,q2` | QACC, a0 (pointer), q0 | accumulators / UA state, a0-a2 |  |
| `esp.vmulas.s16.qacc.st.ip` | `q0,a0,16,q1,q2` | QACC, memory, a0 (pointer) | accumulators / UA state |  |
| `esp.vmulas.s16.qacc.st.xp` | `q0,a0,a1,q1,q2` | QACC, memory, a0 (pointer) | accumulators / UA state, a0-a2 |  |
| `esp.vmulas.s16.xacc` | `q0,q1` | XACC | accumulators / UA state |  |
| `esp.vmulas.s16.xacc.ld.ip` | `q0,a0,16,q1,q2` | a0 (pointer), q0, XACC | accumulators / UA state |  |
| `esp.vmulas.s16.xacc.ld.xp` | `q0,a0,a1,q1,q2` | a0 (pointer), q0, XACC | accumulators / UA state, a0-a2 |  |
| `esp.vmulas.s16.xacc.st.ip` | `q0,a0,16,q1,q2` | memory, a0 (pointer), XACC | accumulators / UA state |  |
| `esp.vmulas.s16.xacc.st.xp` | `q0,a0,a1,q1,q2` | memory, a0 (pointer), XACC | accumulators / UA state, a0-a2 |  |
| `esp.vmulas.s8.qacc` | `q0,q1` | QACC | accumulators / UA state |  |
| `esp.vmulas.s8.qacc.ld.ip` | `q0,a0,16,q1,q2` | QACC, a0 (pointer), q0 | accumulators / UA state |  |
| `esp.vmulas.s8.qacc.ld.xp` | `q0,a0,a1,q1,q2` | QACC, a0 (pointer), q0 | accumulators / UA state, a0-a2 |  |
| `esp.vmulas.s8.qacc.st.ip` | `q0,a0,16,q1,q2` | QACC, memory, a0 (pointer) | accumulators / UA state |  |
| `esp.vmulas.s8.qacc.st.xp` | `q0,a0,a1,q1,q2` | QACC, memory, a0 (pointer) | accumulators / UA state, a0-a2 |  |
| `esp.vmulas.s8.xacc` | `q0,q1` | XACC | accumulators / UA state |  |
| `esp.vmulas.s8.xacc.ld.ip` | `q0,a0,16,q1,q2` | a0 (pointer), q0, XACC | accumulators / UA state |  |
| `esp.vmulas.s8.xacc.ld.xp` | `q0,a0,a1,q1,q2` | a0 (pointer), q0, XACC | accumulators / UA state, a0-a2 |  |
| `esp.vmulas.s8.xacc.st.ip` | `q0,a0,16,q1,q2` | memory, a0 (pointer), XACC | accumulators / UA state |  |
| `esp.vmulas.s8.xacc.st.xp` | `q0,a0,a1,q1,q2` | memory, a0 (pointer), XACC | accumulators / UA state, a0-a2 |  |
| `esp.vmulas.u16.qacc` | `q0,q1` | QACC | accumulators / UA state |  |
| `esp.vmulas.u16.qacc.ld.ip` | `q0,a0,16,q1,q2` | QACC, a0 (pointer), q0 | accumulators / UA state |  |
| `esp.vmulas.u16.qacc.ld.xp` | `q0,a0,a1,q1,q2` | QACC, a0 (pointer), q0 | accumulators / UA state, a0-a2 |  |
| `esp.vmulas.u16.qacc.st.ip` | `q0,a0,16,q1,q2` | QACC, memory, a0 (pointer) | accumulators / UA state |  |
| `esp.vmulas.u16.qacc.st.xp` | `q0,a0,a1,q1,q2` | QACC, memory, a0 (pointer) | accumulators / UA state, a0-a2 |  |
| `esp.vmulas.u16.xacc` | `q0,q1` | XACC | accumulators / UA state |  |
| `esp.vmulas.u16.xacc.ld.ip` | `q0,a0,16,q1,q2` | a0 (pointer), q0, XACC | accumulators / UA state |  |
| `esp.vmulas.u16.xacc.ld.xp` | `q0,a0,a1,q1,q2` | a0 (pointer), q0, XACC | accumulators / UA state, a0-a2 |  |
| `esp.vmulas.u16.xacc.st.ip` | `q0,a0,16,q1,q2` | memory, a0 (pointer), XACC | accumulators / UA state |  |
| `esp.vmulas.u16.xacc.st.xp` | `q0,a0,a1,q1,q2` | memory, a0 (pointer), XACC | accumulators / UA state, a0-a2 |  |
| `esp.vmulas.u8.qacc` | `q0,q1` | QACC | accumulators / UA state |  |
| `esp.vmulas.u8.qacc.ld.ip` | `q0,a0,16,q1,q2` | QACC, a0 (pointer), q0 | accumulators / UA state |  |
| `esp.vmulas.u8.qacc.ld.xp` | `q0,a0,a1,q1,q2` | QACC, a0 (pointer), q0 | accumulators / UA state, a0-a2 |  |
| `esp.vmulas.u8.qacc.st.ip` | `q0,a0,16,q1,q2` | QACC, memory, a0 (pointer) | accumulators / UA state |  |
| `esp.vmulas.u8.qacc.st.xp` | `q0,a0,a1,q1,q2` | QACC, memory, a0 (pointer) | accumulators / UA state, a0-a2 |  |
| `esp.vmulas.u8.xacc` | `q0,q1` | XACC | accumulators / UA state |  |
| `esp.vmulas.u8.xacc.ld.ip` | `q0,a0,16,q1,q2` | a0 (pointer), q0, XACC | accumulators / UA state |  |
| `esp.vmulas.u8.xacc.ld.xp` | `q0,a0,a1,q1,q2` | a0 (pointer), q0, XACC | accumulators / UA state, a0-a2 |  |
| `esp.vmulas.u8.xacc.st.ip` | `q0,a0,16,q1,q2` | memory, a0 (pointer), XACC | accumulators / UA state |  |
| `esp.vmulas.u8.xacc.st.xp` | `q0,a0,a1,q1,q2` | memory, a0 (pointer), XACC | accumulators / UA state, a0-a2 |  |
| `esp.vmulas.s16.qacc.ldbc.incp` | `q0,a0,q1,q2` | QACC, a0 (pointer), q0 | accumulators / UA state |  |
| `esp.vmulas.s8.qacc.ldbc.incp` | `q0,a0,q1,q2` | QACC, a0 (pointer), q0 | accumulators / UA state |  |
| `esp.vmulas.u16.qacc.ldbc.incp` | `q0,a0,q1,q2` | QACC, a0 (pointer), q0 | accumulators / UA state |  |
| `esp.vmulas.u8.qacc.ldbc.incp` | `q0,a0,q1,q2` | QACC, a0 (pointer), q0 | accumulators / UA state |  |
| `esp.vsmulas.s16.qacc` | `q0,q1,0` | QACC | accumulators / UA state |  |
| `esp.vsmulas.s16.qacc` | `q0,q1,1` | QACC | accumulators / UA state |  |
| `esp.vsmulas.s16.qacc` | `q0,q1,2` | QACC | accumulators / UA state |  |
| `esp.vsmulas.s16.qacc` | `q0,q1,3` | QACC | accumulators / UA state |  |
| `esp.vsmulas.s16.qacc` | `q0,q1,4` | QACC | accumulators / UA state |  |
| `esp.vsmulas.s16.qacc` | `q0,q1,7` | QACC | accumulators / UA state |  |
| `esp.vsmulas.s16.qacc.ld.incp` | `q0,a0,q1,q2,0` | QACC, a0 (pointer), q0 | accumulators / UA state |  |
| `esp.vsmulas.s16.qacc.ld.incp` | `q0,a0,q1,q2,1` | QACC, a0 (pointer), q0 | accumulators / UA state |  |
| `esp.vsmulas.s16.qacc.ld.incp` | `q0,a0,q1,q2,2` | QACC, a0 (pointer), q0 | accumulators / UA state |  |
| `esp.vsmulas.s16.qacc.ld.incp` | `q0,a0,q1,q2,3` | QACC, a0 (pointer), q0 | accumulators / UA state |  |
| `esp.vsmulas.s16.qacc.ld.incp` | `q0,a0,q1,q2,4` | QACC, a0 (pointer), q0 | accumulators / UA state |  |
| `esp.vsmulas.s16.qacc.ld.incp` | `q0,a0,q1,q2,7` | QACC, a0 (pointer), q0 | accumulators / UA state |  |
| `esp.vsmulas.s8.qacc` | `q0,q1,0` | QACC | accumulators / UA state |  |
| `esp.vsmulas.s8.qacc` | `q0,q1,1` | QACC | accumulators / UA state |  |
| `esp.vsmulas.s8.qacc` | `q0,q1,2` | QACC | accumulators / UA state |  |
| `esp.vsmulas.s8.qacc` | `q0,q1,3` | QACC | accumulators / UA state |  |
| `esp.vsmulas.s8.qacc` | `q0,q1,4` | QACC | accumulators / UA state |  |
| `esp.vsmulas.s8.qacc` | `q0,q1,7` | QACC | accumulators / UA state |  |
| `esp.vsmulas.s8.qacc.ld.incp` | `q0,a0,q1,q2,0` | QACC, a0 (pointer), q0 | accumulators / UA state |  |
| `esp.vsmulas.s8.qacc.ld.incp` | `q0,a0,q1,q2,1` | QACC, a0 (pointer), q0 | accumulators / UA state |  |
| `esp.vsmulas.s8.qacc.ld.incp` | `q0,a0,q1,q2,2` | QACC, a0 (pointer), q0 | accumulators / UA state |  |
| `esp.vsmulas.s8.qacc.ld.incp` | `q0,a0,q1,q2,3` | QACC, a0 (pointer), q0 | accumulators / UA state |  |
| `esp.vsmulas.s8.qacc.ld.incp` | `q0,a0,q1,q2,4` | QACC, a0 (pointer), q0 | accumulators / UA state |  |
| `esp.vsmulas.s8.qacc.ld.incp` | `q0,a0,q1,q2,7` | QACC, a0 (pointer), q0 | accumulators / UA state |  |
| `esp.vsmulas.u16.qacc` | `q0,q1,0` | QACC | accumulators / UA state |  |
| `esp.vsmulas.u16.qacc` | `q0,q1,1` | QACC | accumulators / UA state |  |
| `esp.vsmulas.u16.qacc` | `q0,q1,2` | QACC | accumulators / UA state |  |
| `esp.vsmulas.u16.qacc` | `q0,q1,3` | QACC | accumulators / UA state |  |
| `esp.vsmulas.u16.qacc` | `q0,q1,4` | QACC | accumulators / UA state |  |
| `esp.vsmulas.u16.qacc` | `q0,q1,7` | QACC | accumulators / UA state |  |
| `esp.vsmulas.u16.qacc.ld.incp` | `q0,a0,q1,q2,0` | QACC, a0 (pointer), q0 | accumulators / UA state |  |
| `esp.vsmulas.u16.qacc.ld.incp` | `q0,a0,q1,q2,1` | QACC, a0 (pointer), q0 | accumulators / UA state |  |
| `esp.vsmulas.u16.qacc.ld.incp` | `q0,a0,q1,q2,2` | QACC, a0 (pointer), q0 | accumulators / UA state |  |
| `esp.vsmulas.u16.qacc.ld.incp` | `q0,a0,q1,q2,3` | QACC, a0 (pointer), q0 | accumulators / UA state |  |
| `esp.vsmulas.u16.qacc.ld.incp` | `q0,a0,q1,q2,4` | QACC, a0 (pointer), q0 | accumulators / UA state |  |
| `esp.vsmulas.u16.qacc.ld.incp` | `q0,a0,q1,q2,7` | QACC, a0 (pointer), q0 | accumulators / UA state |  |
| `esp.vsmulas.u8.qacc` | `q0,q1,0` | QACC | accumulators / UA state |  |
| `esp.vsmulas.u8.qacc` | `q0,q1,1` | QACC | accumulators / UA state |  |
| `esp.vsmulas.u8.qacc` | `q0,q1,2` | QACC | accumulators / UA state |  |
| `esp.vsmulas.u8.qacc` | `q0,q1,3` | QACC | accumulators / UA state |  |
| `esp.vsmulas.u8.qacc` | `q0,q1,4` | QACC | accumulators / UA state |  |
| `esp.vsmulas.u8.qacc` | `q0,q1,7` | QACC | accumulators / UA state |  |
| `esp.vsmulas.u8.qacc.ld.incp` | `q0,a0,q1,q2,0` | QACC, a0 (pointer), q0 | accumulators / UA state |  |
| `esp.vsmulas.u8.qacc.ld.incp` | `q0,a0,q1,q2,1` | QACC, a0 (pointer), q0 | accumulators / UA state |  |
| `esp.vsmulas.u8.qacc.ld.incp` | `q0,a0,q1,q2,2` | QACC, a0 (pointer), q0 | accumulators / UA state |  |
| `esp.vsmulas.u8.qacc.ld.incp` | `q0,a0,q1,q2,3` | QACC, a0 (pointer), q0 | accumulators / UA state |  |
| `esp.vsmulas.u8.qacc.ld.incp` | `q0,a0,q1,q2,4` | QACC, a0 (pointer), q0 | accumulators / UA state |  |
| `esp.vsmulas.u8.qacc.ld.incp` | `q0,a0,q1,q2,7` | QACC, a0 (pointer), q0 | accumulators / UA state |  |
| `esp.cmul.s16` | `q0,q1,q2,0` | q0 | SAR |  |
| `esp.cmul.s16` | `q0,q1,q2,1` | q0 | SAR |  |
| `esp.cmul.s16` | `q0,q1,q2,2` | q0 | SAR |  |
| `esp.cmul.s16` | `q0,q1,q2,3` | q0 | SAR |  |
| `esp.cmul.s16.ld.incp` | `q0,a0,q1,q2,q3,0` | a0 (pointer), q0, q1 | SAR |  |
| `esp.cmul.s16.ld.incp` | `q0,a0,q1,q2,q3,1` | a0 (pointer), q0, q1 | SAR |  |
| `esp.cmul.s16.ld.incp` | `q0,a0,q1,q2,q3,2` | a0 (pointer), q0, q1 | SAR |  |
| `esp.cmul.s16.ld.incp` | `q0,a0,q1,q2,q3,3` | a0 (pointer), q0, q1 | SAR |  |
| `esp.cmul.s16.st.incp` | `q0,a0,q1,q2,q3,0` | memory, a0 (pointer), q1 | SAR |  |
| `esp.cmul.s16.st.incp` | `q0,a0,q1,q2,q3,1` | memory, a0 (pointer), q1 | SAR |  |
| `esp.cmul.s16.st.incp` | `q0,a0,q1,q2,q3,2` | memory, a0 (pointer), q1 | SAR |  |
| `esp.cmul.s16.st.incp` | `q0,a0,q1,q2,q3,3` | memory, a0 (pointer), q1 | SAR |  |
| `esp.cmul.s8` | `q0,q1,q2,0` | q0 | SAR |  |
| `esp.cmul.s8` | `q0,q1,q2,1` | q0 | SAR |  |
| `esp.cmul.s8` | `q0,q1,q2,2` | q0 | SAR |  |
| `esp.cmul.s8` | `q0,q1,q2,3` | q0 | SAR |  |
| `esp.cmul.s8.ld.incp` | `q0,a0,q1,q2,q3,0` | a0 (pointer), q0, q1 | SAR |  |
| `esp.cmul.s8.ld.incp` | `q0,a0,q1,q2,q3,1` | a0 (pointer), q0, q1 | SAR |  |
| `esp.cmul.s8.ld.incp` | `q0,a0,q1,q2,q3,2` | a0 (pointer), q0, q1 | SAR |  |
| `esp.cmul.s8.ld.incp` | `q0,a0,q1,q2,q3,3` | a0 (pointer), q0, q1 | SAR |  |
| `esp.cmul.s8.st.incp` | `q0,a0,q1,q2,q3,0` | memory, a0 (pointer), q1 | SAR |  |
| `esp.cmul.s8.st.incp` | `q0,a0,q1,q2,q3,1` | memory, a0 (pointer), q1 | SAR |  |
| `esp.cmul.s8.st.incp` | `q0,a0,q1,q2,q3,2` | memory, a0 (pointer), q1 | SAR |  |
| `esp.cmul.s8.st.incp` | `q0,a0,q1,q2,q3,3` | memory, a0 (pointer), q1 | SAR |  |
| `esp.cmul.u16` | `q0,q1,q2,0` | q0 | SAR |  |
| `esp.cmul.u16` | `q0,q1,q2,1` | q0 | SAR |  |
| `esp.cmul.u16` | `q0,q1,q2,2` | q0 | SAR |  |
| `esp.cmul.u16` | `q0,q1,q2,3` | q0 | SAR |  |
| `esp.cmul.u16.ld.incp` | `q0,a0,q1,q2,q3,0` | a0 (pointer), q0, q1 | SAR |  |
| `esp.cmul.u16.ld.incp` | `q0,a0,q1,q2,q3,1` | a0 (pointer), q0, q1 | SAR |  |
| `esp.cmul.u16.ld.incp` | `q0,a0,q1,q2,q3,2` | a0 (pointer), q0, q1 | SAR |  |
| `esp.cmul.u16.ld.incp` | `q0,a0,q1,q2,q3,3` | a0 (pointer), q0, q1 | SAR |  |
| `esp.cmul.u16.st.incp` | `q0,a0,q1,q2,q3,0` | memory, a0 (pointer), q1 | SAR |  |
| `esp.cmul.u16.st.incp` | `q0,a0,q1,q2,q3,1` | memory, a0 (pointer), q1 | SAR |  |
| `esp.cmul.u16.st.incp` | `q0,a0,q1,q2,q3,2` | memory, a0 (pointer), q1 | SAR |  |
| `esp.cmul.u16.st.incp` | `q0,a0,q1,q2,q3,3` | memory, a0 (pointer), q1 | SAR |  |
| `esp.cmul.u8` | `q0,q1,q2,0` | q0 | SAR |  |
| `esp.cmul.u8` | `q0,q1,q2,1` | q0 | SAR |  |
| `esp.cmul.u8` | `q0,q1,q2,2` | q0 | SAR |  |
| `esp.cmul.u8` | `q0,q1,q2,3` | q0 | SAR |  |
| `esp.cmul.u8.ld.incp` | `q0,a0,q1,q2,q3,0` | a0 (pointer), q0, q1 | SAR |  |
| `esp.cmul.u8.ld.incp` | `q0,a0,q1,q2,q3,1` | a0 (pointer), q0, q1 | SAR |  |
| `esp.cmul.u8.ld.incp` | `q0,a0,q1,q2,q3,2` | a0 (pointer), q0, q1 | SAR |  |
| `esp.cmul.u8.ld.incp` | `q0,a0,q1,q2,q3,3` | a0 (pointer), q0, q1 | SAR |  |
| `esp.cmul.u8.st.incp` | `q0,a0,q1,q2,q3,0` | memory, a0 (pointer), q1 | SAR |  |
| `esp.cmul.u8.st.incp` | `q0,a0,q1,q2,q3,1` | memory, a0 (pointer), q1 | SAR |  |
| `esp.cmul.u8.st.incp` | `q0,a0,q1,q2,q3,2` | memory, a0 (pointer), q1 | SAR |  |
| `esp.cmul.u8.st.incp` | `q0,a0,q1,q2,q3,3` | memory, a0 (pointer), q1 | SAR |  |
| `esp.max.s16.a` | `q0,a0` | a0 |  |  |
| `esp.max.s32.a` | `q0,a0` | a0 |  |  |
| `esp.max.s8.a` | `q0,a0` | a0 |  |  |
| `esp.max.u16.a` | `q0,a0` | a0 |  |  |
| `esp.max.u32.a` | `q0,a0` | a0 |  |  |
| `esp.max.u8.a` | `q0,a0` | a0 |  |  |
| `esp.min.s16.a` | `q0,a0` | a0 |  |  |
| `esp.min.s32.a` | `q0,a0` | a0 |  |  |
| `esp.min.s8.a` | `q0,a0` | a0 |  |  |
| `esp.min.u16.a` | `q0,a0` | a0 |  |  |
| `esp.min.u32.a` | `q0,a0` | a0 |  |  |
| `esp.min.u8.a` | `q0,a0` | a0 |  |  |
| `esp.vabs.16` | `q0,q1` | q0 |  | 16-bit lanes: q0 = |x| signed, wrap with x=q1 |
| `esp.vabs.32` | `q0,q1` | q0 |  | 32-bit lanes: q0 = |x| signed, wrap with x=q1 |
| `esp.vabs.8` | `q0,q1` | q0 |  | 8-bit lanes: q0 = |x| signed, wrap with x=q1 |
| `esp.vadd.s16` | `q0,q1,q2` | q0 |  | 16-bit lanes: q0 = x+y sat signed with x=q1, y=q2; saturates; there is no wrapping form |
| `esp.vadd.s16.ld.incp` | `q0,a0,q1,q2,q3` | a0 (pointer), q0, q1 |  |  |
| `esp.vadd.s16.st.incp` | `q0,a0,q1,q2,q3` | memory, a0 (pointer), q1 |  |  |
| `esp.vadd.s32` | `q0,q1,q2` | q0 |  | 32-bit lanes: q0 = x+y sat signed with x=q1, y=q2; saturates; there is no wrapping form |
| `esp.vadd.s32.ld.incp` | `q0,a0,q1,q2,q3` | a0 (pointer), q0, q1 |  |  |
| `esp.vadd.s32.st.incp` | `q0,a0,q1,q2,q3` | memory, a0 (pointer), q1 |  |  |
| `esp.vadd.s8` | `q0,q1,q2` | q0 |  | 8-bit lanes: q0 = x+y sat signed with x=q1, y=q2; saturates; there is no wrapping form |
| `esp.vadd.s8.ld.incp` | `q0,a0,q1,q2,q3` | a0 (pointer), q0, q1 |  |  |
| `esp.vadd.s8.st.incp` | `q0,a0,q1,q2,q3` | memory, a0 (pointer), q1 |  |  |
| `esp.vadd.u16` | `q0,q1,q2` | q0 |  | 16-bit lanes: q0 = x+y sat unsigned with x=q1, y=q2; saturates; there is no wrapping form |
| `esp.vadd.u16.ld.incp` | `q0,a0,q1,q2,q3` | a0 (pointer), q0, q1 |  |  |
| `esp.vadd.u16.st.incp` | `q0,a0,q1,q2,q3` | memory, a0 (pointer), q1 |  |  |
| `esp.vadd.u32` | `q0,q1,q2` | q0 |  | 32-bit lanes: q0 = x+y sat unsigned with x=q1, y=q2; saturates; there is no wrapping form |
| `esp.vadd.u32.ld.incp` | `q0,a0,q1,q2,q3` | a0 (pointer), q0, q1 |  |  |
| `esp.vadd.u32.st.incp` | `q0,a0,q1,q2,q3` | memory, a0 (pointer), q1 |  |  |
| `esp.vadd.u8` | `q0,q1,q2` | q0 |  | 8-bit lanes: q0 = x+y sat unsigned with x=q1, y=q2; saturates; there is no wrapping form |
| `esp.vadd.u8.ld.incp` | `q0,a0,q1,q2,q3` | a0 (pointer), q0, q1 |  |  |
| `esp.vadd.u8.st.incp` | `q0,a0,q1,q2,q3` | memory, a0 (pointer), q1 |  |  |
| `esp.vclamp.s16` | `q0,q1,0` | q0 |  | 16-bit lanes: q0 = x>>y arithmetic, sign from w with x=q1, y=q1; clamps each lane to [-2^imm, 2^imm - 1] |
| `esp.vclamp.s16` | `q0,q1,1` | q0 |  | clamps each lane to [-2^imm, 2^imm - 1] |
| `esp.vclamp.s16` | `q0,q1,2` | q0 |  | clamps each lane to [-2^imm, 2^imm - 1] |
| `esp.vclamp.s16` | `q0,q1,3` | q0 |  | clamps each lane to [-2^imm, 2^imm - 1] |
| `esp.vclamp.s16` | `q0,q1,4` | q0 |  | clamps each lane to [-2^imm, 2^imm - 1] |
| `esp.vclamp.s16` | `q0,q1,7` | q0 |  | clamps each lane to [-2^imm, 2^imm - 1] |
| `esp.vmax.s16` | `q0,q1,q2` | q0 |  | 16-bit lanes: q0 = max signed with x=q1, y=q2 |
| `esp.vmax.s16.ld.incp` | `q0,a0,q1,q2,q3` | a0 (pointer), q0, q1 |  |  |
| `esp.vmax.s16.st.incp` | `q0,a0,q1,q2,q3` | memory, a0 (pointer), q1 |  |  |
| `esp.vmax.s32` | `q0,q1,q2` | q0 |  | 32-bit lanes: q0 = max signed with x=q1, y=q2 |
| `esp.vmax.s32.ld.incp` | `q0,a0,q1,q2,q3` | a0 (pointer), q0, q1 |  |  |
| `esp.vmax.s32.st.incp` | `q0,a0,q1,q2,q3` | memory, a0 (pointer), q1 |  |  |
| `esp.vmax.s8` | `q0,q1,q2` | q0 |  | 8-bit lanes: q0 = max signed with x=q1, y=q2 |
| `esp.vmax.s8.ld.incp` | `q0,a0,q1,q2,q3` | a0 (pointer), q0, q1 |  |  |
| `esp.vmax.s8.st.incp` | `q0,a0,q1,q2,q3` | memory, a0 (pointer), q1 |  |  |
| `esp.vmax.u16` | `q0,q1,q2` | q0 |  | 16-bit lanes: q0 = max unsigned with x=q1, y=q2 |
| `esp.vmax.u16.ld.incp` | `q0,a0,q1,q2,q3` | a0 (pointer), q0, q1 |  |  |
| `esp.vmax.u16.st.incp` | `q0,a0,q1,q2,q3` | memory, a0 (pointer), q1 |  |  |
| `esp.vmax.u32` | `q0,q1,q2` | q0 |  | 32-bit lanes: q0 = max unsigned with x=q1, y=q2 |
| `esp.vmax.u32.ld.incp` | `q0,a0,q1,q2,q3` | a0 (pointer), q0, q1 |  |  |
| `esp.vmax.u32.st.incp` | `q0,a0,q1,q2,q3` | memory, a0 (pointer), q1 |  |  |
| `esp.vmax.u8` | `q0,q1,q2` | q0 |  | 8-bit lanes: q0 = max unsigned with x=q1, y=q2 |
| `esp.vmax.u8.ld.incp` | `q0,a0,q1,q2,q3` | a0 (pointer), q0, q1 |  |  |
| `esp.vmax.u8.st.incp` | `q0,a0,q1,q2,q3` | memory, a0 (pointer), q1 |  |  |
| `esp.vmin.s16` | `q0,q1,q2` | q0 |  | 16-bit lanes: q0 = min signed with x=q1, y=q2 |
| `esp.vmin.s16.ld.incp` | `q0,a0,q1,q2,q3` | a0 (pointer), q0, q1 |  |  |
| `esp.vmin.s16.st.incp` | `q0,a0,q1,q2,q3` | memory, a0 (pointer), q1 |  |  |
| `esp.vmin.s32` | `q0,q1,q2` | q0 |  | 32-bit lanes: q0 = min signed with x=q1, y=q2 |
| `esp.vmin.s32.ld.incp` | `q0,a0,q1,q2,q3` | a0 (pointer), q0, q1 |  |  |
| `esp.vmin.s32.st.incp` | `q0,a0,q1,q2,q3` | memory, a0 (pointer), q1 |  |  |
| `esp.vmin.s8` | `q0,q1,q2` | q0 |  | 8-bit lanes: q0 = min signed with x=q1, y=q2 |
| `esp.vmin.s8.ld.incp` | `q0,a0,q1,q2,q3` | a0 (pointer), q0, q1 |  |  |
| `esp.vmin.s8.st.incp` | `q0,a0,q1,q2,q3` | memory, a0 (pointer), q1 |  |  |
| `esp.vmin.u16` | `q0,q1,q2` | q0 |  | 16-bit lanes: q0 = min unsigned with x=q1, y=q2 |
| `esp.vmin.u16.ld.incp` | `q0,a0,q1,q2,q3` | a0 (pointer), q0, q1 |  |  |
| `esp.vmin.u16.st.incp` | `q0,a0,q1,q2,q3` | memory, a0 (pointer), q1 |  |  |
| `esp.vmin.u32` | `q0,q1,q2` | q0 |  | 32-bit lanes: q0 = min unsigned with x=q1, y=q2 |
| `esp.vmin.u32.ld.incp` | `q0,a0,q1,q2,q3` | a0 (pointer), q0, q1 |  |  |
| `esp.vmin.u32.st.incp` | `q0,a0,q1,q2,q3` | memory, a0 (pointer), q1 |  |  |
| `esp.vmin.u8` | `q0,q1,q2` | q0 |  | 8-bit lanes: q0 = min unsigned with x=q1, y=q2 |
| `esp.vmin.u8.ld.incp` | `q0,a0,q1,q2,q3` | a0 (pointer), q0, q1 |  |  |
| `esp.vmin.u8.st.incp` | `q0,a0,q1,q2,q3` | memory, a0 (pointer), q1 |  |  |
| `esp.vmul.s16` | `q0,q1,q2` | q0 | SAR | 16-bit lanes: q0 = (x*y signed)>>sar, sat with x=q1, y=q2; sat((x*y) >> SAR), all six bits of SAR |
| `esp.vmul.s16.ld.incp` | `q0,a0,q1,q2,q3` | a0 (pointer), q0, q1 | SAR |  |
| `esp.vmul.s16.s8xs8` | `q0,q1,q2,q3` | q0, q1 | SAR | 8-bit lanes of q2 times q3, >> (SAR & 31), as 16-bit lanes: the low eight in q0, the high eight in q1 |
| `esp.vmul.s16.st.incp` | `q0,a0,q1,q2,q3` | memory, a0 (pointer), q1 | SAR |  |
| `esp.vmul.s32.s16xs16` | `q0,q1,q2,q3` | q0, q1 | SAR | 16-bit lanes of q2 times q3, >> SAR (six bits), as 32-bit lanes: the low four in q0, the high four in q1 |
| `esp.vmul.s8` | `q0,q1,q2` | q0 | SAR | sat((x*y) >> (SAR & 31)) |
| `esp.vmul.s8.ld.incp` | `q0,a0,q1,q2,q3` | a0 (pointer), q0, q1 | SAR |  |
| `esp.vmul.s8.st.incp` | `q0,a0,q1,q2,q3` | memory, a0 (pointer), q1 | SAR |  |
| `esp.vmul.u16` | `q0,q1,q2` | q0 | SAR | 16-bit lanes: q0 = (x*y unsigned)>>sar, sat with x=q1, y=q2; sat((x*y) >> SAR), all six bits of SAR |
| `esp.vmul.u16.ld.incp` | `q0,a0,q1,q2,q3` | a0 (pointer), q0, q1 | SAR |  |
| `esp.vmul.u16.st.incp` | `q0,a0,q1,q2,q3` | memory, a0 (pointer), q1 | SAR |  |
| `esp.vmul.u8` | `q0,q1,q2` | q0 | SAR | sat((x*y) >> (SAR & 31)) |
| `esp.vmul.u8.ld.incp` | `q0,a0,q1,q2,q3` | a0 (pointer), q0, q1 | SAR |  |
| `esp.vmul.u8.st.incp` | `q0,a0,q1,q2,q3` | memory, a0 (pointer), q1 | SAR |  |
| `esp.vprelu.s16` | `q0,q1,q2,a0` | q0 | a0-a2 |  |
| `esp.vprelu.s8` | `q0,q1,q2,a0` | q0 | a0-a2 |  |
| `esp.vrelu.s16` | `q0,a0,a1` | q0 | a0-a2 |  |
| `esp.vrelu.s8` | `q0,a0,a1` | q0 | a0-a2 |  |
| `esp.vsadds.s16` | `q0,q1,a0` | q0 | a0-a2 | 16-bit lanes: q0 = x+a0 sat signed with x=q1 |
| `esp.vsadds.s8` | `q0,q1,a0` | q0 | a0-a2 | 8-bit lanes: q0 = x+a0 sat signed with x=q1 |
| `esp.vsadds.u16` | `q0,q1,a0` | q0 | a0-a2 | 16-bit lanes: q0 = x+a0 sat unsigned with x=q1 |
| `esp.vsadds.u8` | `q0,q1,a0` | q0 | a0-a2 | 8-bit lanes: q0 = x+a0 sat unsigned with x=q1 |
| `esp.vsat.s16` | `q0,q1,a0,a1` | q0 | a0-a2 | 16-bit lanes: q0 = clamp signed to [a0,a1] with x=q1; clamps each lane to [min(a0,a1), max(a0,a1)], bounds cut to the lane width |
| `esp.vsat.s32` | `q0,q1,a0,a1` | q0 | a0-a2 | 32-bit lanes: q0 = clamp signed to [a0,a1] with x=q1; clamps each lane to [min(a0,a1), max(a0,a1)], bounds cut to the lane width |
| `esp.vsat.s8` | `q0,q1,a0,a1` | q0 | a0-a2 | 8-bit lanes: q0 = clamp signed to [a0,a1] with x=q1; clamps each lane to [min(a0,a1), max(a0,a1)], bounds cut to the lane width |
| `esp.vsat.u16` | `q0,q1,a0,a1` | q0 | a0-a2 | 16-bit lanes: q0 = clamp unsigned to [a0,a1] with x=q1; clamps each lane to [min(a0,a1), max(a0,a1)], bounds cut to the lane width |
| `esp.vsat.u32` | `q0,q1,a0,a1` | q0 | a0-a2 | 32-bit lanes: q0 = clamp unsigned to [a0,a1] with x=q1; clamps each lane to [min(a0,a1), max(a0,a1)], bounds cut to the lane width |
| `esp.vsat.u8` | `q0,q1,a0,a1` | q0 | a0-a2 | 8-bit lanes: q0 = clamp unsigned to [a0,a1] with x=q1; clamps each lane to [min(a0,a1), max(a0,a1)], bounds cut to the lane width |
| `esp.vssubs.s16` | `q0,q1,a0` | q0 | a0-a2 | 16-bit lanes: q0 = x-a0 sat signed with x=q1 |
| `esp.vssubs.s8` | `q0,q1,a0` | q0 | a0-a2 | 8-bit lanes: q0 = x-a0 sat signed with x=q1 |
| `esp.vssubs.u16` | `q0,q1,a0` | q0 | a0-a2 | 16-bit lanes: q0 = x-a0 sat unsigned with x=q1 |
| `esp.vssubs.u8` | `q0,q1,a0` | q0 | a0-a2 | 8-bit lanes: q0 = x-a0 sat unsigned with x=q1 |
| `esp.vsub.s16` | `q0,q1,q2` | q0 |  | 16-bit lanes: q0 = x-y sat signed with x=q1, y=q2; saturates; there is no wrapping form |
| `esp.vsub.s16.ld.incp` | `q0,a0,q1,q2,q3` | a0 (pointer), q0, q1 |  |  |
| `esp.vsub.s16.st.incp` | `q0,a0,q1,q2,q3` | memory, a0 (pointer), q1 |  |  |
| `esp.vsub.s32` | `q0,q1,q2` | q0 |  | 32-bit lanes: q0 = x-y sat signed with x=q1, y=q2; saturates; there is no wrapping form |
| `esp.vsub.s32.ld.incp` | `q0,a0,q1,q2,q3` | a0 (pointer), q0, q1 |  |  |
| `esp.vsub.s32.st.incp` | `q0,a0,q1,q2,q3` | memory, a0 (pointer), q1 |  |  |
| `esp.vsub.s8` | `q0,q1,q2` | q0 |  | 8-bit lanes: q0 = x-y sat signed with x=q1, y=q2; saturates; there is no wrapping form |
| `esp.vsub.s8.ld.incp` | `q0,a0,q1,q2,q3` | a0 (pointer), q0, q1 |  |  |
| `esp.vsub.s8.st.incp` | `q0,a0,q1,q2,q3` | memory, a0 (pointer), q1 |  |  |
| `esp.vsub.u16` | `q0,q1,q2` | q0 |  | 16-bit lanes: q0 = x-y sat unsigned with x=q1, y=q2; saturates; there is no wrapping form |
| `esp.vsub.u16.ld.incp` | `q0,a0,q1,q2,q3` | a0 (pointer), q0, q1 |  |  |
| `esp.vsub.u16.st.incp` | `q0,a0,q1,q2,q3` | memory, a0 (pointer), q1 |  |  |
| `esp.vsub.u32` | `q0,q1,q2` | q0 |  | 32-bit lanes: q0 = x-y sat unsigned with x=q1, y=q2; saturates; there is no wrapping form |
| `esp.vsub.u32.ld.incp` | `q0,a0,q1,q2,q3` | a0 (pointer), q0, q1 |  |  |
| `esp.vsub.u32.st.incp` | `q0,a0,q1,q2,q3` | memory, a0 (pointer), q1 |  |  |
| `esp.vsub.u8` | `q0,q1,q2` | q0 |  | 8-bit lanes: q0 = x-y sat unsigned with x=q1, y=q2; saturates; there is no wrapping form |
| `esp.vsub.u8.ld.incp` | `q0,a0,q1,q2,q3` | a0 (pointer), q0, q1 |  |  |
| `esp.vsub.u8.st.incp` | `q0,a0,q1,q2,q3` | memory, a0 (pointer), q1 |  |  |
| `esp.addx2` | `a0,a1,a2` | a0 | a0-a2 |  |
| `esp.addx4` | `a0,a1,a2` | a0 | a0-a2 |  |
| `esp.sat` | `a0,a1,a2` | a0 | a0-a2 |  |
| `esp.subx2` | `a0,a1,a2` | a0 | a0-a2 |  |
| `esp.subx4` | `a0,a1,a2` | a0 | a0-a2 |  |
| `esp.andq` | `q0,q1,q2` | q0 |  | 8-bit lanes: q0 = x&y with x=q1, y=q2 |
| `esp.notq` | `q0,q1` | q0 |  | 8-bit lanes: q0 = ~x with x=q1 |
| `esp.orq` | `q0,q1,q2` | q0 |  | 8-bit lanes: q0 = x|y with x=q1, y=q2 |
| `esp.xorq` | `q0,q1,q2` | q0 |  | 8-bit lanes: q0 = x^y with x=q1, y=q2 |
| `esp.vcmp.eq.s16` | `q0,q1,q2` | q0 |  | 16-bit lanes: q0 = x==y ? ones : 0 with x=q1, y=q2 |
| `esp.vcmp.eq.s32` | `q0,q1,q2` | q0 |  | 8-bit lanes: q0 = x-y wrap with x=q0, y=q0 |
| `esp.vcmp.eq.s8` | `q0,q1,q2` | q0 |  | 8-bit lanes: q0 = x==y ? ones : 0 with x=q1, y=q2 |
| `esp.vcmp.eq.u16` | `q0,q1,q2` | q0 |  | 16-bit lanes: q0 = x==y ? ones : 0 with x=q1, y=q2 |
| `esp.vcmp.eq.u32` | `q0,q1,q2` | q0 |  | 8-bit lanes: q0 = x-y wrap with x=q0, y=q0 |
| `esp.vcmp.eq.u8` | `q0,q1,q2` | q0 |  | 8-bit lanes: q0 = x==y ? ones : 0 with x=q1, y=q2 |
| `esp.vcmp.gt.s16` | `q0,q1,q2` | q0 |  | 16-bit lanes: q0 = x<y signed ? ones : 0 with x=q2, y=q1 |
| `esp.vcmp.gt.s32` | `q0,q1,q2` | q0 |  | 32-bit lanes: q0 = x<y signed ? ones : 0 with x=q2, y=q1 |
| `esp.vcmp.gt.s8` | `q0,q1,q2` | q0 |  | 8-bit lanes: q0 = x<y signed ? ones : 0 with x=q2, y=q1 |
| `esp.vcmp.gt.u16` | `q0,q1,q2` | q0 |  | 16-bit lanes: q0 = x<y unsigned ? ones : 0 with x=q2, y=q1 |
| `esp.vcmp.gt.u32` | `q0,q1,q2` | q0 |  | 32-bit lanes: q0 = x<y unsigned ? ones : 0 with x=q2, y=q1 |
| `esp.vcmp.gt.u8` | `q0,q1,q2` | q0 |  | 8-bit lanes: q0 = x<y unsigned ? ones : 0 with x=q2, y=q1 |
| `esp.vcmp.lt.s16` | `q0,q1,q2` | q0 |  | 16-bit lanes: q0 = x<y signed ? ones : 0 with x=q1, y=q2 |
| `esp.vcmp.lt.s32` | `q0,q1,q2` | q0 |  | 32-bit lanes: q0 = x<y signed ? ones : 0 with x=q1, y=q2 |
| `esp.vcmp.lt.s8` | `q0,q1,q2` | q0 |  | 8-bit lanes: q0 = x<y signed ? ones : 0 with x=q1, y=q2 |
| `esp.vcmp.lt.u16` | `q0,q1,q2` | q0 |  | 16-bit lanes: q0 = x<y unsigned ? ones : 0 with x=q1, y=q2 |
| `esp.vcmp.lt.u32` | `q0,q1,q2` | q0 |  | 32-bit lanes: q0 = x<y unsigned ? ones : 0 with x=q1, y=q2 |
| `esp.vcmp.lt.u8` | `q0,q1,q2` | q0 |  | 8-bit lanes: q0 = x<y unsigned ? ones : 0 with x=q1, y=q2 |
| `esp.mov.s16.qacc` | `q0` | QACC |  |  |
| `esp.mov.s8.qacc` | `q0` | QACC |  |  |
| `esp.mov.u16.qacc` | `q0` | QACC |  |  |
| `esp.mov.u8.qacc` | `q0` | QACC |  |  |
| `esp.movi.16.a` | `q0,a0,0` | a0 |  |  |
| `esp.movi.16.a` | `q0,a0,1` | a0 |  |  |
| `esp.movi.16.a` | `q0,a0,2` | a0 |  |  |
| `esp.movi.16.a` | `q0,a0,3` | a0 |  |  |
| `esp.movi.16.a` | `q0,a0,4` | a0 |  |  |
| `esp.movi.16.a` | `q0,a0,7` | a0 |  |  |
| `esp.movi.16.q` | `q0,a0,0` | q0 | a0-a2 |  |
| `esp.movi.16.q` | `q0,a0,1` | q0 | a0-a2 |  |
| `esp.movi.16.q` | `q0,a0,2` | q0 | a0-a2 |  |
| `esp.movi.16.q` | `q0,a0,3` | q0 | a0-a2 |  |
| `esp.movi.16.q` | `q0,a0,4` | q0 | a0-a2 |  |
| `esp.movi.16.q` | `q0,a0,7` | q0 | a0-a2 |  |
| `esp.movi.32.a` | `q0,a0,0` | a0 |  |  |
| `esp.movi.32.a` | `q0,a0,1` | a0 |  |  |
| `esp.movi.32.a` | `q0,a0,2` | a0 |  |  |
| `esp.movi.32.a` | `q0,a0,3` | a0 |  |  |
| `esp.movi.32.q` | `q0,a0,0` | q0 | a0-a2 |  |
| `esp.movi.32.q` | `q0,a0,1` | q0 | a0-a2 |  |
| `esp.movi.32.q` | `q0,a0,2` | q0 | a0-a2 |  |
| `esp.movi.32.q` | `q0,a0,3` | q0 | a0-a2 |  |
| `esp.movi.8.a` | `q0,a0,0` | a0 |  |  |
| `esp.movi.8.a` | `q0,a0,1` | a0 |  |  |
| `esp.movi.8.a` | `q0,a0,2` | a0 |  |  |
| `esp.movi.8.a` | `q0,a0,3` | a0 |  |  |
| `esp.movi.8.a` | `q0,a0,4` | a0 |  |  |
| `esp.movi.8.a` | `q0,a0,7` | a0 |  |  |
| `esp.movi.8.q` | `q0,a0,0` | q0 | a0-a2 |  |
| `esp.movi.8.q` | `q0,a0,1` | q0 | a0-a2 |  |
| `esp.movi.8.q` | `q0,a0,2` | q0 | a0-a2 |  |
| `esp.movi.8.q` | `q0,a0,3` | q0 | a0-a2 |  |
| `esp.movi.8.q` | `q0,a0,4` | q0 | a0-a2 |  |
| `esp.movi.8.q` | `q0,a0,7` | q0 | a0-a2 |  |
| `esp.movx.r.cfg` | `a0` | a0 |  |  |
| `esp.movx.r.fft.bit.width` | `a0` | a0 | a0-a2 |  |
| `esp.movx.r.perf` | `a0,a1` | a0 | a0-a2 |  |
| `esp.movx.r.sar` | `a0` | a0 | SAR |  |
| `esp.movx.r.sar.bytes` | `a0` | a0 | SAR_BYTES |  |
| `esp.movx.r.xacc.h` | `a0` | a0 | accumulators / UA state |  |
| `esp.movx.r.xacc.l` | `a0` | a0 | accumulators / UA state |  |
| `esp.movx.w.sar` | `a0` | SAR | a0-a2 | SAR keeps six bits |
| `esp.movx.w.sar.bytes` | `a0` | SAR_BYTES | a0-a2 | SAR_BYTES keeps four bits |
| `esp.movx.w.xacc.h` | `a0` | XACC | a0-a2 |  |
| `esp.movx.w.xacc.l` | `a0` | XACC | a0-a2 |  |
| `esp.vext.s16` | `q0,q1,q2` | q0, q1 |  |  |
| `esp.vext.s8` | `q0,q1,q2` | q0, q1 |  |  |
| `esp.vext.u16` | `q0,q1,q2` | q0, q1 |  |  |
| `esp.vext.u8` | `q0,q1,q2` | q0, q1 |  |  |
| `esp.vunzip.16` | `q0,q1` | q0, q1 |  |  |
| `esp.vunzip.32` | `q0,q1` | q0, q1 |  |  |
| `esp.vunzip.8` | `q0,q1` | q0, q1 |  |  |
| `esp.vunzipt.16` | `q0,q1,q2` | q0, q1, q2 |  |  |
| `esp.vunzipt.8` | `q0,q1,q2` | q0, q1, q2 |  |  |
| `esp.vzip.16` | `q0,q1` | q0, q1 |  |  |
| `esp.vzip.32` | `q0,q1` | q0, q1 |  |  |
| `esp.vzip.8` | `q0,q1` | q0, q1 |  |  |
| `esp.vzipt.16` | `q0,q1,q2` | q0, q1, q2 |  |  |
| `esp.vzipt.8` | `q0,q1,q2` | q0, q1, q2 |  |  |
| `esp.zero.q` | `q0` | q0 |  |  |
| `esp.zero.qacc` | `` | QACC | accumulators / UA state |  |
| `esp.zero.xacc` | `` | XACC | accumulators / UA state |  |
| `esp.fft.ams.s16.ld.incp` | `q0,a0,q1,q2,q3,q4,q5,0` | a0 (pointer), q0, q1, q2 | SAR |  |
| `esp.fft.ams.s16.ld.incp` | `q0,a0,q1,q2,q3,q4,q5,1` | a0 (pointer), q0, q1, q2 | SAR |  |
| `esp.fft.ams.s16.ld.incp.uaup` | `q0,a0,q1,q2,q3,q4,q5,0` | a0 (pointer), q0, q1, q2, UA state | accumulators / UA state, SAR, SAR_BYTES |  |
| `esp.fft.ams.s16.ld.incp.uaup` | `q0,a0,q1,q2,q3,q4,q5,1` | a0 (pointer), q0, q1, q2, UA state | accumulators / UA state, SAR, SAR_BYTES |  |
| `esp.fft.ams.s16.ld.r32.decp` | `q0,a0,q1,q2,q3,q4,q5,0` | a0 (pointer), q0, q1, q2 | SAR |  |
| `esp.fft.ams.s16.ld.r32.decp` | `q0,a0,q1,q2,q3,q4,q5,1` | a0 (pointer), q0, q1, q2 | SAR |  |
| `esp.fft.ams.s16.st.incp` | `q0,q1,a0,a1,q2,q3,q4,0` | a0, memory, a1 (pointer), q1 | SAR |  |
| `esp.fft.ams.s16.st.incp` | `q0,q1,a0,a1,q2,q3,q4,1` | a0, memory, a1 (pointer), q1 | SAR |  |
| `esp.fft.bitrev` | `q0,a0` | q0 |  |  |
| `esp.fft.cmul.s16.ld.xp` | `q0,a0,a1,q1,q2,q3,0` | a0 (pointer), q0, q1 | a0-a2, SAR |  |
| `esp.fft.cmul.s16.ld.xp` | `q0,a0,a1,q1,q2,q3,1` | a0 (pointer), q0, q1 | a0-a2, SAR |  |
| `esp.fft.cmul.s16.ld.xp` | `q0,a0,a1,q1,q2,q3,2` | a0 (pointer), q0, q1 | a0-a2, SAR |  |
| `esp.fft.cmul.s16.ld.xp` | `q0,a0,a1,q1,q2,q3,3` | a0 (pointer), q0, q1 | a0-a2, SAR |  |
| `esp.fft.cmul.s16.ld.xp` | `q0,a0,a1,q1,q2,q3,4` | a0 (pointer), q0, q1 | a0-a2, SAR |  |
| `esp.fft.cmul.s16.ld.xp` | `q0,a0,a1,q1,q2,q3,7` | nothing |  | **traps, cause 0x1f** (28 of 28 cases) |
| `esp.fft.cmul.s16.st.xp` | `q0,q1,q2,a0,a1,0,0,0` | nothing |  | **traps, cause 0x1f** (28 of 28 cases) |
| `esp.fft.cmul.s16.st.xp` | `q0,q1,q2,a0,a1,1,0,0` | nothing |  | **traps, cause 0x1f** (28 of 28 cases) |
| `esp.fft.cmul.s16.st.xp` | `q0,q1,q2,a0,a1,2,0,0` | nothing |  | **traps, cause 0x1f** (28 of 28 cases) |
| `esp.fft.cmul.s16.st.xp` | `q0,q1,q2,a0,a1,3,0,0` | nothing |  | **traps, cause 0x1f** (28 of 28 cases) |
| `esp.fft.cmul.s16.st.xp` | `q0,q1,q2,a0,a1,4,0,0` | nothing |  | **traps, cause 0x1f** (28 of 28 cases) |
| `esp.fft.cmul.s16.st.xp` | `q0,q1,q2,a0,a1,7,0,0` | memory, a0 (pointer) | a0-a2, SAR |  |
| `esp.fft.cmul.s16.st.xp` | `q0,q1,q2,a0,a1,0,1,0` | nothing |  | **traps, cause 0x1f** (28 of 28 cases) |
| `esp.fft.cmul.s16.st.xp` | `q0,q1,q2,a0,a1,0,2,0` | nothing |  | **traps, cause 0x1f** (28 of 28 cases) |
| `esp.fft.cmul.s16.st.xp` | `q0,q1,q2,a0,a1,0,3,0` | nothing |  | **traps, cause 0x1f** (28 of 28 cases) |
| `esp.fft.cmul.s16.st.xp` | `q0,q1,q2,a0,a1,0,0,1` | nothing |  | **traps, cause 0x1f** (28 of 28 cases) |
| `esp.fft.cmul.s16.st.xp` | `q0,q1,q2,a0,a1,0,0,2` | nothing |  | **traps, cause 0x1f** (28 of 28 cases) |
| `esp.fft.cmul.s16.st.xp` | `q0,q1,q2,a0,a1,0,0,3` | nothing |  | **traps, cause 0x1f** (28 of 28 cases) |
| `esp.fft.r2bf.s16` | `q0,q1,q2,q3,0` | q0, q1 |  |  |
| `esp.fft.r2bf.s16` | `q0,q1,q2,q3,1` | q0, q1 |  |  |
| `esp.fft.r2bf.s16.st.incp` | `q0,q1,q2,a0,0` | memory, a0 (pointer), q0 |  |  |
| `esp.fft.r2bf.s16.st.incp` | `q0,q1,q2,a0,1` | memory, a0 (pointer), q0 |  |  |
| `esp.fft.r2bf.s16.st.incp` | `q0,q1,q2,a0,2` | memory, a0 (pointer), q0 |  |  |
| `esp.fft.r2bf.s16.st.incp` | `q0,q1,q2,a0,3` | memory, a0 (pointer), q0 |  |  |
| `esp.fft.vst.r32.decp` | `q0,a0,0` | memory, a0 (pointer) |  |  |
| `esp.fft.vst.r32.decp` | `q0,a0,1` | memory, a0 (pointer) |  |  |
| `esp.ld.128.usar.ip` | `q0,a0,16` | SAR_BYTES, a0 (pointer), q0 | SAR_BYTES |  |
| `esp.ld.128.usar.xp` | `q0,a0,a1` | SAR_BYTES, a0 (pointer), q0 | a0-a2, SAR_BYTES |  |
| `esp.ld.xacc.ip` | `a0,16` | a0 (pointer), XACC |  |  |
| `esp.ldqa.s16.128.ip` | `a0,16` | QACC, a0 (pointer) |  |  |
| `esp.ldqa.s16.128.xp` | `a0,a1` | QACC, a0 (pointer) | a0-a2 |  |
| `esp.ldqa.s8.128.ip` | `a0,16` | QACC, a0 (pointer) |  |  |
| `esp.ldqa.s8.128.xp` | `a0,a1` | QACC, a0 (pointer) | a0-a2 |  |
| `esp.ldqa.u16.128.ip` | `a0,16` | QACC, a0 (pointer) |  |  |
| `esp.ldqa.u16.128.xp` | `a0,a1` | QACC, a0 (pointer) | a0-a2 |  |
| `esp.ldqa.u8.128.ip` | `a0,16` | QACC, a0 (pointer) |  |  |
| `esp.ldqa.u8.128.xp` | `a0,a1` | QACC, a0 (pointer) | a0-a2 |  |
| `esp.vldbc.16.ip` | `q0,a0,16` | a0 (pointer), q0 |  |  |
| `esp.vldbc.16.xp` | `q0,a0,a1` | a0 (pointer), q0 | a0-a2 |  |
| `esp.vldbc.32.ip` | `q0,a0,16` | a0 (pointer), q0 |  |  |
| `esp.vldbc.32.xp` | `q0,a0,a1` | a0 (pointer), q0 | a0-a2 |  |
| `esp.vldbc.8.ip` | `q0,a0,16` | a0 (pointer), q0 |  |  |
| `esp.vldbc.8.xp` | `q0,a0,a1` | a0 (pointer), q0 | a0-a2 |  |
| `esp.vldext.s16.ip` | `q0,q1,a0,16` | a0 (pointer), q0, q1 |  |  |
| `esp.vldext.s16.xp` | `q0,q1,a0,a1` | a0 (pointer), q0, q1 | a0-a2 |  |
| `esp.vldext.s8.ip` | `q0,q1,a0,16` | a0 (pointer), q0, q1 |  |  |
| `esp.vldext.s8.xp` | `q0,q1,a0,a1` | a0 (pointer), q0, q1 | a0-a2 |  |
| `esp.vldext.u16.ip` | `q0,q1,a0,16` | a0 (pointer), q0, q1 |  |  |
| `esp.vldext.u16.xp` | `q0,q1,a0,a1` | a0 (pointer), q0, q1 | a0-a2 |  |
| `esp.vldext.u8.ip` | `q0,q1,a0,16` | a0 (pointer), q0, q1 |  |  |
| `esp.vldext.u8.xp` | `q0,q1,a0,a1` | a0 (pointer), q0, q1 | a0-a2 |  |
| `esp.vldhbc.16.incp` | `q0,q1,a0` | a0 (pointer), q0, q1 |  |  |
| `esp.ld.qacc.h.h.128.ip` | `a0,16` | QACC, a0 (pointer) |  |  |
| `esp.ld.qacc.h.l.128.ip` | `a0,16` | QACC, a0 (pointer) |  |  |
| `esp.ld.qacc.l.h.128.ip` | `a0,16` | QACC, a0 (pointer) |  |  |
| `esp.ld.qacc.l.l.128.ip` | `a0,16` | QACC, a0 (pointer) |  |  |
| `esp.ld.ua.state.ip` | `a0,16` | a0 (pointer), UA state |  |  |
| `esp.ldxq.32` | `q0,q1,a0,0,0` | q0 |  |  |
| `esp.ldxq.32` | `q0,q1,a0,1,0` | q0 |  |  |
| `esp.ldxq.32` | `q0,q1,a0,2,0` | q0 |  |  |
| `esp.ldxq.32` | `q0,q1,a0,3,0` | q0 |  |  |
| `esp.ldxq.32` | `q0,q1,a0,0,1` | q0 |  |  |
| `esp.ldxq.32` | `q0,q1,a0,0,2` | q0 |  |  |
| `esp.ldxq.32` | `q0,q1,a0,0,3` | q0 |  |  |
| `esp.ldxq.32` | `q0,q1,a0,0,4` | q0 |  |  |
| `esp.ldxq.32` | `q0,q1,a0,0,7` | q0 |  |  |
| `esp.st.qacc.h.h.128.ip` | `a0,16` | memory, a0 (pointer) | accumulators / UA state |  |
| `esp.st.qacc.h.l.128.ip` | `a0,16` | memory, a0 (pointer) | accumulators / UA state |  |
| `esp.st.qacc.l.h.128.ip` | `a0,16` | memory, a0 (pointer) | accumulators / UA state |  |
| `esp.st.qacc.l.l.128.ip` | `a0,16` | memory, a0 (pointer) | accumulators / UA state |  |
| `esp.st.ua.state.ip` | `a0,16` | memory, a0 (pointer) | accumulators / UA state |  |
| `esp.stxq.32` | `q0,q1,a0,0,0` | memory |  |  |
| `esp.stxq.32` | `q0,q1,a0,1,0` | memory |  |  |
| `esp.stxq.32` | `q0,q1,a0,2,0` | memory |  |  |
| `esp.stxq.32` | `q0,q1,a0,3,0` | memory |  |  |
| `esp.stxq.32` | `q0,q1,a0,0,1` | memory |  |  |
| `esp.stxq.32` | `q0,q1,a0,0,2` | memory |  |  |
| `esp.stxq.32` | `q0,q1,a0,0,3` | memory |  |  |
| `esp.stxq.32` | `q0,q1,a0,0,4` | memory |  |  |
| `esp.stxq.32` | `q0,q1,a0,0,7` | memory |  |  |
| `esp.vld.128.ip` | `q0,a0,16` | a0 (pointer), q0 |  |  |
| `esp.vld.128.xp` | `q0,a0,a1` | a0 (pointer), q0 | a0-a2 |  |
| `esp.vld.h.64.ip` | `q0,a0,16` | a0 (pointer), q0 |  |  |
| `esp.vld.h.64.xp` | `q0,a0,a1` | a0 (pointer), q0 | a0-a2 |  |
| `esp.vld.l.64.ip` | `q0,a0,16` | a0 (pointer), q0 |  |  |
| `esp.vld.l.64.xp` | `q0,a0,a1` | a0 (pointer), q0 | a0-a2 |  |
| `esp.vst.128.ip` | `q0,a0,16` | memory, a0 (pointer) |  |  |
| `esp.vst.128.xp` | `q0,a0,a1` | memory, a0 (pointer) | a0-a2 |  |
| `esp.vst.h.64.ip` | `q0,a0,16` | memory, a0 (pointer) |  |  |
| `esp.vst.h.64.xp` | `q0,a0,a1` | memory, a0 (pointer) | a0-a2 |  |
| `esp.vst.l.64.ip` | `q0,a0,16` | memory, a0 (pointer) |  |  |
| `esp.vst.l.64.xp` | `q0,a0,a1` | memory, a0 (pointer) | a0-a2 |  |
| `esp.slci.2q` | `q0,q1,0` | q0, q1 |  | the 256 bits {q0:q1}, q0 high, shifted left by imm+1 bytes; zeroes enter q1 |
| `esp.slci.2q` | `q0,q1,1` | q0, q1 |  | the 256 bits {q0:q1}, q0 high, shifted left by imm+1 bytes; zeroes enter q1 |
| `esp.slci.2q` | `q0,q1,2` | q0, q1 |  | the 256 bits {q0:q1}, q0 high, shifted left by imm+1 bytes; zeroes enter q1 |
| `esp.slci.2q` | `q0,q1,3` | q0, q1 |  | the 256 bits {q0:q1}, q0 high, shifted left by imm+1 bytes; zeroes enter q1 |
| `esp.slci.2q` | `q0,q1,4` | q0, q1 |  | the 256 bits {q0:q1}, q0 high, shifted left by imm+1 bytes; zeroes enter q1 |
| `esp.slci.2q` | `q0,q1,7` | q0, q1 |  | the 256 bits {q0:q1}, q0 high, shifted left by imm+1 bytes; zeroes enter q1 |
| `esp.slcxxp.2q` | `q0,q1,a0,a1` | q0, q1 | a0-a2 | as slci.2q with a byte count of (a0 & 15) + 1 |
| `esp.src.q` | `q0,q1,q2` | q0 | SAR_BYTES | q0 = the 16 bytes that start SAR_BYTES bytes into q1 and run on into q2 |
| `esp.src.q.ld.ip` | `q0,a0,16,q1,q2` | a0 (pointer), q0, q1 | SAR_BYTES |  |
| `esp.src.q.ld.xp` | `q0,a0,a1,q1,q2` | a0 (pointer), q0, q1 | a0-a2, SAR_BYTES |  |
| `esp.src.q.qup` | `q0,q1,q2` | q0, q1 | SAR_BYTES | as src.q, and q1 = q2 |
| `esp.srci.2q` | `q0,q1,0` | q0, q1 |  | the 256 bits {q0:q1}, q0 high, shifted right by imm+1 bytes; zeroes enter q0 |
| `esp.srci.2q` | `q0,q1,1` | q0, q1 |  | the 256 bits {q0:q1}, q0 high, shifted right by imm+1 bytes; zeroes enter q0 |
| `esp.srci.2q` | `q0,q1,2` | q0, q1 |  | the 256 bits {q0:q1}, q0 high, shifted right by imm+1 bytes; zeroes enter q0 |
| `esp.srci.2q` | `q0,q1,3` | q0, q1 |  | the 256 bits {q0:q1}, q0 high, shifted right by imm+1 bytes; zeroes enter q0 |
| `esp.srci.2q` | `q0,q1,4` | q0, q1 |  | the 256 bits {q0:q1}, q0 high, shifted right by imm+1 bytes; zeroes enter q0 |
| `esp.srci.2q` | `q0,q1,7` | q0, q1 |  | the 256 bits {q0:q1}, q0 high, shifted right by imm+1 bytes; zeroes enter q0 |
| `esp.srcmb.s16.q.qacc` | `q0,q1,0` | QACC, q0 | accumulators / UA state |  |
| `esp.srcmb.s16.q.qacc` | `q0,q1,1` | QACC, q0 | accumulators / UA state |  |
| `esp.srcmb.s16.qacc` | `q0,a0,0` | QACC, q0 | accumulators / UA state, a0-a2 |  |
| `esp.srcmb.s16.qacc` | `q0,a0,1` | QACC, q0 | accumulators / UA state, a0-a2 |  |
| `esp.srcmb.s8.q.qacc` | `q0,q1,0` | QACC, q0 | accumulators / UA state |  |
| `esp.srcmb.s8.q.qacc` | `q0,q1,1` | QACC, q0 | accumulators / UA state |  |
| `esp.srcmb.s8.qacc` | `q0,a0,0` | QACC, q0 | accumulators / UA state, a0-a2 |  |
| `esp.srcmb.s8.qacc` | `q0,a0,1` | QACC, q0 | accumulators / UA state, a0-a2 |  |
| `esp.srcmb.u16.q.qacc` | `q0,q1,0` | QACC, q0 | accumulators / UA state |  |
| `esp.srcmb.u16.q.qacc` | `q0,q1,1` | QACC, q0 | accumulators / UA state |  |
| `esp.srcmb.u16.qacc` | `q0,a0,0` | QACC, q0 | accumulators / UA state, a0-a2 |  |
| `esp.srcmb.u16.qacc` | `q0,a0,1` | QACC, q0 | accumulators / UA state, a0-a2 |  |
| `esp.srcmb.u8.q.qacc` | `q0,q1,0` | QACC, q0 | accumulators / UA state |  |
| `esp.srcmb.u8.q.qacc` | `q0,q1,1` | QACC, q0 | accumulators / UA state |  |
| `esp.srcmb.u8.qacc` | `q0,a0,0` | QACC, q0 | accumulators / UA state, a0-a2 |  |
| `esp.srcmb.u8.qacc` | `q0,a0,1` | QACC, q0 | accumulators / UA state, a0-a2 |  |
| `esp.srcq.128.st.incp` | `q0,q1,a0` | memory, a0 (pointer) | SAR_BYTES |  |
| `esp.srcxxp.2q` | `q0,q1,a0,a1` | q0, q1 | a0-a2 | as srci.2q with a byte count of (a0 & 15) + 1 |
| `esp.srs.s.xacc` | `a0,a1` | a0, XACC | accumulators / UA state, a0-a2 |  |
| `esp.srs.u.xacc` | `a0,a1` | a0, XACC | accumulators / UA state, a0-a2 |  |
| `esp.vsl.32` | `q0,q1` | q0 | SAR | 32-bit lanes: q0 = x<<(sar mod w) with x=q1; amount = SAR & 31 |
| `esp.vsld.16` | `q0,q1,q2` | q0 |  | 16-bit lanes: q0 = x<<n, or >>-n arithmetic; n = y's low log2(w)+1 bits, signed with x=q1, y=q2; per lane: n = low log2(w)+1 bits of the amount lane, signed; n >= 0 shifts left, n < 0 shifts right arithmetically by -n (-w gives the sign) |
| `esp.vsld.32` | `q0,q1,q2` | q0 |  | 32-bit lanes: q0 = x<<n, or >>-n arithmetic; n = y's low log2(w)+1 bits, signed with x=q1, y=q2; per lane: n = low log2(w)+1 bits of the amount lane, signed; n >= 0 shifts left, n < 0 shifts right arithmetically by -n (-w gives the sign) |
| `esp.vsld.8` | `q0,q1,q2` | q0 |  | 8-bit lanes: q0 = x<<n, or >>-n arithmetic; n = y's low log2(w)+1 bits, signed with x=q1, y=q2; per lane: n = low log2(w)+1 bits of the amount lane, signed; n >= 0 shifts left, n < 0 shifts right arithmetically by -n (-w gives the sign) |
| `esp.vsr.s32` | `q0,q1` | q0 | SAR | 32-bit lanes: q0 = x>>(sar mod w) arithmetic with x=q1; amount = SAR & 31 |
| `esp.vsr.u32` | `q0,q1` | q0 | SAR | 32-bit lanes: q0 = x>>(sar mod w) logical with x=q1; amount = SAR & 31 |
| `esp.vsrd.16` | `q0,q1,q2` | q0 |  | 16-bit lanes: q0 = x>>n arithmetic, or <<-n; n = y's low log2(w)+1 bits, signed with x=q1, y=q2; per lane: n as for vsld; n >= 0 shifts right arithmetically, n < 0 shifts left by -n (-w gives 0) |
| `esp.vsrd.32` | `q0,q1,q2` | q0 |  | 32-bit lanes: q0 = x>>n arithmetic, or <<-n; n = y's low log2(w)+1 bits, signed with x=q1, y=q2; per lane: n as for vsld; n >= 0 shifts right arithmetically, n < 0 shifts left by -n (-w gives 0) |
| `esp.vsrd.8` | `q0,q1,q2` | q0 |  | 8-bit lanes: q0 = x>>n arithmetic, or <<-n; n = y's low log2(w)+1 bits, signed with x=q1, y=q2; per lane: n as for vsld; n >= 0 shifts right arithmetically, n < 0 shifts left by -n (-w gives 0) |
| `esp.st.s.xacc.ip` | `a0,16` | memory, a0 (pointer) | accumulators / UA state |  |
| `esp.st.u.xacc.ip` | `a0,16` | memory, a0 (pointer) | accumulators / UA state |  |
