# Revision 1.3 PIE superoptimization

These tools search for shorter straight-line sequences for the ChaCha20 hot path.
They do not flash firmware. A synthesized program is only a candidate until its
32-bit proof, register allocation, instruction semantics on revision 1.3, and
on-chip timing have all been checked.

## Run

```sh
python3 -m venv /tmp/ltegw-superopt
/tmp/ltegw-superopt/bin/pip install -r tools/superopt/requirements.txt
/tmp/ltegw-superopt/bin/python -m unittest discover -s tools/superopt -v

# Prove the current five-instruction wrapping add for all 32-bit a,b.
/tmp/ltegw-superopt/bin/python tools/superopt/search.py --verify-known

# Search for a four-instruction replacement in the default arithmetic grammar.
/tmp/ltegw-superopt/bin/python tools/superopt/search.py \
  --length 4 --timeout 180 --output /tmp/add4.json

# Rediscover a five-instruction implementation, then prove it over all inputs.
/tmp/ltegw-superopt/bin/python tools/superopt/search.py \
  --length 5 --ops xor,or,ssub --timeout 180 --output /tmp/add5.json

# Search the combined add/XOR, preserving both a+b and d^(a+b).
/tmp/ltegw-superopt/bin/python tools/superopt/search.py \
  --task add-xor --length 5 --timeout 180 --output /tmp/addxor5.json

# Full add/XOR/rotate search: eight semantic nodes, nine instruction-cost units.
/tmp/ltegw-superopt/bin/python tools/superopt/search.py \
  --task add-xor-rotate --rotate 12 --length 8 --budget 9 \
  --ops xor,and,or,not,sadd,ssub,uadd,usub,shl12,ashr20,shr20 \
  --timeout 180 --output /tmp/arx12.json

# Exact symbolic byte-permutation search; no SMT dependency.
python3 tools/superopt/permutations.py --rotate 8 --budget 3 --registers 3
python3 tools/superopt/permutations.py --rotate 16 --budget 2

# Delete one instruction and resynthesize two other nodes around the incumbent.
/tmp/ltegw-superopt/bin/python tools/superopt/repair.py \
  --rotate 16 --holes 2 --output /tmp/repair16.json

# Resume only unresolved/missing cases; split hard queries exhaustively.
/tmp/ltegw-superopt/bin/python tools/superopt/repair.py \
  --rotate 16 --holes 2 --backend boolector --partition-unknown \
  --resume /tmp/repair16.json --output /tmp/repair16-resolved.json

# Exact row-turn search, allowing a common permutation of all four columns.
python3 tools/superopt/round_permutations.py
```

`--timeout` limits each solver query; `--iterations` limits the number of
counterexample refinements. Neither is a total wall-clock deadline. A timeout is
reported as `unknown`, never as a proof that a sequence does not exist.

`--backend boolector` changes the synthesis engine; candidate equivalence is
still checked independently by Z3. `--canonical` removes interchangeable
orderings of adjacent independent instructions. `--encoding mux` selects an
alternative multiplexer encoding, and `--seed-examples 2` starts CEGIS with fewer
examples before learning counterexamples. These are search strategies, not
relaxations of the final 32-bit proof.

`repair.py` specializes fixed instructions before solving. A neighborhood deletes
each incumbent instruction in turn, frees `--holes` other instructions, and
rewires uses of the deleted value. Other operands and output locations remain
pinned after SSA renumbering. Commutative operands retain their canonical order;
this is a specified local neighborhood, not all programs at that distance.
Each run first resynthesizes an incumbent operation and proves the resulting
program. Its report records every case, shared counterexamples, expected case
count and completion status. `completed` means all cases were visited: inspect
individual statuses for unresolved queries. Resume reuses only UNSAT cases.
Identical specialized selector constraints share completed results, even when
different deletion/hole choices produced the same renumbered problem.

With `--partition-unknown`, an unresolved query is divided into disjoint ranges
of instruction/operand selectors. Both halves must be UNSAT before their parent
is UNSAT. A SAT model is independently verified, and any counterexample refines
the search. There is no total runtime guarantee: the finite search can still be
large. Progress reports count queries, splits and resolved cubes.

## Arithmetic model

The default grammar is XOR, AND, OR, NOT, signed saturating add/subtract, and
unsigned saturating add/subtract. All operate on one 32-bit lane. The fixed
constants are `0x7fffffff`, `0x80000000`, `0xffffffff`, and zero. Inputs, constants,
and all earlier SSA results are available as operands. Register limits, spills,
and the cost of loading constants are deliberately omitted. An absence result
therefore applies even with that extra freedom, within the specified grammar.

Min/max and comparisons can be added with `--ops`; `--extra-constants 1` or `2`
lets the solver choose arbitrary additional constants, fixed across examples.
These extended operations still need revision-specific silicon validation before
using a positive result in firmware.

Each example constrains the same finite instruction/operand selectors. A separate
solver asks whether the candidate differs from the specification for *any* input.
It either proves equivalence or returns a counterexample that refines synthesis.
The combined tasks require both the unrotated sum and the transformed destination
to remain available, as ChaCha20 requires.

Each normal modeled operation costs one instruction. A logical right shift costs
two, including setting SAR; rotate-by-16 costs two, representing unzip/zip.
The model does not track reusable SAR settings between operations. Variable shifts
assume their constant vector is already available. These are specified per-op
costs, not a complete pipeline or register-allocation model.

`--length` counts semantic nodes; `--budget` limits modeled instruction cost.
Searches forbid dead nodes but allow identity operations. For the default all-one-
cost grammar, any shorter solution can be padded with OR-zero; the four-node
absence result therefore also rules out shorter programs. With two-cost operations,
different lengths must be checked separately: absence at one length is not a
blanket lower bound on cost.

`--synth-bits 8` or `16` is a candidate-generation heuristic. Shifts and masks scale
with the width, and shifts must scale exactly. Candidates must first pass that
width's exhaustive verifier, then a separate 32-bit verifier. A small-width absence
result says nothing definitive about 32-bit impossibility. Candidates that fail
the 32-bit proof are excluded, not accepted or flashed.

## Permutation model

The byte-map search treats each input byte, including scratch-register contents,
as an independent symbolic value. It includes two-register zip/unzip at 8, 16 and
32 bits, `src.q`, zero, fixed shifts, and OR when operands are disjoint or identical
byte by byte. SAR_BYTES is tracked and must return to its initial value (4 or 12).
Constant scalar shift amounts are assumed available. Logical-right-shift cost has
the same SAR setup convention as the arithmetic model.

It excludes general Boolean combinations, three-register zip instructions,
arithmetic, and mixed byte/bit tricks. A reported sequence is an exact witness;
check smaller budgets separately before calling it minimal.

`round_permutations.py` uses a separate exact word-token model with four state
registers, zip/unzip32, same-register `src.q`, and SAR_BYTES writes. It searches
both directions and allows any common lane permutation at the diagonal-round
boundary. It does not model scratch registers or arithmetic.

## Results from 2026-12-03

Machine-readable queries, counterexamples, programs and outcomes are in
[`results.json`](results.json).

* Wrapping add: no program of four or fewer instructions in the default grammar.
  A focused five-instruction search independently recovered the existing sequence;
  its verification covers all `2^64` input pairs.
* Add/XOR: no program of five or fewer instructions in the default grammar while
  preserving both results. The existing implementation costs six.
* Rotates 7, 8 and 12: no solution within cost three at lengths one, two or three
  in the recorded shift/arithmetic grammars. The current sequences cost four.
* Rotate 16: the permutation search recovered `unzip.16; zip.16` and ruled out
  a one-instruction solution in that permutation grammar.
* Rotate 8: no sequence within three instructions in the permutation grammar,
  including three available Q registers and both initial SAR_BYTES values.
* The full add/XOR/rotate searches timed out, at both 32-bit and heuristic 8-bit
  widths. The expanded add search with min/max, comparisons and an arbitrary
  constant also timed out. These are unresolved, not impossibility results.

This establishes useful local bounds, not global optimality of the P4 cipher.
Cross-lane arithmetic, other PIE instructions, alternate state representations,
whole-round scheduling, fused loads, and shared shift setup remain outside these
bounds. These searches did not produce a faster arithmetic or permutation
replacement. The separately measured Poly1305 accumulator/load pipeline change
is described in the repository README.

The follow-up is recorded in [`recovery-results.json`](recovery-results.json):
all 504 rotate-12 deletion/three-repair cases and all 105 rotate-16
deletion/four-repair cases resolved UNSAT. Seven rotate-12 queries that Z3 left
unknown were resolved by Boolector. The row-turn search rules out four
instructions in its specified four-register grammar and recovers a five-
instruction implementation. Four unrestricted retry strategies remained unknown;
these completed neighborhoods do not resolve the unrestricted combined search.
