"""Independent checks of the arithmetic model, verifier and synthesis wiring."""

import unittest

import z3 as z

from search import MASK, OPS, Search, known_add, operation, verify, word
from permutations import search as permutation_search
from repair import incumbent, solve, sketch_key
from round_permutations import search as round_search, transitions as round_transitions
from partition import check as partition_check


class ModelTests(unittest.TestCase):
    def test_repair_cache_only_merges_identical_specialized_selectors(self):
        first = sketch_key(16, 0, [1, 2, 3, 4])
        self.assertEqual(first, sketch_key(16, 1, [0, 2, 3, 4]))
        self.assertNotEqual(first, sketch_key(16, 4, [0, 1, 2, 3]))
        self.assertNotEqual(first, sketch_key(16, 1, [0, 2, 3, 5]))

    def test_partition_exhausts_unknown_and_preserves_sat_model(self):
        class UnknownFirst:
            def __init__(self, solver):
                self.solver, self.first = solver, True
            def __getattr__(self, name):
                return getattr(self.solver, name)
            def check(self):
                if self.first:
                    self.first = False
                    return z.unknown
                return self.solver.check()
        for target, want in [(1, z.sat), (3, z.unsat)]:
            x = z.BitVec("partition_test", 2)
            solver = z.SolverFor("QF_BV")
            solver.add(z.ULT(x, 2), x == target)
            result, model, stats = partition_check(UnknownFirst(solver), [(x, 0, 2)])
            self.assertEqual(result, want)
            self.assertEqual(stats["splits"], 1)
            self.assertEqual(stats["queries"], 3)
            if model is not None:
                self.assertEqual(model.eval(x).as_long(), target)

    def test_round_shuffle_edges_have_exact_reverse(self):
        state = (*(tuple(range(4*r, 4*r+4)) for r in range(4)), 1)
        for nxt, instruction in round_transitions(state):
            self.assertIn((state, instruction), list(round_transitions(nxt, reverse=True)))
        self.assertEqual(round_search(4)["status"], "no_sequence_in_grammar")
        self.assertEqual(round_search(5)["status"], "found")

    def test_mux_encoding_agrees_on_known_program_and_counterexample(self):
        for encoding in ("implications", "mux"):
            s = Search("add", 0, OPS, 5, 5, 10000, encoding=encoding)
            s.add([0xffffffff, 1])
            for i, (op, a, b) in enumerate(known_add()["steps"]):
                if op in ("xor", "or", "and"):
                    a, b = sorted((a, b))
                s.s.add(s.op[i] == OPS.index(op), s.lhs[i] == a, s.rhs[i] == b)
            s.s.add(s.out[0] == 10)
            self.assertEqual(s.s.check(), z.sat)
            s.s.add(s.out[0] == 0)
            self.assertEqual(s.s.check(), z.unsat)

    def test_canonical_order_keeps_equivalent_rotation_schedule(self):
        for reverse, want in [(False, z.sat), (True, z.unsat)]:
            s = Search("rotate", 16, ["shl16", "shr16", "or"], 3, 4, 10000, canonical=True)
            s.add([0x12345678])
            for i, op in enumerate([1, 0] if reverse else [0, 1]):
                s.s.add(s.op[i] == op, s.lhs[i] == 0, s.rhs[i] == 0)
            s.s.add(s.op[2] == 2, s.lhs[2] == 5, s.rhs[2] == 6, s.out[0] == 7)
            self.assertEqual(s.s.check(), want)

    def test_repair_recovers_deleted_operation_from_incumbent(self):
        # A free operation must be synthesized, then independently proved.
        samples = [[0xffffffff, 1, 42], [0x80000000, 0x80000000, 99]]
        for rotation in (12, 16):
            self.assertEqual(verify("add-xor-rotate", rotation, incumbent(rotation)), ("proved", None))
            result = solve(rotation, None, [3], 10000, samples)
            self.assertEqual(result["status"], "proved")

    def test_boolector_decodes_model_and_detects_unsat(self):
        s = Search("add", 0, OPS, 5, 5, 10000)
        for sample in ([0xffffffff, 1], [0x80000000, 0x80000000], [17, 42]):
            s.add(sample)
        for i, (op, a, b) in enumerate(known_add()["steps"]):
            if op in ("xor", "or", "and"):
                a, b = sorted((a, b))
            s.s.add(s.op[i] == OPS.index(op), s.lhs[i] == a, s.rhs[i] == b)
        s.s.add(s.out[0] == 10)
        self.assertEqual(s.check("boolector", 10000), z.sat)
        self.assertEqual(verify("add", 0, s.candidate()), ("proved", None))
        s.exclude_candidate()
        self.assertEqual(s.check("boolector", 10000), z.unsat)

    def test_saturation_edges_against_integer_arithmetic(self):
        values = [0, 1, 2, 0x7FFFFFFE, 0x7FFFFFFF, 0x80000000, 0x80000001, MASK - 1, MASK]
        signed = lambda x: x if x < 0x80000000 else x - (1 << 32)
        clamp = lambda x: min(max(x, -0x80000000), 0x7FFFFFFF) & MASK
        for a in values:
            for b in values:
                expected = {"sadd": clamp(signed(a) + signed(b)),
                            "ssub": clamp(signed(a) - signed(b)),
                            "uadd": min(a + b, MASK), "usub": max(a - b, 0),
                            "smin": min(signed(a), signed(b)) & MASK,
                            "smax": max(signed(a), signed(b)) & MASK,
                            "umin": min(a, b), "umax": max(a, b),
                            "eq": MASK if a == b else 0,
                            "slt": MASK if signed(a) < signed(b) else 0,
                            "ult": MASK if a < b else 0}
                for op, want in expected.items():
                    self.assertEqual(z.simplify(operation(op, word(a), word(b))).as_long(), want)

    def test_existing_wrapping_add_has_no_32_bit_counterexample(self):
        self.assertEqual(verify("add", 0, known_add()), ("proved", None))
        self.assertEqual(verify("add", 0, known_add(), bits=8), ("proved", None))

    def test_arbitrary_constant_is_shared_across_examples(self):
        s = Search("add", 0, ["xor"], 1, 1, 10000, extra_constants=1)
        s.s.add(s.op[0] == 0, s.lhs[0] == 0, s.rhs[0] == 6, s.out[0] == 7)
        s.add([0, 1])
        s.add([0, 2])
        self.assertEqual(s.s.check(), z.unsat)

    def test_native_saturating_add_is_rejected(self):
        status, sample = verify("add", 0, {"steps": [["uadd", 0, 1]], "outputs": [6]})
        self.assertEqual(status, "counterexample")
        a, b = sample
        self.assertNotEqual(min(a + b, MASK), (a + b) & MASK)

    def test_encoding_admits_known_program(self):
        s = Search("add", 0, OPS, 5, 5, 10000)
        for pair in ([MASK, 1], [0x80000000, 0x80000000], [17, 42]):
            s.add(pair)
        for i, (op, a, b) in enumerate(known_add()["steps"]):
            if op in ("xor", "or", "and"):
                a, b = sorted((a, b))
            s.s.add(s.op[i] == OPS.index(op), s.lhs[i] == a, s.rhs[i] == b)
        s.s.add(s.out[0] == 10)
        self.assertEqual(s.s.check(), z.sat)

    def test_shift_cost_is_not_free_sar_setup(self):
        s = Search("rotate", 8, ["shl8", "shr24", "or"], 3, 3, 10000)
        # a, low-mask, high-mask, ones, zero; shifted values at 5 and 6.
        for i, (op, a, b) in enumerate([(0, 0, 0), (1, 0, 0), (2, 5, 6)]):
            s.s.add(s.op[i] == op, s.lhs[i] == a, s.rhs[i] == b)
        s.s.add(s.out[0] == 7)
        self.assertEqual(s.s.check(), z.unsat)
        for rotate in (7, 8, 12):
            program = {"steps": [[f"shl{rotate}", 0, 0], [f"shr{32-rotate}", 0, 0],
                                 ["or", 5, 6]], "outputs": [7]}
            self.assertEqual(verify("rotate", rotate, program), ("proved", None))

    def test_combined_verifier_requires_both_live_results(self):
        program = {"steps": [["xor", 0, 1], ["or", 3, 7], ["xor", 0, 8],
                             ["ssub", 9, 1], ["xor", 8, 10], ["xor", 2, 11],
                             ["shl12", 12, 0], ["shr20", 12, 0], ["or", 13, 14]],
                   "outputs": [11, 15]}
        self.assertEqual(verify("add-xor-rotate", 12, program), ("proved", None))
        program["outputs"][0] = 6  # zero, while the rotated result is still correct
        self.assertEqual(verify("add-xor-rotate", 12, program)[0], "counterexample")

    def test_permutation_search_recovers_measured_rotate16(self):
        self.assertEqual(permutation_search(16, 1, 4)["status"], "no_sequence_in_grammar")
        result = permutation_search(16, 2, 4)
        self.assertEqual(result["cost"], 2)
        self.assertEqual(result["steps"], ["unzip.16 q0,q1", "zip.16 q1,q0"])


if __name__ == "__main__":
    unittest.main()
