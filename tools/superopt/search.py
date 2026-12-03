#!/usr/bin/env python3
"""Counterexample-guided synthesis for the revision 1.3 PIE arithmetic.

Candidate proofs use 32-bit words. Synthesis defaults to 32 bits; smaller widths
are only a heuristic. Inputs, constants and earlier SSA values are the operands.
UNSAT rules out the specified width/grammar/budget, never the whole ISA.
Register allocation, fused loads and silicon timing are separate acceptance gates.
"""

import argparse
import hashlib
import json
import time
from pathlib import Path

import z3 as z


MASK = 0xFFFFFFFF
OPS = ("xor", "and", "or", "not", "sadd", "ssub", "uadd", "usub")
COMMUTATIVE = {"xor", "and", "or", "sadd", "uadd", "smin", "smax", "umin", "umax", "eq"}


def word(n, bits=32):
    return z.BitVecVal(n & ((1 << bits) - 1), bits)


def operation(name, a, b):
    bits, mask = a.size(), (1 << a.size()) - 1
    if name == "xor":
        return a ^ b
    if name == "and":
        return a & b
    if name == "or":
        return a | b
    if name == "not":
        return ~a
    if name in ("sadd", "ssub"):
        aa, bb = z.SignExt(1, a), z.SignExt(1, b)
        n = aa + bb if name == "sadd" else aa - bb
        lo, hi = z.BitVecVal(-(1 << (bits-1)), bits+1), z.BitVecVal((1 << (bits-1))-1, bits+1)
        return z.Extract(bits-1, 0, z.If(n < lo, lo, z.If(n > hi, hi, n)))
    if name == "uadd":
        n = z.ZeroExt(1, a) + z.ZeroExt(1, b)
        return z.If(z.UGT(n, mask), word(mask, bits), z.Extract(bits-1, 0, n))
    if name == "usub":
        return z.If(z.ULT(a, b), word(0, bits), a - b)
    if name in ("smin", "smax", "umin", "umax"):
        less = a < b if name.startswith("s") else z.ULT(a, b)
        return z.If(less, a, b) if name.endswith("min") else z.If(less, b, a)
    if name in ("eq", "slt", "ult"):
        pred = a == b if name == "eq" else a < b if name == "slt" else z.ULT(a, b)
        return z.If(pred, word(mask, bits), word(0, bits))
    if name.startswith("shl"):
        return a << (int(name[3:]) * bits // 32)
    if name.startswith("shr"):
        return z.LShR(a, int(name[3:]) * bits // 32)
    if name.startswith("ashr"):
        return a >> (int(name[4:]) * bits // 32)
    if name == "rol16":
        return z.RotateLeft(a, bits // 2)
    raise ValueError(name)


def unary(name):
    return name == "not" or name.startswith(("shl", "shr", "ashr", "rol"))


def cost(name):
    # Logical right shifts include writing SAR; rol16 is unzip+zip.
    return 2 if name.startswith(("shr", "rol")) else 1


def inputs(task, xs, constants=()):
    bits = xs[0].size()
    return list(xs) + [word((1 << (bits-1))-1, bits), word(1 << (bits-1), bits),
                       word((1 << bits)-1, bits), word(0, bits)] + [word(c, bits) for c in constants]


def expected(task, xs, rotate):
    rotate = rotate * xs[0].size() // 32
    if task == "rotate":
        return [z.RotateLeft(xs[0], rotate)]
    a, b = xs[:2]
    if task == "add":
        return [a + b]
    d = xs[2]
    if task == "add-xor":
        return [a + b, d ^ (a + b)]
    return [a + b, z.RotateLeft(d ^ (a + b), rotate)]


def evaluate(task, xs, program):
    vals = inputs(task, xs, program.get("constants", []))
    for name, a, b in program["steps"]:
        vals.append(operation(name, vals[a], vals[b]))
    return [vals[i] for i in program["outputs"]]


def verify(task, rotate, program, timeout_ms=60000, bits=32):
    xs = z.BitVecs("a" if task == "rotate" else "a b" if task == "add" else "a b d", bits)
    actual = evaluate(task, xs, program)
    want = expected(task, xs, rotate)
    s = z.SolverFor("QF_BV")
    s.set(timeout=timeout_ms)
    s.add(z.Or(*(a != b for a, b in zip(actual, want))))
    result = s.check()
    if result == z.sat:
        m = s.model()
        return "counterexample", [m.eval(x, model_completion=True).as_long() for x in xs]
    return ("proved" if result == z.unsat else "unknown"), None


def known_add():
    # a,b,low-mask,high-mask,ones,zero; q7 = (a ^ b) | low-mask.
    return {"steps": [["xor", 0, 1], ["or", 6, 2], ["xor", 0, 7],
                      ["ssub", 8, 1], ["xor", 9, 7]], "outputs": [10]}


class Search:
    def __init__(self, task, rotate, names, length, budget, timeout_ms, word_bits=32, extra_constants=0,
                 canonical=False, encoding="implications"):
        self.task, self.rotate, self.names = task, rotate, names
        self.word_bits = word_bits
        self.encoding = encoding
        self.length, self.budget = length, budget
        self.arity = 1 if task == "rotate" else 2 if task == "add" else 3
        self.base = self.arity + 4 + extra_constants
        self.constants = [z.BitVec(f"constant_{i}", word_bits) for i in range(extra_constants)]
        self.s = z.SolverFor("QF_BV")
        self.s.set(timeout=timeout_ms)
        # Finite bit-vector selectors keep the entire synthesis problem in QF_BV.
        bits = max(1, (self.base + length).bit_length(), len(names).bit_length())
        self.op = [z.BitVec(f"op_{i}", bits) for i in range(length)]
        self.lhs = [z.BitVec(f"lhs_{i}", bits) for i in range(length)]
        self.rhs = [z.BitVec(f"rhs_{i}", bits) for i in range(length)]
        self.out = [z.BitVec(f"out_{i}", bits) for i in range(1 if task in ("add", "rotate") else 2)]
        for i in range(length):
            self.s.add(z.ULT(self.op[i], len(names)), z.ULT(self.lhs[i], self.base + i),
                       z.ULT(self.rhs[i], self.base + i))
            for j, name in enumerate(names):
                if name in COMMUTATIVE:
                    self.s.add(z.Implies(self.op[i] == j, z.ULE(self.lhs[i], self.rhs[i])))
                if unary(name):
                    self.s.add(z.Implies(self.op[i] == j, self.rhs[i] == 0))
        for out in self.out:
            self.s.add(z.ULT(out, self.base + length))
        if canonical:
            # Adjacent independent nodes can be swapped, remapping later uses.
            # Keep the lexicographically smaller schedule. Operands of both
            # nodes refer before the pair, so this ordering is invariant under
            # that swap. At least one minimal schedule remains per DAG.
            for i in range(length - 1):
                next_unary = z.Or(*(self.op[i+1] == k for k, n in enumerate(names) if unary(n)))
                independent = z.And(self.lhs[i+1] != self.base+i,
                                    z.Or(next_unary, self.rhs[i+1] != self.base+i))
                first = z.Concat(self.op[i], self.lhs[i], self.rhs[i])
                second = z.Concat(self.op[i+1], self.lhs[i+1], self.rhs[i+1])
                self.s.add(z.Implies(independent, z.ULE(first, second)))
        # Exact-length programs cannot contain dead steps. Shorter lengths must be
        # searched separately before making an up-to-N claim.
        for i in range(length):
            used = [out == self.base + i for out in self.out]
            for j in range(i + 1, length):
                used.append(self.lhs[j] == self.base + i)
                binary = z.Or(*(self.op[j] == k for k, n in enumerate(names) if not unary(n)))
                used.append(z.And(binary, self.rhs[j] == self.base + i))
            self.s.add(z.Or(*used))
        # Use a wide enough BV that even the sum of all costs cannot overflow.
        c_bits = max(1, (2 * length + budget + 1).bit_length())
        total = z.BitVecVal(0, c_bits)
        for op in self.op:
            c = z.BitVecVal(1, c_bits)
            for k, name in enumerate(names):
                if cost(name) == 2:
                    c = z.If(op == k, z.BitVecVal(2, c_bits), c)
            total += c
        self.s.add(z.ULE(total, z.BitVecVal(budget, c_bits)))
        self.examples = []
        self.backend_values = None

    def check(self, backend="z3", timeout_ms=120000):
        self.backend_values = None
        if backend == "z3":
            return self.s.check()
        from boolector_backend import check
        result, self.backend_values = check(self.s, timeout_ms)
        return result

    def integer(self, x):
        if self.backend_values is not None:
            return self.backend_values.get(str(x), 0)
        return self.s.model().eval(x, model_completion=True).as_long()

    def add(self, sample):
        if sample in self.examples:
            raise RuntimeError("Verifier repeated a synthesis example")
        self.examples.append(sample)
        n = len(self.examples)
        xs = [word(x, self.word_bits) for x in sample]
        vals = inputs(self.task, xs) + self.constants
        for i in range(self.length):
            a, b, v = z.BitVecs(f"e{n}_a{i} e{n}_b{i} e{n}_v{i}", self.word_bits)
            if self.encoding == "mux":
                def select(selector, choices):
                    result = choices[-1]
                    for k in range(len(choices)-2, -1, -1):
                        result = z.If(selector == k, choices[k], result)
                    return result
                self.s.add(a == select(self.lhs[i], vals), b == select(self.rhs[i], vals),
                           v == select(self.op[i], [operation(name, a, b) for name in self.names]))
            else:
                for k, old in enumerate(vals):
                    self.s.add(z.Implies(self.lhs[i] == k, a == old))
                    self.s.add(z.Implies(self.rhs[i] == k, b == old))
                for k, name in enumerate(self.names):
                    self.s.add(z.Implies(self.op[i] == k, v == operation(name, a, b)))
            vals.append(v)
        for out, want in zip(self.out, expected(self.task, xs, self.rotate)):
            for k, val in enumerate(vals):
                self.s.add(z.Implies(out == k, val == want))

    def candidate(self):
        integer = self.integer
        return {"steps": [[self.names[integer(op)], integer(a), integer(b)]
                          for op, a, b in zip(self.op, self.lhs, self.rhs)],
                "outputs": [integer(x) for x in self.out],
                "constants": [integer(x) for x in self.constants]}

    def exclude_candidate(self):
        choices = self.op + self.lhs + self.rhs + self.out + self.constants
        self.s.add(z.Or(*(x != self.integer(x) for x in choices)))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--task", choices=["add", "add-xor", "add-xor-rotate", "rotate"], default="add")
    p.add_argument("--rotate", type=int, choices=[7, 8, 12, 16], default=12)
    p.add_argument("--ops", default=",".join(OPS))
    p.add_argument("--length", type=int, default=4)
    p.add_argument("--budget", type=int)
    p.add_argument("--timeout", type=int, default=120, help="seconds per solver query")
    p.add_argument("--iterations", type=int, default=100)
    p.add_argument("--synth-bits", type=int, choices=[8, 16, 32], default=32,
                   help="smaller widths are a candidate heuristic, never a 32-bit lower bound")
    p.add_argument("--extra-constants", type=int, choices=[0, 1, 2], default=0,
                   help="additional arbitrary constants shared across all examples")
    p.add_argument("--output", type=Path)
    p.add_argument("--verify-known", action="store_true")
    p.add_argument("--backend", choices=["z3", "boolector"], default="z3")
    p.add_argument("--canonical", action="store_true", help="remove equivalent independent instruction schedules")
    p.add_argument("--encoding", choices=["implications", "mux"], default="implications")
    p.add_argument("--seed-examples", type=int, default=12, help="initial edge examples before counterexample refinement")
    args = p.parse_args()
    if args.verify_known:
        status, sample = verify("add", 0, known_add())
        print(json.dumps({"known_add": status, "counterexample": sample}))
        return
    if not 1 <= args.length <= 20 or args.timeout <= 0 or args.iterations <= 0:
        p.error("length must be 1..20; timeout and iterations must be positive")
    if not 1 <= args.seed_examples <= 12:
        p.error("seed-examples must be 1..12")
    names = args.ops.split(",")
    for name in names:
        operation(name, word(0), word(0))
        shift = int(name[4:]) if name.startswith("ashr") else int(name[3:]) if name.startswith(("shl", "shr", "rol")) else 0
        if shift * args.synth_bits % 32:
            p.error("all shifts must scale exactly at the synthesis width")
    if args.task in ("rotate", "add-xor-rotate") and args.rotate * args.synth_bits % 32:
        p.error("target rotation must scale exactly at the synthesis width")
    budget = args.budget if args.budget is not None else args.length
    if not 1 <= budget <= 2 * args.length:
        p.error("budget must be 1..2*length")
    search = Search(args.task, args.rotate, names, args.length, budget, args.timeout * 1000,
                    args.synth_bits, args.extra_constants, args.canonical, args.encoding)
    mask, sign = (1 << args.synth_bits)-1, 1 << (args.synth_bits-1)
    edges = [(0, 0), (mask, 1), (sign-1, 1), (sign, sign),
             (mask, mask), (1, 2), (sign, sign-1), (0, mask),
             (mask - 1, 3), (sign, mask), (sign-1, sign-1), (sign, 1)]
    for i, pair in enumerate(edges[:args.seed_examples]):
        sample = list(pair) + ([] if args.task == "add" else [((i * 0x9E3779B9) ^ mask) & mask])
        if args.task == "rotate":
            sample = [((i * 0x9E3779B9) ^ pair[0]) & mask]
        if sample not in search.examples:
            search.add(sample)
    report = {"z3": z.get_version_string(), "backend": args.backend, "task": args.task, "rotate": args.rotate,
              "word_bits": args.synth_bits, "candidate_proof_bits": 32, "canonical": args.canonical,
              "encoding": args.encoding,
              "seed_examples": args.seed_examples,
              "grammar": names, "length": args.length, "budget": budget,
              "extra_constants": args.extra_constants,
              "scope": "SSA semantics; fixed per-op costs; optimistic constants/register availability; no hardware validation",
              "solver_timeout_seconds": args.timeout,
              "source_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
              "iterations": [], "status": "iteration_limit"}
    start = time.monotonic()
    for i in range(args.iterations):
        t = time.monotonic()
        result = search.check(args.backend, args.timeout * 1000)
        event = {"iteration": i, "result": str(result), "seconds": round(time.monotonic() - t, 3)}
        if result == z.sat:
            program = search.candidate()
            status, sample = verify(args.task, args.rotate, program, args.timeout * 1000, args.synth_bits)
            event.update(program=program, verification=status, counterexample=sample)
            if status == "proved":
                full_status, full_sample = verify(args.task, args.rotate, program, args.timeout * 1000)
                event.update(verification_32=full_status, counterexample_32=full_sample)
                if full_status == "proved":
                    report.update(status="proved_candidate", program=program)
                elif full_status == "unknown":
                    report["status"] = "verification_unknown"
                else:
                    search.exclude_candidate()
            elif status == "unknown":
                report["status"] = "verification_unknown"
            else:
                search.add(sample)
        elif result == z.unsat:
            report["status"] = "no_program_in_exact_length_grammar"
        else:
            report.update(status="synthesis_unknown", reason=search.s.reason_unknown() if args.backend == "z3" else "backend terminated")
        report["iterations"].append(event)
        print(json.dumps(event), flush=True)
        if report["status"] != "iteration_limit":
            break
    report.update(seconds=round(time.monotonic() - start, 3), examples=search.examples)
    if args.output:
        args.output.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({"status": report["status"], "seconds": report["seconds"]}), flush=True)


if __name__ == "__main__":
    main()
