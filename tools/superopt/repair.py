#!/usr/bin/env python3
"""Search instruction-deletion neighborhoods; unknown cases remain unresolved.

Specialize selectors before bit blasting, so pinned instructions cost no search.
This is a local search, not a lower bound for unrestricted programs.
"""
import argparse
import itertools
import json
import hashlib
import math
import time
from pathlib import Path

import z3 as z
from search import Search, OPS, COMMUTATIVE, verify, word, inputs, expected, operation


def incumbent(rotate):
    steps = [["xor", 0, 1], ["or", 3, 7], ["xor", 0, 8],
             ["ssub", 9, 1], ["xor", 8, 10], ["xor", 2, 11]]
    if rotate == 16:
        return {"steps": steps + [["rol16", 12, 0]], "outputs": [11, 13]}
    return {"steps": steps + [[f"shl{rotate}", 12, 0],
                              [f"shr{32-rotate}", 12, 0], ["or", 13, 14]],
            "outputs": [11, 15]}


def specialize(search, program, removed, holes):
    """Pin all untouched nodes; references to the deleted result are free."""
    pins = []
    remap = lambda v: v - (removed is not None and v > 7 + removed)
    def pin(variable, value):
        pins.append((variable, z.BitVecVal(value, variable.size())))
    for old, (op, a, b) in enumerate(program["steps"]):
        if old == removed:
            continue
        i = old - (removed is not None and old > removed)
        if old in holes:
            continue
        pin(search.op[i], search.names.index(op))
        if op in COMMUTATIVE:
            a, b = sorted((a, b))
        for variable, value in [(search.lhs[i], a), (search.rhs[i], b)]:
            if removed is None or value != 7 + removed:
                pin(variable, remap(value))
    for variable, value in zip(search.out, program["outputs"]):
        if removed is None or value != 7 + removed:
            pin(variable, remap(value))
    return pins


def sketch_key(rotate, removed, holes):
    program = incumbent(rotate)
    names = list(OPS) + (["rol16"] if rotate == 16 else
                        [f"shl{rotate}", f"shr{32-rotate}", f"ashr{32-rotate}"])
    length = len(program["steps"]) - (removed is not None)
    search = Search("add-xor-rotate", rotate, names, length,
                    (8 if rotate == 16 else 10) - (removed is not None), 1000)
    pins = specialize(search, program, removed, holes)
    return json.dumps(sorted((str(v), n.as_long()) for v, n in pins))


def solve(rotate, removed, holes, timeout, samples, backend="z3", partition=False):
    program = incumbent(rotate)
    names = list(OPS) + (["rol16"] if rotate == 16 else
                        [f"shl{rotate}", f"shr{32-rotate}", f"ashr{32-rotate}"])
    length = len(program["steps"]) - (removed is not None)
    budget = (8 if rotate == 16 else 10) - (removed is not None)
    search = Search("add-xor-rotate", rotate, names, length, budget, timeout)
    pins = specialize(search, program, removed, holes)
    fixed = {str(k): v.as_long() for k, v in pins}
    solver = z.SolverFor("QF_BV")
    solver.set(timeout=timeout)
    solver.add([z.simplify(z.substitute(a, *pins)) for a in search.s.assertions()])
    def select(selector, values):
        if str(selector) in fixed:
            return values[fixed[str(selector)]]
        expression = values[-1]
        for i in range(len(values) - 2, -1, -1):
            expression = z.If(selector == i, values[i], expression)
        return expression
    seen = []
    def add(sample):
        if sample in seen:
            raise RuntimeError("Verifier repeated a synthesis example")
        seen.append(sample)
        xs = [word(x) for x in sample]
        values = inputs("add-xor-rotate", xs)
        for i in range(length):
            a, b = select(search.lhs[i], values), select(search.rhs[i], values)
            if str(search.op[i]) in fixed:
                expression = operation(names[fixed[str(search.op[i])]], a, b)
            else:
                expression = select(search.op[i], [operation(name, a, b) for name in names])
            expression = z.simplify(expression)
            value = expression if z.is_bv_value(expression) else z.BitVec(f"sample{len(seen)}_value{i}", 32)
            if not z.is_bv_value(expression):
                solver.add(value == expression)
            values.append(value)
        for selector, want in zip(search.out, expected("add-xor-rotate", xs, rotate)):
            solver.add(select(selector, values) == want)
    for sample in samples:
        add(sample)
    iterations = 0
    partition_stats = []
    while True:
        backend_values = None
        partition_model = None
        if partition:
            from partition import check
            choices = [(v, len(names)) for v in search.op]
            choices += [(v, search.base+i) for i, pair in enumerate(zip(search.lhs, search.rhs)) for v in pair]
            choices += [(v, search.base+length) for v in search.out]
            domains = [(v, 0, size) for v, size in choices if str(v) not in fixed]
            result, partition_model, stats = check(solver, domains, timeout,
                lambda event: print(json.dumps({"partition_progress": event, "removed": removed, "holes": holes}), flush=True))
            partition_stats.append(stats)
        elif backend == "boolector":
            from boolector_backend import check
            result, backend_values = check(solver, timeout)
        else:
            result = solver.check()
        iterations += 1
        if result != z.sat:
            return {"status": str(result), "iterations": iterations, "partitions": partition_stats}
        # Reinsert pinned selectors only for decoding, without another SAT call.
        model = partition_model if partition else solver.model() if backend_values is None else None
        def integer(v):
            if str(v) in fixed:
                return fixed[str(v)]
            if backend_values is not None:
                return backend_values.get(str(v), 0)
            return model.eval(v, model_completion=True).as_long()
        candidate = {"steps": [[names[integer(o)], integer(a), integer(b)]
                                for o, a, b in zip(search.op, search.lhs, search.rhs)],
                     "outputs": [integer(o) for o in search.out]}
        status, sample = verify("add-xor-rotate", rotate, candidate)
        if status != "counterexample":
            return {"status": status, "program": candidate, "iterations": iterations, "partitions": partition_stats}
        add(sample)
        if sample not in samples:
            samples.append(sample)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--rotate", type=int, choices=[7, 8, 12, 16], default=12)
    p.add_argument("--holes", type=int, default=1)
    p.add_argument("--timeout-ms", type=int, default=3000)
    p.add_argument("--output", required=True)
    p.add_argument("--backend", choices=["z3", "boolector"], default="z3")
    p.add_argument("--resume", type=Path, help="reuse resolved cases and counterexamples from this report")
    p.add_argument("--partition-unknown", action="store_true", help="exhaustively split unresolved queries instead of stopping at a timeout")
    args = p.parse_args()
    n = len(incumbent(args.rotate)["steps"])
    if not 0 <= args.holes < n or args.timeout_ms <= 0:
        p.error("holes must be 0..length-1; timeout must be positive")
    pairs = [(0, 0), (0xffffffff, 1), (0x7fffffff, 1), (0x80000000, 0x80000000),
             (0xffffffff, 0xffffffff), (1, 2), (0x80000000, 0x7fffffff),
             (0, 0xffffffff), (0xfffffffe, 3), (0x80000000, 0xffffffff)]
    samples = [[a, b, (i * 0x9e3779b9) & 0xffffffff] for i, (a, b) in enumerate(pairs)]
    previous = {}
    if args.resume:
        old = json.loads(args.resume.read_text())
        if old["rotate"] != args.rotate or old["holes"] != args.holes:
            p.error("resume report has different rotation or hole count")
        samples = old["examples"]
        previous = {(c["removed"], tuple(c["holes"])): c for c in old["cases"] if c["status"] == "unsat"}
    start = time.monotonic()
    source_sha256 = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    control = solve(args.rotate, None, [3], args.timeout_ms, samples, args.backend)
    if control["status"] != "proved":
        raise RuntimeError(f"Positive control failed: {control}")
    print(json.dumps({"positive_control": control}), flush=True)
    results = []
    resolved_sketches = {}
    for (removed, holes), result in previous.items():
        resolved_sketches[sketch_key(args.rotate, removed, holes)] = result
    total = n * math.comb(n - 1, args.holes)
    for removed in range(n):
        for holes in itertools.combinations([i for i in range(n) if i != removed], args.holes):
            t = time.monotonic()
            reused = previous.get((removed, holes))
            key = sketch_key(args.rotate, removed, holes)
            reused = reused or resolved_sketches.get(key)
            result = dict(reused) if reused else solve(args.rotate, removed, holes, args.timeout_ms, samples, args.backend)
            if result["status"] == "unknown" and args.partition_unknown:
                result = solve(args.rotate, removed, holes, 1000, samples, partition=True)
            if reused:
                result["reused_from"] = [reused["removed"], reused["holes"]]
            if result["status"] == "unsat":
                resolved_sketches[key] = result
            result.update(removed=removed, holes=holes, seconds=round(time.monotonic()-t, 3))
            results.append(result)
            print(json.dumps(result), flush=True)
            with open(args.output, "w") as f:
                json.dump({"rotate": args.rotate, "holes": args.holes,
                           "backend": args.backend,
                           "partition_unknown": args.partition_unknown,
                           "resumed_from": str(args.resume) if args.resume else None,
                           "status": "proved_candidate" if result["status"] == "proved" else
                                     "completed" if len(results) == total else "running",
                           "expected_cases": total,
                           "source_sha256": source_sha256,
                           "scope": "instruction-deletion neighborhood, 32-bit semantics",
                           "positive_control": control, "cases": results,
                           "examples": samples, "seconds": time.monotonic()-start}, f, indent=2)
            if result["status"] == "proved":
                return


if __name__ == "__main__":
    main()
