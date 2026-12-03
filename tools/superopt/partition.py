"""Resolve hard finite-selector queries by exhaustive binary partitioning.

A timed-out cube is split, never accepted as an absence result. SAT models are
captured before popping their cube. This has no overall completion deadline.
"""
import time
import z3 as z


def check(solver, domains, slice_ms=1000, progress=None):
    stats = {"queries": 0, "splits": 0, "unsat_cubes": 0}
    last = time.monotonic()
    def visit(bounds):
        nonlocal last
        solver.set(timeout=slice_ms)
        stats["queries"] += 1
        result = solver.check()
        if progress and time.monotonic() - last >= 10:
            progress(dict(stats))
            last = time.monotonic()
        if result == z.sat:
            return result, solver.model()
        if result == z.unsat:
            stats["unsat_cubes"] += 1
            return result, None
        # Operator selectors precede operands: decide the expensive arithmetic
        # semantics before spending work on register wiring.
        index = next((i for i, (_, lo, hi) in enumerate(bounds) if hi - lo > 1), None)
        if index is None:
            # Fully fixed programs should be cheap, but don't mistake a solver
            # resource limit for a negative result even here.
            timeout = slice_ms
            while result == z.unknown:
                timeout *= 2
                solver.set(timeout=timeout)
                stats["queries"] += 1
                result = solver.check()
            return result, solver.model() if result == z.sat else None
        variable, lo, hi = bounds[index]
        middle = (lo + hi) // 2
        stats["splits"] += 1
        for start, end in ((lo, middle), (middle, hi)):
            solver.push()
            solver.add(z.UGE(variable, start), z.ULT(variable, end))
            child = list(bounds)
            child[index] = (variable, start, end)
            result, model = visit(child)
            solver.pop()
            if result == z.sat:
                return result, model
        return z.unsat, None
    result, model = visit(domains)
    return result, model, stats
