"""Alternate QF_BV backend; Z3 remains the independent candidate verifier."""
import tempfile
import time
from pathlib import Path

import z3 as z
from pyboolector import Boolector, BtorOption


def check(solver, timeout_ms):
    b = Boolector()
    b.Set_opt(BtorOption.BTOR_OPT_MODEL_GEN, 1)
    start = time.monotonic()
    b.Set_term(lambda: time.monotonic() - start >= timeout_ms / 1000, ())
    with tempfile.TemporaryDirectory(prefix="ltegw-superopt-") as directory:
        source = Path(directory) / "query.smt2"
        # Parsing performs the final check-sat emitted by Z3.
        normalized = z.SolverFor("QF_BV")
        normalized.add([z.simplify(a) for a in solver.assertions()])
        source.write_text(normalized.to_smt2())
        output = Path(directory) / "stdout"
        output.touch()
        result, _, error = b.Parse(str(source), str(output))
        if error:
            raise RuntimeError(error)
        if result == b.UNSAT:
            return z.unsat, {}
        if result != b.SAT:
            return z.unknown, {}
        model = Path(directory) / "model"
        b.Print_model("btor", str(model))
        values = {}
        for line in model.read_text().splitlines():
            fields = line.split()
            if len(fields) == 3:
                values[fields[2]] = int(fields[1], 2)
        return z.sat, values
