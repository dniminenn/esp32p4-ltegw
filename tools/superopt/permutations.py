#!/usr/bin/env python3
"""Exhaustive byte-map search in two scratch Q registers, with SAR_BYTES tracked.

Each byte label denotes an arbitrary independent input byte; -1 means zero.
The grammar is permutations, fixed 32-bit shifts and disjoint ORs only. It does
not model arbitrary Boolean combinations, three-register shuffles or arithmetic.
"""

import argparse
import heapq
import itertools
import json
import time


def transitions(state, rotation):
    regs, sarb = state[:-1], state[-1]
    indices = range(len(regs))
    for order in itertools.permutations(indices, 2):
        a, b = (regs[i] for i in order)
        for n in (1, 2, 4):
            aa = [a[i:i+n] for i in range(0, 16, n)]
            bb = [b[i:i+n] for i in range(0, 16, n)]
            zipped = sum((x + y for x, y in zip(aa, bb)), ())
            both = aa + bb
            unzipped = (sum(both[::2], ()), sum(both[1::2], ()))
            for op, pair in (("zip", (zipped[:16], zipped[16:])), ("unzip", unzipped)):
                out = list(regs)
                out[order[0]], out[order[1]] = pair
                yield 1, f"{op}.{n*8} q{order[0]},q{order[1]}", (*out, sarb)
    for dest in indices:
        for left in indices:
            a = regs[left]
            for right in indices:
                b = regs[right]
                out = list(regs)
                out[dest] = (a + b)[sarb:sarb+16]
                yield 1, f"src.q q{dest},q{left},q{right}", (*out, sarb)
                # This exact byte-map model only admits OR when the operands
                # are disjoint or equal byte by byte; no guessed bit semantics.
                if all(x == -1 or y == -1 or x == y for x, y in zip(a, b)):
                    out[dest] = tuple(y if x == -1 else x for x, y in zip(a, b))
                    yield 1, f"orq q{dest},q{left},q{right}", (*out, sarb)
            for op, amount, price in (("shl", rotation // 8, 1), ("shr", (32-rotation)//8, 2)):
                out = list(regs)
                words = [a[i:i+4] for i in range(0, 16, 4)]
                if op == "shl":
                    out[dest] = sum(((-1,) * amount + w[:4-amount] for w in words), ())
                else:
                    out[dest] = sum((w[amount:] + (-1,) * amount for w in words), ())
                yield price, f"{op}{amount*8} q{dest},q{left}", (*out, sarb)
        out = list(regs)
        out[dest] = (-1,) * 16
        yield 1, f"zero.q q{dest}", (*out, sarb)
    for amount in range(16):
        if amount != sarb:
            yield 1, f"SAR_BYTES={amount}", (*regs, amount)


def search(rotation, limit, sarb, registers=2):
    start = (*[tuple(range(16*i, 16*(i+1))) for i in range(registers)], sarb)
    target = tuple(i // 4 * 4 + (i % 4 - rotation // 8) % 4 for i in range(16))
    queue = [(0, start)]
    best = {start: 0}
    parents = {}
    expanded = 0
    generated = 0
    def result(state, price):
        path = []
        at = state
        while at != start:
            at, insn = parents[at]
            path.append(insn)
        return {"status": "found", "cost": price, "steps": path[::-1],
                "output": state[:-1].index(target), "stored_states": len(best)}
    while queue:
        price, state = heapq.heappop(queue)
        if best[state] != price:
            continue
        if target in state[:-1] and state[-1] == sarb:
            return result(state, price)
        if price == limit:
            continue
        expanded += 1
        for cost, insn, new in transitions(state, rotation):
            total = price + cost
            generated += 1
            if total == limit:
                # Boundary states need no expansion. Check goals without storing
                # millions of dead-end maps. A found boundary result is a witness,
                # not by itself a proof that smaller budgets have no result.
                if target in new[:-1] and new[-1] == sarb:
                    parents[new] = (state, insn)
                    return result(new, total)
                continue
            if total <= limit and total < best.get(new, limit + 1):
                best[new] = total
                parents[new] = (state, insn)
                heapq.heappush(queue, (total, new))
    return {"status": "no_sequence_in_grammar", "stored_states": len(best), "expanded": expanded,
            "generated_transitions": generated}


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--rotate", type=int, choices=[8, 16], default=8)
    p.add_argument("--budget", type=int, default=3)
    p.add_argument("--sar-bytes", type=int, choices=[4, 12], default=4)
    p.add_argument("--registers", type=int, choices=[2, 3], default=2)
    args = p.parse_args()
    t = time.monotonic()
    result = search(args.rotate, args.budget, args.sar_bytes, args.registers)
    result.update(rotation=args.rotate, budget=args.budget, initial_and_final_sar_bytes=args.sar_bytes,
                  registers=args.registers,
                  seconds=round(time.monotonic()-t, 3))
    print(json.dumps(result, indent=2))
