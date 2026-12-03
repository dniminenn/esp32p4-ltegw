#!/usr/bin/env python3
"""Meet-in-the-middle search for ChaCha row turns, modulo common lane order.

Four state registers, no scratch; zip/unzip32, same-register src.q and SAR_BYTES
writes. All token mappings are exact and every state retains all 16 input words.
"""
import itertools
import json


def transitions(state, reverse=False):
    rows, sar = state[:4], state[4]
    for i in range(4):
        updated = list(rows)
        n = -sar if reverse else sar
        n %= 4
        updated[i] = rows[i][n:] + rows[i][:n]
        yield (*updated, sar), f"src q{i},q{i},q{i}"
    for a, b in itertools.permutations(range(4), 2):
        for name in ("zip", "unzip"):
            actual = ("unzip" if name == "zip" else "zip") if reverse else name
            x, y = rows[a], rows[b]
            if actual == "zip":
                joined = tuple(v for pair in zip(x, y) for v in pair)
                first, second = joined[:4], joined[4:]
            else:
                joined = x + y
                first, second = joined[::2], joined[1::2]
            updated = list(rows)
            updated[a], updated[b] = first, second
            yield (*updated, sar), f"{name}.32 q{a},q{b}"
    for new in (1, 2, 3):
        if new != sar:
            yield (*rows, new), f"SAR_BYTES={4 * (sar if reverse else new)}"


def search(budget=4, initial_sar=1, final_sar=3):
    initial = (*(tuple(range(4*r, 4*r+4)) for r in range(4)), initial_sar)
    forward = {initial: []}
    frontier = [initial]
    for _ in range(budget // 2):
        next_frontier = []
        for state in frontier:
            for nxt, instruction in transitions(state):
                if nxt not in forward:
                    forward[nxt] = forward[state] + [instruction]
                    next_frontier.append(nxt)
        frontier = next_frontier
    backwards = {}
    for common in itertools.permutations(range(4)):
        goal = (*(tuple(4*r + (i+r) % 4 for i in common) for r in range(4)), final_sar)
        backwards[goal] = ([], common)
    frontier = list(backwards)
    for depth in range(budget - budget // 2 + 1):
        next_frontier = []
        for state in frontier:
            tail, common = backwards[state]
            if state in forward:
                return {"status": "found", "steps": forward[state] + tail,
                        "common_lane_order": common, "budget": budget}
            if depth == budget - budget // 2:
                continue
            for previous, instruction in transitions(state, reverse=True):
                if previous not in backwards:
                    backwards[previous] = ([instruction] + tail, common)
                    next_frontier.append(previous)
        frontier = next_frontier
    return {"status": "no_sequence_in_grammar", "budget": budget,
            "forward_states": len(forward), "backward_states": len(backwards)}


if __name__ == "__main__":
    print(json.dumps({"shorter": search(4), "positive_control": search(5)}, indent=2))
