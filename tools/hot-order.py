#!/usr/bin/env python3
"""Writes a linker section-ordering file that puts the code a packet runs through first and together.

    tools/hot-order.py build/esp32p4-ltegw.map pf.log > components/ltegw_rs/hot.ld

`pf.log` holds the `pf:` lines of a `make build PROF=1` image under load (see components/ltegw_rs/profile.c): for
each core, how often the profile's timer found it in each 128 bytes of code. The link map of that same image says
which input section each address belongs to. Sections that either core was sampled in are listed, most sampled
first: those only the gateway's core runs, those both run, those only the cipher worker's core runs. Each core's
instruction cache holds 16 KB in four ways, so code that is contiguous does not push itself out, and code strewn
over the image does: the same source measured a tenth faster or slower by where the linker happened to put it.

Rust's mangled names carry a hash of the crate's build settings, which differ between the profiling and the product
image, so those are written as wildcards.
"""
import os, re, sys, collections
mp, log = sys.argv[1], sys.argv[2]
floor = float(sys.argv[3]) if len(sys.argv) > 3 else 1.0
DENSITY = os.environ.get('HOT_DENSITY') == '1'
OUT = {'.flash.text': (0x40000000, 0x4fc00000), '.iram0.text': (0x4ff00000, 0x50000000)}
secs = []  # (addr, size, output section, input section, object)
out = None; name = None
for l in open(mp, errors='replace'):
    m = re.match(r'^(\.[\w.]+)\s+0x[0-9a-f]+\s+0x[0-9a-f]+\s*$', l)
    if m or re.match(r'^\.[\w.]+\s*$', l):
        out = (m.group(1) if m else l.strip()) if (m.group(1) if m else l.strip()) in OUT else None
        continue
    if out is None: continue
    m = re.match(r'^ (\.[^\s]+)\s*$', l)
    if m: name = m.group(1); continue
    m = re.match(r'^ (\.[^\s]+)\s+0x([0-9a-f]+)\s+0x([0-9a-f]+) (\S.*)$', l) or (name and re.match(r'^ ()\s+0x([0-9a-f]+)\s+0x([0-9a-f]+) (\S.*)$', l))
    if m:
        n = m.group(1) or name; a, s = int(m.group(2), 16), int(m.group(3), 16); name = None
        lo, hi = OUT[out]
        if s and lo <= a < hi and (n.startswith('.text') or n.startswith('.iram1')):
            secs.append((a, s, out, n, m.group(4).strip()))
secs.sort()
w = collections.defaultdict(lambda: [0.0, 0.0]); tot = [0, 0]
dump = collections.defaultdict(dict)
for l in open(log):
    m = re.search(r' pf: c(\d)(?: n=(\d+))?(.*)', l)
    if not m: continue
    c = int(m.group(1))
    if m.group(2) is not None: dump[c] = {'n': int(m.group(2)), 'b': {}}
    for a, n in re.findall(r' ([0-9a-f]+):(\d+)', m.group(3)): dump[c]['b'][int(a, 16)] = int(n)
import bisect
starts = [s[0] for s in secs]
for c in (0, 1):
    tot[c] = dump[c]['n']
    for a, n in dump[c]['b'].items():
        size = 256 if (a >> 20) == 0x4fc else 128
        i = max(bisect.bisect_right(starts, a) - 1, 0)
        while i < len(secs) and secs[i][0] < a + size:
            sa, ss = secs[i][0], secs[i][1]
            ov = min(sa + ss, a + size) - max(sa, a)
            if ov > 0: w[i][c] += n * ov / size
            i += 1
def pattern(sec):
    a, s, out, n, obj = sec
    n = re.sub(r'Cs[0-9A-Za-z]+_', 'Cs*_', n)
    m = re.match(r'.*/(lib[^/(]+\.a)\(([^)]+)\)$', obj)
    if n.startswith('.text._R') or not m: return '*(%s)' % n
    return '*%s:%s(%s)' % (m.group(1), m.group(2), n)
groups = {'gateway': [], 'both': [], 'worker': []}
for i, (w0, w1) in w.items():
    h0, h1 = w0 >= floor, w1 >= floor
    if not (h0 or h1): continue
    groups['both' if h0 and h1 else 'gateway' if h1 else 'worker'].append(((w0 + w1) / secs[i][1] if DENSITY else w0 + w1, i))
for out in OUT:
    lines = []; sizes = {}
    for g in ('gateway', 'both', 'worker'):
        sel = [(x, i) for x, i in sorted(groups[g], reverse=True) if secs[i][2] == out]
        sizes[g] = sum(secs[i][1] for _, i in sel)
        if sel: lines.append('    /* %s: %d sections, %d bytes */' % (g, len(sel), sizes[g]))
        seen = set()
        for x, i in sel:
            p = pattern(secs[i])
            if p not in seen: seen.add(p); lines.append('    ' + p)
    print('/* %s: gateway core %d bytes, worker core %d bytes */' % (out, sizes['gateway'] + sizes['both'], sizes['both'] + sizes['worker']), file=sys.stderr)
    if lines: print('%s : {\n%s\n}' % (out, '\n'.join(lines)))
