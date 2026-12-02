#!/usr/bin/env python3
"""Names the functions behind the sampling profile of a `make build PROF=1` image.

    curl -s http://BOARD:9105/log | grep ' pf: ' > pf.log
    tools/profile-names.py build/esp32p4-ltegw.elf pf.log

Each `pf:` line lists code addresses and how often the profile's timer found a core there (see
components/ltegw_rs/profile.c). An address stands for 128 bytes of code in flash and in internal memory, 256 in the
ROM, so short neighbouring functions share a line. Code that runs with interrupts masked is counted where the
mask is lifted, which is why vPortExitCritical ranks high. Needs the ESP-IDF toolchain's nm under ~/.espressif.
"""
import sys, re, subprocess, glob, os, bisect, collections
elf, log = sys.argv[1], sys.argv[2]
nm = sorted(glob.glob(os.path.expanduser('~/.espressif/tools/riscv32-esp-elf/*/riscv32-esp-elf/bin/riscv32-esp-elf-nm')))[-1]
syms = []
for l in subprocess.run([nm, '-n', '-C', elf], capture_output=True, text=True).stdout.splitlines():
    p = l.split(None, 2)
    if len(p) == 3 and p[1] in 'tTwW':
        syms.append((int(p[0], 16), p[2]))
idf = os.environ.get('IDF_PATH', os.path.expanduser('~/esp/esp-idf-v6.1.1'))
for f in glob.glob(os.path.join(idf, 'components/esp_rom/esp32p4/ld/*.ld')):
    for l in open(f):
        m = re.match(r'\s*(?:PROVIDE\s*\(\s*)?(\w+)\s*=\s*(0x4fc[0-9a-fA-F]+)', l)
        if m: syms.append((int(m.group(2), 16), 'ROM:' + m.group(1)))
syms.sort(); addrs = [a for a, _ in syms]
def names(a, size):
    i = max(bisect.bisect_right(addrs, a) - 1, 0); out = []
    while i < len(syms) and syms[i][0] < a + size:
        n = re.sub(r'::h[0-9a-f]{16}$', '', syms[i][1])
        if n not in out and not n.startswith('.L') and not n.startswith('$'): out.append(n)
        i += 1
    return out
dump = 0; cur = {}; tot = {}
def flush():
    global cur, tot
    for c in sorted(cur):
        agg = collections.Counter()
        for a, n in cur[c]:
            ns = names(a, 256 if a >> 16 == 0x4fc0 or (a >> 20) == 0x4fc else 128)
            agg[' / '.join(x[:60] for x in ns[:3]) or hex(a)] += n
        shown = sum(agg.values())
        print(f'--- dump {dump} core {c}: {tot[c]} samples, top buckets cover {100*shown//max(tot[c],1)}%')
        for k, n in agg.most_common(26):
            print(f'  {100*n/tot[c]:5.1f}%  {k}')
    cur, tot = {}, {}
for l in open(log):
    m = re.search(r' pf: c(\d)(?: n=(\d+))?(.*)', l)
    if not m: continue
    c = int(m.group(1))
    if m.group(2) is not None:
        if c == 0 and cur: flush(); dump += 1
        tot[c] = int(m.group(2)); cur[c] = []
    for a, n in re.findall(r' ([0-9a-f]+):(\d+)', m.group(3)):
        cur[c].append((int(a, 16), int(n)))
flush()
