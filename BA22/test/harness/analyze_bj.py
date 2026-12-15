#!/usr/bin/env python3
"""Analyze bt.j target conventions against firmware instruction boundaries."""
import re

lines = open('v135-objdump.txt').read().splitlines()
insn_addr = set()
bj = []

addr_re = re.compile(r'^\s*([0-9a-f]+):\t')
for ln in lines:
    m = addr_re.match(ln)
    if not m:
        continue
    a = int(m.group(1), 16)
    parts = ln.split('\t')
    if len(parts) < 3:
        continue
    rawhex = parts[1].strip()
    raw = bytes.fromhex(rawhex.replace(' ', ''))
    insn_addr.add(a)
    mnem_part = parts[2].strip()
    if mnem_part.startswith('b.j ') or mnem_part.startswith('bt.j '):
        try:
            tgt = int(mnem_part.split()[-1], 16)
            if tgt >= (1 << 63):
                tgt -= (1 << 64)
            bj.append((a, raw, tgt))
        except ValueError:
            pass

def reverse10(v):
    r = 0
    for i in range(10):
        if (v >> i) & 1:
            r |= 1 << (9 - i)
    return r

def sext10(v):
    return v - 1024 if v & 0x200 else v

stats = {'A': 0, 'B': 0, 'C': 0}
inrange = {'A': 0, 'B': 0, 'C': 0}
total = len(bj)
code_lo, code_hi = min(insn_addr), max(insn_addr)
samples = []
for a, raw, disp in bj:
    W = int.from_bytes(raw[:2], 'big')
    T = sext10(reverse10(W & 0x3FF))
    convA = a + T        # binutils display convention
    convB = a + 2 - T    # ESIL with pc = insn addr
    convC = a + 4 - T    # ESIL with pc = next insn
    for name, t in (('A', convA), ('B', convB), ('C', convC)):
        if code_lo <= t <= code_hi:
            inrange[name] += 1
        if t in insn_addr:
            stats[name] += 1
    if len(samples) < 10:
        samples.append((a, T, convA, convB, convC))

print(f"total b.j: {total}")
print(f"code range: 0x{code_lo:x} - 0x{code_hi:x}  ({len(insn_addr)} insns)")
print(f"targets in code range:       A={inrange['A']}  B={inrange['B']}  C={inrange['C']}")
print(f"targets on insn boundaries:  A={stats['A']} ({100*stats['A']//max(total,1)}%)  "
      f"B={stats['B']} ({100*stats['B']//max(total,1)}%)  C={stats['C']} ({100*stats['C']//max(total,1)}%)")
print()
print("samples: addr T convA convB convC")
for a, T, ca, cb, cc in samples:
    print(f"  0x{a:06x} T={T:6d}  A=0x{ca & 0xffffffff:08x} B=0x{cb & 0xffffffff:08x} C=0x{cc & 0xffffffff:08x}")
