#!/usr/bin/env python3
import re
lines = open('v135-objdump.txt').read().splitlines()
addr_re = re.compile(r'^\s*([0-9a-f]+):\t')
def reverse10(v):
    r = 0
    for i in range(10):
        if (v >> i) & 1: r |= 1 << (9 - i)
    return r
def sext10(v): return v - 1024 if v & 0x200 else v
# build addr -> (mnemonic line) map
disasm = {}
for ln in lines:
    m = addr_re.match(ln)
    if not m: continue
    parts = ln.split('\t')
    if len(parts) < 3: continue
    disasm[int(m.group(1), 16)] = (parts[1].strip(), parts[2].strip())
zeros = []
for a, (raw, mn) in disasm.items():
    if mn.startswith('b.j ') or mn.startswith('bt.j '):
        W = int.from_bytes(bytes.fromhex(raw.replace(' ', ''))[:2], 'big')
        if sext10(reverse10(W & 0x3FF)) == 0:
            zeros.append(a)
zeros.sort()
print(f"T=0 b.j count: {len(zeros)}; first 10 with context:")
for a in zeros[:10]:
    print(f"  --- at 0x{a:x} ---")
    for off in range(-6, 10):
        aa = a + off * 2
        if aa in disasm:
            mark = ">>" if aa == a else "  "
            print(f"  {mark} 0x{aa:x}: {disasm[aa][0]:12s} {disasm[aa][1]}")
