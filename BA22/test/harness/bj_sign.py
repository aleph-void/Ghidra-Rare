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
Ts = []
for ln in lines:
    m = addr_re.match(ln)
    if not m: continue
    parts = ln.split('\t')
    if len(parts) < 3: continue
    raw = bytes.fromhex(parts[1].strip().replace(' ', ''))
    mn = parts[2].strip()
    if mn.startswith('b.j ') or mn.startswith('bt.j '):
        a = int(m.group(1), 16)
        W = int.from_bytes(raw[:2], 'big')
        Ts.append((a, sext10(reverse10(W & 0x3FF))))
neg = sum(1 for _, t in Ts if t < 0)
pos = sum(1 for _, t in Ts if t > 0)
zero = sum(1 for _, t in Ts if t == 0)
print(f"b.j count={len(Ts)}  T<0: {neg}  T>0: {pos}  T=0: {zero}")
print(f"T range: [{min(t for _,t in Ts)}, {max(t for _,t in Ts)}]")
# forward-jump check: for T>0, how often is convA target > addr (forward)?
# and for T<0, convA target < addr?
import collections
fwdA = sum(1 for a,t in Ts if t>0 and a+t > a)
print(f"T>0 with convA forward: {fwdA}/{pos}")
# histogram of |T| for negatives
hist = collections.Counter()
for _, t in Ts:
    if t < 0: hist[min(-t // 64, 15)] += 1
print("negative |T| histogram (64-byte buckets):", dict(sorted(hist.items())))
