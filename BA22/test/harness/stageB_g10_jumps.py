#!/usr/bin/env python3
"""Stage B: jump-family z-field formula test.
Hypothesis: z = 32 bits (token bits 16..47), LSB-first assembly;
display = (PC + z) & 0xFFFFFFFF for REL letters (z), raw sext for ja (g).
Reports per-mnemonic deltas where the hypothesis fails.
"""
import json
from collections import defaultdict

recs = json.load(open('/tmp/ba2-test/g10win-objdump.json'))

def bits(bs):
    out = []
    for v in bs:
        for k in range(7, -1, -1):
            out.append((v >> k) & 1)
    return out

def lsb(chars):
    v = 0
    for i, c in enumerate(chars):
        if c:
            v |= 1 << i
    return v

def sext(v, n):
    return v - (1 << n) if v & (1 << (n - 1)) else v

REL = {'b.j', 'b.jal', 'b.jma', 'b.jmal', 'b.sma', 'b.casewi', 'b.bf', 'b.bnf',
       'b.lma'}
RAW = {'b.ja'}

stats = defaultdict(lambda: [0, 0])
deltas = defaultdict(list)
for r in recs:
    mn = r['mnemonic']
    if mn not in REL and mn not in RAW:
        continue
    bs = bytes(int(x, 16) for x in r['bytes'])
    if mn == 'b.ja':
        g = lsb(bits(bs)[16:48])
        pred = sext(g, 32)
    else:
        z = lsb(bits(bs)[16:48])
        pred = (r['addr'] + z) & 0xFFFFFFFF
    otok = r['ops'].split(',')[-1].strip()
    if otok.startswith('-'):
        disp = -int(otok[1:], 16)
    else:
        disp = int(otok, 16)
    if (pred & 0xFFFFFFFF) == (disp & 0xFFFFFFFF):
        stats[mn][0] += 1
    else:
        stats[mn][1] += 1
        deltas[mn].append((hex(r['addr']), ' '.join(r['bytes']),
                           hex(pred & 0xFFFFFFFF), hex(disp & 0xFFFFFFFF),
                           hex((disp - pred) & 0xFFFFFFFF)))

for mn in sorted(stats):
    ok, bad = stats[mn]
    print("%-10s ok=%d bad=%d" % (mn, ok, bad))
    for d in deltas[mn][:4]:
        print("    @%s %s pred=%s disp=%s delta=%s" % d)