#!/usr/bin/env python3
"""Statistical validation of the group-4 encoding model vs g4win ground truth.

Model (from binutils ba-isa-ba2.c + pyba2 LetterCodes + empirical checks):
  beqi/bnei/bgesi/bgtsi/blesi/bltsi: 0x40-0x45  rB=bits12..8, E=rev3(bits15..13),
      target = addr + sext8(rev8(byte2))
  bn.j:        0x46  Z=bits15..0, target = addr + sext16(rev16(Z))
  bf/bnf/bo/bno/bc/bnc: 0x47 + bits15..12 = 2..7, S=bits11..0,
      target = addr + sext12(rev12(S))
  entri/reti/rtnei: 0x47 + 1010/1011/1100, F=rev4(bits11..8), N=rev8(byte2)
  return/jalr/jr: 0x47 1101 + bits9..8 = 00/01/10 (jalr/jr rA=bits7..3)
  b.jal:       0x48-0x4B (bits19..18=10), s=bits17..0,
      target = addr + sext18(rev18(s))
"""
import json
from collections import Counter

def rev(bits, v):
    r = 0
    for i in range(bits):
        if v & (1 << i):
            r |= 1 << (bits - 1 - i)
    return r

def sext(v, bits):
    return v - (1 << bits) if v & (1 << (bits - 1)) else v

recs = json.load(open('/tmp/ba2-test/g4win-objdump.json'))

stats = Counter()
bad = []
neg_targets = Counter()
jal_samples = []

for r in recs:
    mn, ops, addr = r['mnemonic'], r['ops'], r['addr']
    b = [int(x, 16) for x in r['bytes']]
    if mn == '.word':
        stats['hole'] += 1
        continue
    ok = None   # None = model not applicable yet
    if mn in ('b.beqi', 'b.bnei', 'b.bgesi', 'b.bgtsi', 'b.blesi', 'b.bltsi'):
        if len(b) != 3 or not (0x40 <= b[0] <= 0x45):
            ok = False
        else:
            E = rev(3, (b[1] >> 5) & 7)
            rB = b[1] & 0x1F
            P = sext(rev(8, b[2]), 8)
            tgt = addr + P
            exp = 'r%d,0x%x,0x%x' % (rB, E, tgt)
            ok = (ops.replace(' ', '') == exp)
            if P < 0:
                neg_targets[mn] += 1
    elif mn == 'b.j':
        if len(b) != 3 or b[0] != 0x46:
            ok = False
        else:
            Z = sext(rev(16, (b[1] << 8) | b[2]), 16)
            tgt = addr + Z
            ok = (ops.replace(' ', '') == '0x%x' % tgt)
            if Z < 0:
                neg_targets[mn] += 1
    elif mn in ('b.bf', 'b.bnf', 'b.bo', 'b.bno', 'b.bc', 'b.bnc'):
        if len(b) != 3 or b[0] != 0x47 or not (2 <= (b[1] >> 4) <= 7):
            ok = False
        else:
            S = sext(rev(12, ((b[1] & 0x0F) << 8) | b[2]), 12)
            tgt = addr + S
            ok = (ops.replace(' ', '') == '0x%x' % tgt)
            if S < 0:
                neg_targets[mn] += 1
    elif mn in ('b.entri', 'b.reti', 'b.rtnei'):
        if len(b) != 3 or b[0] != 0x47 or (b[1] >> 4) not in (10, 11, 12):
            ok = False
        else:
            F = rev(4, b[1] & 0x0F)
            N = rev(8, b[2])
            ok = (ops.replace(' ', '') == '0x%x,0x%x' % (F, N))
    elif mn == 'b.return':
        ok = (len(b) == 3 and b[0] == 0x47 and (b[1] >> 4) == 13
              and (b[1] & 3) == 0 and ops == '')
    elif mn in ('b.jalr', 'b.jr'):
        want = 1 if mn == 'b.jalr' else 2
        if len(b) != 3 or b[0] != 0x47 or (b[1] >> 4) != 13 or (b[1] & 3) != want:
            ok = False
        else:
            rA = (b[2] >> 3) & 0x1F
            ok = (ops.replace(' ', '') == 'r%d' % rA)
    elif mn == 'b.jal':
        if len(b) != 3 or not (0x48 <= b[0] <= 0x4B):
            ok = False
        else:
            s = sext(rev(18, ((b[0] & 3) << 16) | (b[1] << 8) | b[2]), 18)
            tgt = addr + s
            ok = (ops.replace(' ', '') == '0x%x' % tgt)
            if s < 0:
                neg_targets[mn] += 1
            if len(jal_samples) < 6:
                jal_samples.append((addr, r['bytes'], s, tgt, ops))
    stats[(mn, 'OK' if ok else 'BAD')] += 1
    if not ok and len(bad) < 25:
        bad.append((addr, mn, r['bytes'], ops))

print("== per-mnemonic OK/BAD ==")
for k in sorted(stats, key=str):
    print("  %-22s %d" % (str(k), stats[k]))
print("\nnegative-displacement records seen:", dict(neg_targets))
print("\nb.jal samples (addr, bytes, s, computed target, objdump):")
for s in jal_samples:
    print("  0x%-6x %-14s s=%-7d tgt=0x%-6x objdump=%s" % s)
if bad:
    print("\nfirst BAD records:")
    for a, mn, by, ops in bad:
        print("  0x%-6x %-8s %s ops=%s" % (a, mn, ' '.join(by), ops))