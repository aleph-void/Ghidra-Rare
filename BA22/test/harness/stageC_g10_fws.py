#!/usr/bin/env python3
"""Stage C: verify group-10 f.*.s (fw.beq/bne/bge/bgt.s) vs ground truth.

Resolved model (from ba-isa-ba2.c table + ba-dis.c OPTYPE_REL path):
  byte0 = 0xa6; selector = token bits 8..9 (byte1 bits 7-6):
    00 -> f.beq.s  01 -> f.bne.s  10 -> f.bge.s  11 -> f.bgt.s
  rA = bits 10..14 natural MSB-first (first pattern char = MSB)
  rB = bits 15..19 natural MSB-first
  u  = bits 20..47, 28-bit, bit j = pattern char j (first char = LSB),
       sign-extended from bit 27 (OPTYPE_SIG), OPTYPE_REL
  display = (PC + u) & 0xFFFFFFFF   [ba-dis.c: memaddr + (op << shift)]
Same u field/convention as the bw.b* branch family (stageA, 517/517).
"""
import json

recs = json.load(open('/tmp/ba2-test/g10win-objdump.json'))

SEL = {0: 'f.beq.s', 1: 'f.bne.s', 2: 'f.bge.s', 3: 'f.bgt.s'}

def bits48(bs):
    out = []
    for v in bs:
        for k in range(7, -1, -1):
            out.append((v >> k) & 1)
    return out

def msb_first(chars):
    v = 0
    for c in chars:
        v = (v << 1) | c
    return v

def lsb_first(chars):
    v = 0
    for i, c in enumerate(chars):
        if c:
            v |= 1 << i
    return v

def sext(v, n):
    return v - (1 << n) if v & (1 << (n - 1)) else v

ok = bad = 0
badex = []
for r in recs:
    bs = bytes(int(x, 16) for x in r['bytes'])
    if bs[0] != 0xa6:
        continue
    b = bits48(bs)
    sel = (b[8] << 1) | b[9]
    mn = SEL[sel]
    ra = msb_first(b[10:15])
    rb = msb_first(b[15:20])
    off = sext(lsb_first(b[20:48]), 28)
    tgt = (r['addr'] + off) & 0xFFFFFFFF
    exp_ops = "r%d,r%d,0x%x" % (ra, rb, tgt)
    got_ops = r['ops'].replace(' ', '')
    if r['mnemonic'] == mn and got_ops == exp_ops:
        ok += 1
    else:
        bad += 1
        if len(badex) < 10:
            badex.append((hex(r['addr']), ' '.join(r['bytes']),
                          r['mnemonic'], r['ops'], '->', mn, exp_ops))

print("f.*.s family: ok=%d bad=%d" % (ok, bad))
for e in badex:
    print("  ", e)