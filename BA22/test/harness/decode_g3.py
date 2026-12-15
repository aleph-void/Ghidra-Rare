#!/usr/bin/env python3
"""Group-3 decode model (binutils ba-isa-ba2.c lines 136-174 = pyba2 identical).
Validates against all 32,639 objdump ground-truth records."""
import json, sys

FW = open('/tmp/kwatch-v135-extracted','rb').read()

def rev8(b):
    r = 0
    for i in range(8):
        if b & (1 << i): r |= 1 << (7 - i)
    return r

def decode(t):  # t = 24-bit MSB-first token
    grp = (t >> 20) & 0xF
    if grp != 3: return None
    sub2 = (t >> 18) & 3
    b = lambda hi, lo: (t >> lo) & ((1 << (hi - lo + 1)) - 1)
    rA = b(12, 8); rB = b(7, 3)
    if sub2 == 0:
        rD = b(17, 13)
        return ('b.addi', 'r%d,r%d,%d' % (rD, rA, rev8(t & 0xFF) - (0x100 if rev8(t & 0xFF) >= 0x80 else 0)))
    if sub2 == 1:
        rD = b(17, 13)
        return ('b.andi', 'r%d,r%d,%d' % (rD, rA, rev8(t & 0xFF)))
    if sub2 == 2:
        rD = b(17, 13)
        return ('b.ori', 'r%d,r%d,%d' % (rD, rA, rev8(t & 0xFF)))
    # sub2 == 3
    hi2 = b(17, 16); mid2 = b(14, 13); low3 = t & 7
    if hi2 in (0, 1):
        op5 = b(17, 13)
        if op5 <= 9:
            rD = rA  # unused
            O = rev8(t & 0xFF); Os = O - 0x100 if O >= 0x80 else O
            mns = ['b.sfeqi','b.sfnei','b.sfgesi','b.sfgeui','b.sfgtsi','b.sfgtui',
                   'b.sflesi','b.sfleui','b.sfltsi','b.sfltui']
            return (mns[op5], 'r%d,%d' % (rA, Os))
        elif op5 <= 15:
            mns = ['b.sfeq','b.sfne','b.sfges','b.sfgeu','b.sfgts','b.sfgtu']
            return (mns[op5 - 10], 'r%d,r%d' % (rA, rB))
        return None
    if hi2 == 2:
        if mid2 == 0:
            mns = ['b.extbz','b.extbs','b.exthz','b.exths','b.ff1','b.clz','b.bitrev','b.swab']
            return (mns[low3], 'r%d,r%d' % (rB, rA))   # rD(bits 7..3), rA
        if mid2 == 1:
            if low3 == 0: return ('bn.mfspr', 'r%d,r%d' % (rB, rA))
            if low3 == 1: return ('bn.mtspr', 'r%d,r%d' % (rA, rB))
            return None
        if mid2 == 2:
            if low3 == 0: return ('b.abs', 'r%d,r%d' % (rB, rA))
            if low3 == 1: return ('b.sqr', 'r%d,r%d' % (rB, rA))
            if low3 == 2: return ('b.sqra', 'r%d,r%d' % (rB, rA))
            return None
        return None
    if hi2 == 3:
        if mid2 == 0: return ('b.casei', 'r%d,%d' % (rA, rev8(t & 0xFF)))
        return None
    return None

def fmt_ops(mn, ops):
    """render decimal immediates as objdump-style hex"""
    parts = ops.split(',')
    out = []
    for p in parts:
        q = p[1:] if p.startswith('-') else p
        if q.isdigit():
            v = int(p)
            out.append(('-' if v < 0 else '') + '0x%x' % abs(v))
        else:
            out.append(p)
    return ','.join(out)

recs = json.load(open('g3win-objdump.json'))
n_match = n_mismatch = n_hole_ok = n_hole_bad = 0
mism = []
for r in recs:
    addr = r['addr']; byt = r['bytes']
    gt_mn, gt_ops = r['mnemonic'], r['ops']
    if gt_mn == '.word':
        # decoder must FAIL on these (read 3 fw bytes anyway)
        t = int.from_bytes(FW[addr:addr+3], 'big')
        d = decode(t)
        if d is None: n_hole_ok += 1
        else:
            n_hole_bad += 1
            if len(mism) < 10: mism.append((addr, byt, '.word (hole)', '', '%s %s' % d))
        continue
    t = int.from_bytes(FW[addr:addr+3], 'big')
    d = decode(t)
    if d is None:
        n_mismatch += 1
        if len(mism) < 20: mism.append((addr, byt, gt_mn, gt_ops, '<UND>') )
        continue
    mn, ops = d
    ops = fmt_ops(mn, ops)
    # objdump prints e.g. "b.addi r3,r1,0x4"; also strip spaces in gt
    gt = (gt_mn, gt_ops.replace(' ', ''))
    got = (mn, ops)
    if gt == got: n_match += 1
    else:
        n_mismatch += 1
        if len(mism) < 20: mism.append((addr, byt, gt_mn, gt_ops, '%s %s' % got))

print("records=%d match=%d mismatch=%d hole_ok=%d hole_bad=%d" %
      (len(recs), n_match, n_mismatch, n_hole_ok, n_hole_bad))
tot = len(recs) - 32
print("non-hole match rate: %.4f%%" % (100.0 * n_match / tot))
for m in mism:
    print("  0x%x %s expected='%s %s' got='%s'" % m)
sys.exit(0 if n_mismatch == 0 and n_hole_bad == 0 else 1)
