#!/usr/bin/env python3
"""Empirical group-9 encoding model test vs objdump ground truth.

Candidate model (binutils 0x9 table + crosstab of g9win records):
  48-bit MSB-first token; bits 47..44 = 1001; sub2 = bits 43..42.
  sub2=0 (byte0 0x90..0x93): b.addi  rD,rA,g   g = rev32(bits 31..0) SIGNED
  sub2=1 (byte0 0x94..0x97): b.andi  rD,rA,h   h = rev32(bits 31..0) UNSIGNED
                             (DUNSIG); h == 0x7fffffff prints as the
                             f.abs.s equiv alias (rD,rA, no immediate).
  sub2=2 (byte0 0x98..0x9B): b.ori   rD,rA,h   (same h semantics)
  sub2=3 (byte0 0x9C..0x9F): compare family, rA=bits 36..32, g SIGNED.
      sel4 = bits 41..38 (binutils strings carry a trailing '-' at bit
      37 -> predicted WILD; this model tests that):
        6 b.sfeqi  7 b.sfnei  8 b.sfgesi  9 b.sfgeui  A b.sfgtsi
        B b.sfgtui C b.sflesi D b.sfleui  E b.sfltsi F b.sfltui
      sel4 <= 5 -> HOLE (1-byte .word fallback).
  Registers: rD = bits 41..37 (addi/andi/ori only), rA = bits 36..32.
"""
import json, re
from collections import Counter

recs = json.load(open('/tmp/ba2-test/g9win-objdump.json'))
fw = open('/tmp/kwatch-v135-extracted', 'rb').read()

SEL = {6: 'b.sfeqi', 7: 'b.sfnei', 8: 'b.sfgesi', 9: 'b.sfgeui',
       10: 'b.sfgtsi', 11: 'b.sfgtui', 12: 'b.sflesi', 13: 'b.sfleui',
       14: 'b.sfltsi', 15: 'b.sfltui'}
SIMM = {0: 'b.addi', 1: 'b.andi', 2: 'b.ori'}
HEX = re.compile(r'(-?0x[0-9a-f]+)')

def bits(tok, hi, lo):
    return (tok >> lo) & ((1 << (hi - lo + 1)) - 1)

def rev(v, n):
    r = 0
    for i in range(n):
        if v & (1 << i): r |= 1 << (n - 1 - i)
    return r

def sext(v, n):
    m = 1 << (n - 1)
    return ((v ^ m) - m) & 0xFFFFFFFF

n_ok = 0
bad = []
holes_pred_ok = 0
holes_pred_bad = []
decoded_in_hole_pred = []
odd_sel = Counter()   # sel5 odd counts per compare mnemonic (bit37 wildness)
even_sel = Counter()
neg_g = Counter()     # negative signed-g prints per mnemonic
big_h = Counter()     # h >= 0x80000000 (proves unsigned display)
neg_h = Counter()     # h printed with '-' (would falsify unsigned)
fabs = 0
fabs_ok = 0

for r in recs:
    addr = r['addr']
    bts = r['bytes']
    mn, ops = r['mnemonic'], r['ops']
    if len(bts) == 1 and mn == '.word':
        # hole record: re-read 6 bytes from the image
        win = [fw[addr + i] for i in range(6)]
        t = 0
        for i in range(6): t = (t << 8) | win[i]
        sub2 = bits(t, 43, 42)
        sel4 = bits(t, 41, 38)
        if sub2 == 3 and sel4 <= 5:
            holes_pred_ok += 1
        else:
            holes_pred_bad.append((hex(addr), sub2, sel4))
        continue
    if len(bts) != 6:
        bad.append((hex(addr), 'length %d' % len(bts), mn))
        continue
    t = 0
    for i in range(6): t = (t << 8) | int(bts[i], 16)
    grp = bits(t, 47, 44)
    sub2 = bits(t, 43, 42)
    rD = bits(t, 41, 37)
    rA = bits(t, 36, 32)
    of = bits(t, 31, 0)
    err = None
    if grp != 9:
        err = 'grp=%d' % grp
    elif sub2 <= 2:
        exp_mn = SIMM[sub2]
        g = rev(of, 32)
        if mn == 'f.abs.s':
            # equiv alias: andi with h == 0x7fffffff
            fabs += 1
            if (sub2 == 1 and g == 0x7fffffff
                    and ops == 'r%d,r%d' % (rD, rA)):
                fabs_ok += 1
            else:
                err = 'f.abs.s mismatch: sub2=%d g=%#x ops=%s' % (sub2, g, ops)
        elif mn == exp_mn:
            m = HEX.search(ops)
            want = 'r%d,r%d,%s' % (rD, rA,
                     ('0x%x' % g) if sub2 >= 1 else ('%#x' % sext(g, 32)
                      if sext(g, 32) < 0x80000000 else '-0x%x' % (0x100000000 - sext(g, 32))))
            # signedness bookkeeping
            sv = sext(g, 32)
            if sub2 == 0:
                if sv >= 0x80000000: neg_g[mn] += 1
            else:
                if g >= 0x80000000: big_h[mn] += 1
                if ops.startswith('r%d,r%d,-' % (rD, rA)): neg_h[mn] += 1
            if m is None or ops != want:
                err = 'ops=%s want=%s' % (ops, want)
        else:
            err = 'mn=%s want=%s' % (mn, exp_mn)
    elif sub2 == 3:
        sel4 = bits(t, 41, 38)
        sel5 = bits(t, 41, 37)
        exp_mn = SEL.get(sel4)
        g = rev(of, 32)
        if exp_mn is None:
            decoded_in_hole_pred.append((hex(addr), sel4))
        elif mn != exp_mn:
            err = 'mn=%s want=%s (sel4=%d)' % (mn, exp_mn, sel4)
        else:
            if sel5 & 1: odd_sel[mn] += 1
            else: even_sel[mn] += 1
            m = HEX.search(ops)
            want_rA = 'r%d,' % rA
            sv = sext(g, 32)
            if sv >= 0x80000000:
                want = '%s-0x%x' % (want_rA, 0x100000000 - sv)
                neg_g[mn] += 1
            else:
                want = '%s%#x' % (want_rA, sv)
            if m is None or ops != want:
                err = 'ops=%s want=%s' % (ops, want)
    if err:
        bad.append((hex(addr), err, mn, ' '.join(bts)))
    else:
        n_ok += 1

print("decoded records checked: %d  ok: %d  bad: %d" % (n_ok + len(bad), n_ok, len(bad)))
for b in bad[:12]:
    print("  BAD", b)
print("holes: pred_ok=%d pred_bad=%d" % (holes_pred_ok, len(holes_pred_bad)))
for h in holes_pred_bad[:8]:
    print("  HOLE-BAD", h)
print("decoded records inside hole predicate (must be 0): %d" % len(decoded_in_hole_pred))
for h in decoded_in_hole_pred[:8]:
    print("  IN-PRED", h)
print("f.abs.s: %d/%d ok" % (fabs_ok, fabs))
print("bit37 wildness (odd/even sel5 per compare mnemonic):")
for mn in sorted(set(list(odd_sel) + list(even_sel))):
    print("  %-9s odd=%d even=%d" % (mn, odd_sel[mn], even_sel[mn]))
print("negative signed-g prints:", dict(neg_g))
print("h >= 0x80000000 (unsigned display proof):", dict(big_h))
print("h printed with '-' (must be empty):", dict(neg_h))