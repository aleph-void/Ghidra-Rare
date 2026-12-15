#!/usr/bin/env python3
"""Validate the group-13 encoding model against all GT records.

Model (from ba-isa-ba2.c patterns + letter table):
  sub2 = bitpos 4..5:
    00 (byte0 d0-d3): sel = bitpos 6..9
       sel 0000..1001 -> bg.*ei  B=15..19 I=10..14 U=20..31
       sel 1010..1111 -> bg.*    A=10..14 B=15..19 U=20..31
    01 (byte0 d4-d7): sel = bitpos 6..7 -> jal/j/bf/bnf, t=8..31
    10 (byte0 d8-db): addi D=6..10 A=11..15 Y=16..31
    11 (byte0 dc-df): byte0 must be 0xdc (bitpos6..7=00) else HOLE;
       sel = bitpos 8..9 -> fg.beq.s/bne.s/bge.s/bgt.s A=10..14 B=15..19 U=20..31

  Letter conventions: LSB letters bit-reversed (rev_n); SIG sign-extends
  from the reversed MSB; REL letters display (addr + v) & 0xFFFFFFFF.
"""
import json, re

recs = json.load(open('/tmp/ba2-test/g13win-objdump.json'))

def extract(w, lo, hi):
    """bitpos lo..hi (lo=MSB-most) of 32-bit word w, MSB-first natural order."""
    n = hi - lo + 1
    return (w >> (31 - hi)) & ((1 << n) - 1)

def rev(n, v):
    r = 0
    for i in range(n):
        if (v >> i) & 1:
            r |= 1 << (n - 1 - i)
    return r

def sext(n, v):
    m = 1 << (n - 1)
    return ((v ^ m) - m)

IMM_SEL = {
    0b0000: 'beqi',  0b0001: 'bnei',  0b0010: 'bgesi',  0b0011: 'bgtsi',
    0b0100: 'ble' + 'si',  0b0101: 'bltsi',  0b0110: 'bgeui',  0b0111: 'bgtui',
    0b1000: 'bleui',  0b1001: 'bltui',
}
REG_SEL = {0b1010: 'beq',  0b1011: 'bne',  0b1100: 'bges',
           0b1101: 'bgts',  0b1110: 'bgeu',  0b1111: 'bgtu'}
JMP_SEL = {0b00: 'jal',  0b01: 'j',  0b10: 'bf',  0b11: 'bnf'}
FG_SEL  = {0b00: 'beq.s',  0b01: 'bne.s',  0b10: 'bge.s',  0b11: 'bgt.s'}

def fmt_signed(v):
    return ('-0x%x' % -v) if v < 0 else ('0x%x' % v)

def fmt_addr(v):
    return '0x%x' % v

def predict(r):
    """Return (mnemonic, ops_text) predicted for record r, or None for hole."""
    b = [int(x, 16) for x in r['bytes']]
    assert len(b) == 4, 'hole record?'
    w = (b[0] << 24) | (b[1] << 16) | (b[2] << 8) | b[3]
    addr = r['addr']
    sub2 = extract(w, 4, 5)
    if sub2 == 0b00:
        sel = extract(w, 6, 9)
        if sel in IMM_SEL:
            mn = 'b.' + IMM_SEL[sel]
            iB = extract(w, 15, 19)
            iI = extract(w, 10, 14)
            iU = extract(w, 20, 31)
            vI = sext(5, rev(5, iI))
            vU = sext(12, rev(12, iU))
            tU = (addr + vU) & 0xFFFFFFFF
            return mn, 'r%d,%s,%s' % (iB, fmt_signed(vI), fmt_addr(tU))
        mn = 'b.' + REG_SEL[sel]
        iA = extract(w, 10, 14)
        iB = extract(w, 15, 19)
        iU = extract(w, 20, 31)
        vU = sext(12, rev(12, iU))
        tU = (addr + vU) & 0xFFFFFFFF
        return mn, 'r%d,r%d,%s' % (iA, iB, fmt_addr(tU))
    if sub2 == 0b01:
        sel = extract(w, 6, 7)
        mn = 'b.' + JMP_SEL[sel]
        it = extract(w, 8, 31)
        vt = sext(24, rev(24, it))
        tt = (addr + vt) & 0xFFFFFFFF
        return mn, fmt_addr(tt)
    if sub2 == 0b10:
        iD = extract(w, 6, 10)
        iA = extract(w, 11, 15)
        iY = extract(w, 16, 31)
        vY = sext(16, rev(16, iY))
        return 'b.addi', 'r%d,r%d,%s' % (iD, iA, fmt_signed(vY))
    # sub2 == 0b11
    if b[0] != 0xdc:
        return None  # hole
    sel = extract(w, 8, 9)
    mn = 'f.' + FG_SEL[sel]
    iA = extract(w, 10, 14)
    iB = extract(w, 15, 19)
    iU = extract(w, 20, 31)
    vU = sext(12, rev(12, iU))
    tU = (addr + vU) & 0xFFFFFFFF
    return mn, 'r%d,r%d,%s' % (iA, iB, fmt_addr(tU))

def norm(s):
    return re.sub(r'\s+', '', s)

n_ok = n_bad = n_hole_ok = n_hole_bad = 0
bads = []
for r in recs:
    gt_mn, gt_ops = r['mnemonic'], r['ops']
    if gt_mn == '.word':
        p = None
    else:
        p = predict(r)
    if gt_mn == '.word':
        if p is None:
            n_hole_ok += 1
        else:
            n_hole_bad += 1
            if len(bads) < 10: bads.append((r, 'predicted %s %s but GT hole' % p))
        continue
    if p is None:
        n_hole_bad += 1
        if len(bads) < 10: bads.append((r, 'GT %s %s but predicted hole' % (gt_mn, gt_ops)))
        continue
    mn, ops = p
    if norm(mn) == norm(gt_mn) and norm(ops) == norm(gt_ops):
        n_ok += 1
    else:
        n_bad += 1
        if len(bads) < 10:
            bads.append((r, 'GT=%s %s  pred=%s %s' % (gt_mn, gt_ops, mn, ops)))

print('records=%d ok=%d bad=%d hole_ok=%d hole_bad=%d' %
      (len(recs), n_ok, n_bad, n_hole_ok, n_hole_bad))
for r, why in bads:
    print('  0x%x %s -> %s' % (r['addr'], ' '.join(r['bytes']), why))