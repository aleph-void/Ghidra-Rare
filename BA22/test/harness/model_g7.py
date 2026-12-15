#!/usr/bin/env python3
"""Empirical group-7 encoding model test vs objdump ground truth.

Candidate model (binutils 0x7 table + crosstab of g7win records):
  bits 23..20 = 0111; sub2 = bits 19..18; sel3 = bits 2..0.
  sub2=0 (byte0 0x70..0x73): bits 17..16 WILD; sel3 0..3 ->
      f.add.s/f.sub.s/f.mul.s/f.div.s (rD=17..13, rA=12..8, rB=7..3);
      sel3 4..7 = HOLE.
  sub2=1 (byte0 0x74..0x77): sel3 0..6 -> b.adds/b.subs/b.xaadd/
      b.xcmpxchg/b.max/b.min/b.lim (rD,rA,rB); b.neg = subs encoding
      with rA=0 (prints rD,rB). sel3 7 = HOLE.
  sub2=2 (byte0 0x78..0x7B): sel2 = bits 1..0 (bit 2 WILD):
      0 -> b.slls (rD,rA,rB); 1 -> b.sllis (rD,rA,H=rev5(7..3) unscaled);
      bits 1..0 in {2,3} = HOLE.
  sub2=3 (byte0 0x7C..0x7F): bits 17..16 must be 10 (fixed), bit 13 = 0,
      bits 15..14 WILD: sel3 0 -> f.ftoi.s (rD=bits 7..3!, rA=12..8);
      sel3 1 -> f.itof.s (same slots, absent from V135).
      anything else = HOLE.
"""
import json, re

recs = json.load(open('/tmp/ba2-test/g7win-objdump.json'))
fw = open('/tmp/kwatch-v135-extracted', 'rb').read()

F0 = {0: 'f.add.s', 1: 'f.sub.s', 2: 'f.mul.s', 3: 'f.div.s'}
S1 = {0: 'b.adds', 1: 'b.subs', 2: 'b.xaadd', 3: 'b.xcmpxchg',
      4: 'b.max', 5: 'b.min', 6: 'b.lim'}
REG3 = re.compile(r'^r(\d+),r(\d+),r(\d+)$')
REG2 = re.compile(r'^r(\d+),r(\d+)$')
REGH = re.compile(r'^r(\d+),r(\d+),(-?0x[0-9a-f]+)$')

def bits(tok, hi, lo):
    return (tok >> lo) & ((1 << (hi - lo + 1)) - 1)

def rev(v, n):
    r = 0
    for i in range(n):
        if v & (1 << i): r |= 1 << (n - 1 - i)
    return r

def expected(bytes_):
    """returns (mn, ops) or None if hole"""
    tok = 0
    for b in bytes_: tok = (tok << 8) | int(b, 16)
    sub2 = bits(tok, 19, 18)
    rD, rA, rB = bits(tok,17,13), bits(tok,12,8), bits(tok,7,3)
    sel3 = bits(tok, 2, 0)
    if sub2 == 0:
        if sel3 >= 4: return None
        return F0[sel3], 'r%d,r%d,r%d' % (rD, rA, rB)
    if sub2 == 1:
        if sel3 == 7: return None
        if sel3 == 1 and rA == 0:
            return 'b.neg', 'r%d,r%d' % (rD, rB)
        return S1[sel3], 'r%d,r%d,r%d' % (rD, rA, rB)
    if sub2 == 2:
        sel2 = bits(tok, 1, 0)
        if sel2 == 0:
            return 'b.slls', 'r%d,r%d,r%d' % (rD, rA, rB)
        if sel2 == 1:
            H = rev(bits(tok, 7, 3), 5)
            return 'b.sllis', 'r%d,r%d,0x%x' % (rD, rA, H)
        return None
    # sub2 == 3
    if bits(tok, 17, 16) != 2: return None
    if bits(tok, 13, 13) != 0: return None
    if sel3 == 0:
        return 'f.ftoi.s', 'r%d,r%d' % (bits(tok, 7, 3), rA)
    if sel3 == 1:
        return 'f.itof.s', 'r%d,r%d' % (bits(tok, 7, 3), rA)
    return None

n_ok = n_bad = n_hole_pred = 0
bad = []
holes = 0
for r in recs:
    exp = expected(r['bytes'])
    is_w = r['mnemonic'] == '.word'
    if is_w:
        holes += 1
        # .word records may be 1-byte: objdump tried a 3-byte window at
        # this address and failed. Re-evaluate the model on the REAL
        # 3-byte fw window (file offset = address, identity).
        if len(r['bytes']) < 3:
            win = [format(fw[r['addr']+i], '02x') for i in range(3)]
            exp = expected(win)
        if exp is not None:
            bad.append((r['addr'], r['bytes'], '.word', 'MODEL-DECODES:%s' % (exp,)))
        else:
            n_hole_pred += 1
        continue
    if exp is None:
        bad.append((r['addr'], r['bytes'], r['mnemonic']+' '+r['ops'], 'MODEL=SAYS-HOLE'))
        n_bad += 1
        continue
    e_mn, e_ops = exp
    got_mn = r['mnemonic']
    got_ops = r['ops'].replace(' ', '')
    if got_mn == e_mn and got_ops == e_ops:
        n_ok += 1
    else:
        n_bad += 1
        if len(bad) < 15:
            bad.append((r['addr'], r['bytes'], got_mn+' '+got_ops,
                        '%s %s' % (e_mn, e_ops)))

print("records: %d (holes %d)" % (len(recs), holes))
print("decoded ok=%d bad=%d" % (n_ok, n_bad))
print("holes predicted=%d / %d" % (n_hole_pred, holes))
for b in bad[:15]:
    print("  0x%x %s  true='%s'  model='%s'" % (b[0], ' '.join(b[1]), b[2], b[3]))