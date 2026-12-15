#!/usr/bin/env python3
"""Stage A: verify group-10 branch offset formula vs ground truth.

Hypothesis from table + hand-checks:
  u field = 28 bits (token bits 20..47), assembled LSB-first
  (first pattern char = bit 0), sign-extended from bit 27,
  displayed operand = PC + offset.
Branch family = mnemonics b.beq/i b.bne/i b.bge(i)u/i b.bgt(i)s/u... i.e.
byte0 a0-a3 with bits 8-9 selector.
"""
import json

recs = json.load(open('/tmp/ba2-test/g10win-objdump.json'))

def bits48(bs):
    out = []
    for v in bs:
        for k in range(7, -1, -1):
            out.append((v >> k) & 1)
    return out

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
    mn = r['mnemonic']
    if not mn.startswith('b.b') or mn in ('.word',):
        continue
    # branch family: byte0 a0-a3
    if not (0xa0 <= int(r['bytes'][0], 16) <= 0xa3):
        continue
    bs = bits48(bytes(int(x, 16) for x in r['bytes']))
    u = lsb_first(bs[20:48])
    off = sext(u, 28)
    tgt = (r['addr'] + off) & 0xFFFFFFFF
    # displayed operand: last operand text
    disp = int(r['ops'].split(',')[-1], 16)
    if tgt == disp:
        ok += 1
    else:
        bad += 1
        if len(badex) < 8:
            badex.append((mn, hex(r['addr']), ' '.join(r['bytes']),
                          hex(off), hex(dtgt := tgt), hex(disp)))

print("branch offset formula: ok=%d bad=%d" % (ok, bad))
for e in badex:
    print("  ", e)

# also: collect I-field values (bits 10..14) for branchi mnemonics
ivals = set()
for r in recs:
    mn = r['mnemonic']
    if mn.endswith('i') and mn.startswith('b.b') and mn not in ('b.bf', 'b.bnf'):
        b0 = int(r['bytes'][0], 16)
        if 0xa0 <= b0 <= 0xa3:
            bs = bits48(bytes(int(x, 16) for x in r['bytes']))
            ivals.add(lsb_first(bs[10:15]))
print("I-field raw values seen:", sorted(ivals)[:20], "..." if len(ivals) > 20 else "")