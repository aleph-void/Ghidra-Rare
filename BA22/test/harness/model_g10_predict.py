#!/usr/bin/env python3
import os
"""Full group-10 predictor: table-driven decode of every GT record.

Bit numbering = 'pattern bitpos': bitpos 0 = MSB of byte0 (first dumped
byte), bitpos 47 = LSB of byte5.  (SLEIGH insn48 bit = 47 - bitpos.)

Field rules (derived from ba-isa.c operand_val + verified stages A/B/C):
  REG letters (A,B,R,D,Q): value = pattern-order bits, FIRST char = MSB.
  OPTYPE_LSB letters:      value bit i = i-th pattern char (first = LSB),
                           then swizzle-cancel => same as lsb_first().
  OPTYPE_SIG (no DUNSIG):  sign-extend from field MSB (last pattern char).
  OPTYPE_REL:              display (addr + value) & 0xFFFFFFFF.
  SIG signed display:      neg -> '-0x%x' % -value, else '0x%x'.
  DUNSIG letters:          never print '-'.
Target: 100% of GT records predicted (mnemonic + ops text), holes flagged.
"""
import json, re
from collections import defaultdict

TABLE = os.environ.get('BA2_TABLE', os.path.expanduser('~/ba2-toolchain/src/binutils-2.22-ba-r33675/bfd/ba-isa-ba2.c'))
SRC = open(TABLE, errors='replace').read()

# ---- letter table: char -> (flags, width) ----
letters = {}
seg = SRC[:SRC.find('ba_letter') + 20000]
for m in re.finditer(r"\{\s*'([A-Za-z])',\s*OPTYPE_([A-Z_| ]+?),\s*(\d+),\s*(\d+)\s*\}", seg):
    letters[m.group(1)] = (m.group(2), int(m.group(3)))

# ---- opcode rows, group 10 only ----
ROW = re.compile(r'\{\s*"([A-Za-z0-9_.]+)",\s*"([A-Za-z0-9_(),]+)",\s*'
                 r'"([0-9a-zA-Z -]+)",\s*(?:EF\([a-z_0-9]+\)|0),\s*([A-Z_0-9]+),\s*(it_\w+)\s*\}')
entries = []
for m in ROW.finditer(SRC):
    name, ops, pat = m.group(1), m.group(2), m.group(3)
    toks = pat.split()
    if toks[0] != '0xa':
        continue
    # expand pattern -> list of (kind, data): ('c', bitval) or ('l', letter)
    bits = []
    for tok in toks:
        if tok.startswith('0x'):
            nib = int(tok[2:], 16)
            for k in range(3, -1, -1):
                bits.append(('c', str((nib >> k) & 1)))
        else:
            for ch in tok:
                if ch in '01':
                    bits.append(('c', ch))
                elif ch == '-':
                    bits.append(('f', None))
                else:
                    bits.append(('l', ch))
    assert len(bits) == 48, (name, len(bits))
    fixed = {p: int(b[1]) for p, b in enumerate(bits) if b[0] == 'c'}
    # letter field bitpos lists, in pattern order
    fields = defaultdict(list)
    for p, b in enumerate(bits):
        if b[0] == 'l':
            fields[b[1]].append(p)
    gt_mn = name
    if gt_mn.startswith('bw.'):
        gt_mn = 'b.' + gt_mn[3:]
    elif gt_mn.startswith('fw.'):
        gt_mn = 'f.' + gt_mn[3:]
    elif gt_mn.startswith('bt.'):
        gt_mn = 't.' + gt_mn[3:]
    entries.append({'name': name, 'mn': gt_mn, 'ops': ops,
                    'fixed': fixed, 'fields': dict(fields)})

print("group-10 entries parsed:", len(entries))

def rec_bits48(bs):
    """bitpos numbering: bitpos 0 = MSB of byte0."""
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

def fmt_imm(letter, value, addr):
    flags, width = letters[letter]
    if 'REL' in flags:
        return '0x%x' % ((addr + value) & 0xFFFFFFFF)
    if 'SIG' in flags and 'DUNSIG' not in flags and value < 0:
        return '-0x%x' % (-value)
    return '0x%x' % (value & 0xFFFFFFFF)

recs = json.load(open('/tmp/ba2-test/g10win-objdump.json'))
stats = defaultdict(lambda: [0, 0])   # mnemonic -> [ok, bad]
mism, holes, multi = [], [], []
n_hole = 0
for r in recs:
    bs = bytes(int(x, 16) for x in r['bytes'])
    if len(bs) != 6:
        holes.append(r)
        n_hole += 1
        continue
    b = rec_bits48(bs)
    matches = [e for e in entries
               if all(b[p] == v for p, v in e['fixed'].items())]
    if len(matches) == 0:
        holes.append(r)
        n_hole += 1
        continue
    if len(matches) > 1:
        multi.append((hex(r['addr']), [e['name'] for e in matches]))
    e = matches[0]
    # build predicted operand text
    parts = []
    for tok in e['ops'].split(','):
        tok = tok.strip()
        if re.fullmatch(r'r[A-Z]', tok):
            letter = tok[1]
            v = msb_first([b[p] for p in e['fields'][letter]])
            parts.append('r%d' % v)
        elif len(tok) == 1 and tok in letters:
            letter = tok
            fl, w = letters[letter]
            chars = [b[p] for p in e['fields'][letter]]
            v = lsb_first(chars) if 'LSB' in fl else msb_first(chars)
            if 'SIG' in fl and 'DUNSIG' not in fl:
                v = sext(v, w)
            parts.append(fmt_imm(letter, v, r['addr']))
        else:
            parts.append(tok)  # shouldn't happen
    pred_mn = e['mn']
    pred_ops = ','.join(parts)
    got_ops = r['ops'].replace(' ', '')
    if pred_mn == r['mnemonic'] and pred_ops == got_ops:
        stats[pred_mn][0] += 1
    else:
        stats[pred_mn][1] += 1
        if len(mism) < 20:
            mism.append((hex(r['addr']), ' '.join(r['bytes']),
                         'got: %s %s' % (r['mnemonic'], r['ops']),
                         'pred: %s %s' % (pred_mn, pred_ops)))

tot_ok = sum(v[0] for v in stats.values())
tot_bad = sum(v[1] for v in stats.values())
print("ok=%d bad=%d holes=%d multi=%d" % (tot_ok, tot_bad, n_hole, len(multi)))
print("\nper-mnemonic bad:")
for mn in sorted(stats):
    ok, bad = stats[mn]
    if bad:
        print("  %-10s ok=%d bad=%d" % (mn, ok, bad))
print("\nmismatch examples:")
for m in mism:
    print("  ", m)
print("\nmulti-match:", multi[:5])
print("\nhole byte0 histogram:")
h = defaultdict(int)
for r in holes:
    h[r['bytes'][0]] += 1
print("  ", dict(sorted(h.items())))
print("hole lengths:", sorted(set(len(r['bytes']) for r in holes)))
print("hole mnemonics:", sorted(set(r['mnemonic'] for r in holes)))