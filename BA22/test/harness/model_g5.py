#!/usr/bin/env python3
"""Empirically test candidate field layouts for group 5 vs objdump ground truth.

Token = 24-bit MSB-first big-endian (byte0 = bits 23..16).
Hypotheses (hand-derived from samples):
  mlwz: rD=17..13 msb, rA=12..8 msb, C=7..6 lsb, K=rev5..0 <<2
  msw:  rB=17..13 msb, rA=12..8 msb, C=7..6 lsb, K=rev <<2
  mld:  rD=17..13 msb, rA=12..8 msb, C=7..6 lsb, bit5=0, H=rev4..0
  msd:  rB=17..13 msb, rA=12..8 msb, C=7..6 lsb, bit5=1, H=rev4..0
  lwza: rD=17..13 msb, rA=12..8 msb, 7..4=1100, L=(sext4 rev)<<2
  swa:  rA=12..8 (op1), rB=17..13 (op2), 7..4=1101, L=(sext4 rev)<<2
"""
import json, re

recs = json.load(open('/tmp/ba2-test/g5win-objdump.json'))

def bits(tok, hi, lo):
    """extract bit field, hi..lo MSB-first (hi is more significant)"""
    n = hi - lo + 1
    return (tok >> lo) & ((1 << n) - 1)

def rev(v, n):
    r = 0
    for i in range(n):
        if v & (1 << i):
            r |= 1 << (n - 1 - i)
    return r

def sext(v, n):
    m = 1 << (n - 1)
    return (v ^ m) - m

def parse_ops(mn, ops):
    if mn == '.word':
        return None
    if mn == 'b.mlwz':
        m = re.match(r'^r(\d+),(-?0x[0-9a-f]+)\(r(\d+)\),(-?0x[0-9a-f]+)$', ops)
        return ('mlwz', int(m.group(1)), int(m.group(2), 16), int(m.group(3)), int(m.group(4), 16))
    if mn == 'b.msw':
        m = re.match(r'^(-?0x[0-9a-f]+)\(r(\d+)\),r(\d+),(-?0x[0-9a-f]+)$', ops)
        return ('msw', int(m.group(2)), int(m.group(3)), int(m.group(1), 16), int(m.group(4), 16))
    if mn == 'bn.mld':
        m = re.match(r'^r(\d+),(-?0x[0-9a-f]+)\(r(\d+)\),(-?0x[0-9a-f]+)$', ops)
        return ('mld', int(m.group(1)), int(m.group(2), 16), int(m.group(3)), int(m.group(4), 16))
    if mn == 'bn.msd':
        m = re.match(r'^(-?0x[0-9a-f]+)\(r(\d+)\),r(\d+),(-?0x[0-9a-f]+)$', ops)
        return ('msd', int(m.group(2)), int(m.group(3)), int(m.group(1), 16), int(m.group(4), 16))
    if mn == 'b.lwza':
        m = re.match(r'^r(\d+),r(\d+),(-?0x[0-9a-f]+)$', ops)
        return ('lwza', int(m.group(1)), int(m.group(2)), int(m.group(3), 16))
    if mn == 'b.swa':
        m = re.match(r'^r(\d+),r(\d+),(-?0x[0-9a-f]+)$', ops)
        return ('swa', int(m.group(1)), int(m.group(2)), int(m.group(3), 16))
    raise ValueError(mn)

def check(kind, tok, exp):
    """return list of (field, expected, got) mismatches"""
    bad = []
    r1 = bits(tok, 17, 13)   # high reg slot
    r2 = bits(tok, 12, 8)    # low reg slot
    C  = rev(bits(tok, 7, 6), 2)
    if kind == 'mlwz':
        _, rD, K, rA, Cexp = exp
        if r1 != rD: bad.append(('rD', rD, r1))
        if r2 != rA: bad.append(('rA', rA, r2))
        if C != Cexp: bad.append(('C', Cexp, C))
        if (rev(bits(tok, 5, 0), 6) << 2) != K: bad.append(('K', K, rev(bits(tok,5,0),6)<<2))
    elif kind == 'msw':
        _, rA, rB, K, Cexp = exp
        if r1 != rB: bad.append(('rB', rB, r1))
        if r2 != rA: bad.append(('rA', rA, r2))
        if C != Cexp: bad.append(('C', Cexp, C))
        if (rev(bits(tok, 5, 0), 6) << 2) != K: bad.append(('K', K, rev(bits(tok,5,0),6)<<2))
    elif kind == 'mld':
        _, rD, H, rA, Cexp = exp
        if r1 != rD: bad.append(('rD', rD, r1))
        if r2 != rA: bad.append(('rA', rA, r2))
        if C != Cexp: bad.append(('C', Cexp, C))
        if bits(tok, 5, 5) != 0: bad.append(('bit5', 0, bits(tok,5,5)))
        if rev(bits(tok, 4, 0), 5) != (H & 31): bad.append(('H', H, rev(bits(tok,4,0),5)))
    elif kind == 'msd':
        _, rA, rB, H, Cexp = exp
        if r1 != rB: bad.append(('rB', rB, r1))
        if r2 != rA: bad.append(('rA', rA, r2))
        if C != Cexp: bad.append(('C', Cexp, C))
        if bits(tok, 5, 5) != 1: bad.append(('bit5', 1, bits(tok,5,5)))
        if rev(bits(tok, 4, 0), 5) != (H & 31): bad.append(('H', H, rev(bits(tok,4,0),5)))
    elif kind == 'lwza':
        _, rD, rA, L = exp
        if r1 != rD: bad.append(('rD', rD, r1))
        if r2 != rA: bad.append(('rA', rA, r2))
        if bits(tok, 7, 4) != 0xC: bad.append(('fix', 0xC, bits(tok,7,4)))
        if (sext(rev(bits(tok, 3, 0), 4), 4) << 2) != L: bad.append(('L', L, sext(rev(bits(tok,3,0),4),4)<<2))
    elif kind == 'swa':
        _, rA, rB, L = exp
        if r1 != rB: bad.append(('rB', rB, r1))
        if r2 != rA: bad.append(('rA', rA, r2))
        if bits(tok, 7, 4) != 0xD: bad.append(('fix', 0xD, bits(tok,7,4)))
        if (sext(rev(bits(tok, 3, 0), 4), 4) << 2) != L: bad.append(('L', L, sext(rev(bits(tok,3,0),4),4)<<2))
    return bad

from collections import defaultdict
stats = defaultdict(lambda: [0, 0])
fails = defaultdict(list)
for r in recs:
    if r['mnemonic'] == '.word':
        continue
    p = parse_ops(r['mnemonic'], r['ops'])
    tok = 0
    for b in r['bytes']:
        tok = (tok << 8) | int(b, 16)
    bad = check(p[0], tok, p)
    stats[p[0]][1] += 1
    if bad:
        stats[p[0]][0] += 1
        if len(fails[p[0]]) < 5:
            fails[p[0]].append((r['addr'], r['bytes'], r['mnemonic'], r['ops'], bad))

for kind in ['mlwz', 'msw', 'mld', 'msd', 'lwza', 'swa']:
    nf, tot = stats[kind]
    print("%-5s: %d/%d ok" % (kind, tot - nf, tot))
    for f in fails[kind]:
        print("   0x%x %s %s %s -> %s" % (f[0], ' '.join(f[1]), f[2], f[3], f[4]))