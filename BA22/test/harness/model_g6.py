#!/usr/bin/env python3
"""Empirical group-6 encoding model test vs objdump ground truth.

Model: bits 23..20=0110, sub2=bits 19..18.
 sub2=0: rD=17..13, rA=12..8, rB=7..3, sel3=2..0: and/or/xor/nand/add/sub/sll/srl
 sub2=1: sel3 0..5 sra/ror/cmov/mul/div/divu; sel3 6 = MAC (mac5=17..13 in
         0..11, rA=12..8, rB=7..3; mac5>=12 = HOLE); sel3 7 addc
 sub2=2: sel3 0..7 subb/flb/mulhu/mulh/mod/modu/aadd/cmpxchg (rD,rA,rB)
 sub2=3: isel=bits 1..0 (bit2 WILDCARD): slli/srli/srai/rori;
         rD=17..13, rA=12..8, H=rev5(7..3) unsigned
Hole pred: sub2=1 & sel3=6 & mac5>=12.
"""
import json, re

recs = json.load(open('/tmp/ba2-test/g6win-objdump.json'))
fw = open('/tmp/kwatch-v135-extracted', 'rb').read()

S0 = {0:'and',1:'or',2:'xor',3:'nand',4:'add',5:'sub',6:'sll',7:'srl'}
S1 = {0:'sra',1:'ror',2:'cmov',3:'mul',4:'div',5:'divu',7:'addc'}
MAC = {0:'mac',1:'macs',2:'macsu',3:'macuu',4:'smactt',5:'smacbb',6:'smactb',
       7:'umactt',8:'umacbb',9:'umactb',10:'msu',11:'msus'}
S2 = {0:'subb',1:'flb',2:'mulhu',3:'mulh',4:'mod',5:'modu',6:'aadd',7:'cmpxchg'}
S3 = {0:'slli',1:'srli',2:'srai',3:'rori'}

def bits(tok, hi, lo):
    return (tok >> lo) & ((1 << (hi - lo + 1)) - 1)

def rev(v, n):
    r = 0
    for i in range(n):
        if v & (1 << i): r |= 1 << (n - 1 - i)
    return r

REG = re.compile(r'^r(\d+),r(\d+),r(\d+)$')
REG2 = re.compile(r'^r(\d+),r(\d+)$')
REGH = re.compile(r'^r(\d+),r(\d+),(-?0x[0-9a-f]+)$')

def model(ops):
    """returns (mn, ops) or None if hole"""
    m3 = REG.match(ops); m2 = REG2.match(ops); mh = REGH.match(ops)
    if not (m3 or m2 or mh): raise ValueError(ops)
    # disambiguate: 2-reg = MAC; H-form = imm shift; 3-reg = ALU
    if m2 and not mh:
        return ('mac?', ops)  # handled below by selector
    return ('alu', ops)

# simpler: classify by token fields, build expected string
def expected(bytes_, mn_true, ops_true):
    tok = 0
    for b in bytes_: tok = (tok << 8) | int(b, 16)
    sub2 = bits(tok, 19, 18)
    sel3 = bits(tok, 2, 0)
    rD, rA, rB = bits(tok,17,13), bits(tok,12,8), bits(tok,7,3)
    if sub2 == 0:
        return 'b.' + S0[sel3], 'r%d,r%d,r%d' % (rD, rA, rB)
    if sub2 == 1:
        if sel3 == 6:
            mac5 = rD
            if mac5 >= 12: return None  # hole
            return 'b.' + MAC[mac5], 'r%d,r%d' % (rA, rB)
        if sel3 in S1:
            return 'b.' + S1[sel3], 'r%d,r%d,r%d' % (rD, rA, rB)
        return None  # sel3=6 mac5>=12 handled; else shouldn't happen
    if sub2 == 2:
        return 'b.' + S2[sel3], 'r%d,r%d,r%d' % (rD, rA, rB)
    # sub2 == 3
    isel = bits(tok, 1, 0)
    H = rev(bits(tok, 7, 3), 5)
    return 'b.' + S3[isel], 'r%d,r%d,0x%x' % (rD, rA, H)

n_ok = n_bad = 0
bad = []
holes_pred = 0
wilde = 0  # imm-shift records with bit2=1
for r in recs:
    if r['mnemonic'] == '.word':
        # hole check: must satisfy sub2=1 & sel3=6 & mac5>=12
        a = r['addr']
        tok = int(r['bytes'][0], 16)  # only byte0 in record; read fw
        b2 = fw[a+2]
        sub2 = (tok >> 2) & 3
        sel3 = b2 & 7
        if sub2 == 1 and sel3 == 6:
            holes_pred += 1
        else:
            bad.append((a, r['bytes'], '.word', 'HOLE-PRED-FAIL'))
        continue
    exp = expected(r['bytes'], r['mnemonic'], r['ops'])
    if exp is None:
        bad.append((r['addr'], r['bytes'], r['mnemonic']+' '+r['ops'], 'MODEL=SAYS-HOLE'))
        n_bad += 1
        continue
    tok = 0
    for b in r['bytes']: tok = (tok << 8) | int(b, 16)
    if bits(tok, 19, 18) == 3 and (bits(tok, 2, 2) == 1): wilde += 1
    got = 'b.' + r['mnemonic'][2:] if r['mnemonic'].startswith('b.') else r['mnemonic']
    e_mn, e_ops = exp
    if got == e_mn and r['ops'].replace(' ', '') == e_ops:
        n_ok += 1
    else:
        n_bad += 1
        if len(bad) < 15:
            bad.append((r['addr'], r['bytes'], r['mnemonic']+' '+r['ops'],
                        '%s %s' % (e_mn, e_ops)))

print("decoded: %d ok, %d bad (of %d)" % (n_ok, n_bad, len(recs) - 28))
print("holes predicted-by-field: %d / 28" % holes_pred)
print("imm-shift records with bit2=1 (wildcard proof):", wilde)
for b in bad[:15]:
    print("  0x%x %s  true='%s'  model='%s'" % (b[0], ' '.join(b[1]), b[2], b[3]))