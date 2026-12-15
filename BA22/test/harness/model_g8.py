#!/usr/bin/env python3
"""Empirical group-8 encoding model test vs objdump ground truth.

Layout (48-bit MSB-first token; bits 47..44 = 8; sub2 = bits 43..42):
  rX = bits 41..37 (rB for stores, rD for loads), rA = bits 36..32.
  offset region = bits 31..0, reversed as rev32, then low K bits masked:
    sub2=0 (sb):    K=0  off = rev32
    sub2=1 (lbz):   K=0  off = rev32
    sub2=2 (sh/lhz): sel = bit31 (0=sh, 1=lhz); K=1  off = rev32 & ~1
    sub2=3:         sel = bits 31..30 (00=sw, 01=lwz, 10=lws) or
                    bits 31..29 (110=sd, 111=ld);
                    K=2 for sw/lwz/lws, K=3 for sd/ld.
  offset printed UNSIGNED (no sign extension; 0 negatives in 11,347 recs).
"""
import json, re

recs = json.load(open('/tmp/ba2-test/g8win-objdump.json'))
fw = open('/tmp/kwatch-v135-extracted', 'rb').read()

def bits(t, hi, lo): return (t >> lo) & ((1 << (hi - lo + 1)) - 1)
def rev(v, n):
    r = 0
    for i in range(n):
        if v & (1 << i): r |= 1 << (n - 1 - i)
    return r

HEX = re.compile(r'(-?0x[0-9a-f]+)')
REG = re.compile(r'r(\d+)')
STORE = {'b.sb', 'b.sh', 'b.sw', 'b.sd'}
# mnemonic -> (sub2, selector bit-range hi..lo, selector value, K)
SPEC = {
    'b.sb':  (0, None, None, 0),
    'b.lbz': (1, None, None, 0),
    'b.sh':  (2, (31, 31), 0, 1),
    'b.lhz': (2, (31, 31), 1, 1),
    'b.sw':  (3, (31, 30), 0b00, 2),
    'b.lwz': (3, (31, 30), 0b01, 2),
    'b.lws': (3, (31, 30), 0b10, 2),
    'b.sd':  (3, (31, 29), 0b110, 3),
    'b.ld':  (3, (31, 29), 0b111, 3),
}

n_ok = n_bad = 0
bad = []
for r in recs:
    t = 0
    for i in range(6): t = (t << 8) | fw[r['addr'] + i]
    mn = r['mnemonic']
    if mn not in SPEC:
        bad.append((r['addr'], ' '.join(r['bytes']), mn, 'UNKNOWN-MN')); n_bad += 1
        continue
    sub2, selrng, selval, K = SPEC[mn]
    off = int(HEX.search(r['ops']).group(1), 16)
    regs = [int(x) for x in REG.findall(r['ops'])]
    rA = bits(t, 36, 32)
    rX = bits(t, 41, 37)
    exp_rX = regs[-1] if mn in STORE else regs[0]
    revoff = rev(bits(t, 31, 0), 32) & ~((1 << K) - 1)
    errs = []
    if bits(t, 47, 44) != 8: errs.append('grp')
    if bits(t, 43, 42) != sub2: errs.append('sub2')
    if selrng and bits(t, selrng[0], selrng[1]) != selval: errs.append('sel')
    if rA not in regs: errs.append('rA')
    if rX != exp_rX: errs.append('rX')
    if revoff != off: errs.append('off:got=%#x' % revoff)
    if errs:
        n_bad += 1
        if len(bad) < 12:
            bad.append((r['addr'], ' '.join(r['bytes']), mn + ' ' + r['ops'], ','.join(errs)))
    else:
        n_ok += 1

print("records: %d  ok=%d bad=%d" % (len(recs), n_ok, n_bad))
for b in bad[:12]:
    print("  0x%x %s  true='%s'  model-err='%s'" % b)