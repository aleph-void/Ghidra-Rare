#!/usr/bin/env python3
"""Generate ba22_group9.sinc from the verified group-9 model.

Group 9 (byte0 0x90-0x9F, 48-bit MSB-first insn48 token, bits 47..44 = 9):
  sub2=0  b.addi rD,rA,g   g = rev32(bits 31..0), SIGNED display
  sub2=1  b.andi rD,rA,h   h = rev32(bits 31..0), UNSIGNED display (DUNSIG)
  sub2=2  b.ori  rD,rA,h   (same h semantics)
  sub2=3  compare family, rA = bits 36..32, g SIGNED; sel4 = bits 41..38
          (bit 37 WILD): 6 sfeqi 7 sfnei 8 sfgesi 9 sfgeui A sfgtsi
          B sfgtui C sflesi D sfleui E sfltsi F sfltui; sel4 <= 5 = HOLE.
  rD = bits 41..37 (addi/andi/ori only).
  f.abs.s (28 records) = EQFLAG_DISAS alias of b.andi h==0x7fffffff;
  NOT modeled here (display-only equiv; compare treats them as b.andi).

The emitted constructor expression text is EVALUATED against ground truth
(the group-8 shift-formula bug lesson): every distinct ofraw value in the
window is checked against a Python bit-reversal reference, for both the
signed (sext) and unsigned constructor forms.
"""
import json
import re

recs = json.load(open('/tmp/ba2-test/g9win-objdump.json'))
fw = open('/tmp/kwatch-v135-extracted', 'rb').read()

def rev(v, n):
    r = 0
    for i in range(n):
        if v & (1 << i):
            r |= 1 << (n - 1 - i)
    return r

def sext(v, n):
    m = 1 << (n - 1)
    return (v ^ m) - m

def rev_expr(field):
    """Emit the rev32 term list using the 31-2k shift formula."""
    terms = []
    for k in range(32):
        mask = '(0x%08x)' % (1 << k)
        s = 31 - 2 * k
        if s >= 0:
            terms.append('((%s & %s) << %d)' % (field, mask, s))
        else:
            terms.append('((%s & %s) >> %d)' % (field, mask, -s))
    return ' |\n      '.join(terms)

def sext_expr(body, width=32):
    m = '(1 << %d)' % (width - 1)
    # NOTE: body must be parenthesized - ^ binds tighter than | in SLEIGH
    # and Python, so an unparenthesized body would only sext the last term.
    return '(((%s) ^ %s) - %s)' % (body, m, m)

# distinct ofraw values across all 6-byte window records
raws = set()
for r in recs:
    if len(r['bytes']) != 6:
        continue
    t = 0
    for b in r['bytes']:
        t = (t << 8) | int(b, 16)
    raws.add(t & 0xFFFFFFFF)
raws = sorted(raws)

signed_body = rev_expr('g9_ofraw')
signed_full = sext_expr(signed_body)
unsigned_body = signed_body

# --- eval emitted expression text vs Python reference ---
ns = {'g9_ofraw': 0}
for raw in raws:
    ns['g9_ofraw'] = raw
    want_u = rev(raw, 32)
    want_s = sext(want_u, 32)
    got_u = eval('(' + unsigned_body + ')', ns)
    got_s = eval(signed_full, ns)
    assert got_u == want_u, 'unsigned expr mismatch raw=%#x' % raw
    assert got_s == want_s, 'signed expr mismatch raw=%#x' % raw
print('emitted-text eval: %d distinct ofraw values, signed+unsigned OK' % len(raws))

# --- cross-check displayed immediates from ground truth ---
HEX = re.compile(r'(-?0x[0-9a-f]+)')
SIMM = {0: 'b.addi', 1: 'b.andi', 2: 'b.ori'}
SEL = {6: 'b.sfeqi', 7: 'b.sfnei', 8: 'b.sfgesi', 9: 'b.sfgeui',
       10: 'b.sfgtsi', 11: 'b.sfgtui', 12: 'b.sflesi', 13: 'b.sfleui',
       14: 'b.sfltsi', 15: 'b.sfltui'}
n_checked = 0
for r in recs:
    bts = r['bytes']
    if len(bts) != 6:
        continue
    t = 0
    for b in bts:
        t = (t << 8) | int(b, 16)
    sub2 = (t >> 42) & 3
    mn, ops = r['mnemonic'], r['ops']
    if mn == 'f.abs.s':
        assert sub2 == 1, 'f.abs.s with sub2=%d' % sub2
        continue
    m = HEX.search(ops)
    assert m, 'no immediate in %s: %s' % (mn, ops)
    disp = int(m.group(1), 16)
    g = rev(t & 0xFFFFFFFF, 32)
    if sub2 <= 2:
        assert mn == SIMM[sub2], '%s vs %s' % (mn, SIMM[sub2])
        if sub2 == 0:
            assert disp == sext(g, 32), 'addi disp %#x vs %#x' % (disp, sext(g, 32))
        else:
            assert disp == g, '%s disp %#x vs rev %#x' % (mn, disp, g)
    else:
        sel4 = (t >> 38) & 0xF
        assert mn == SEL[sel4], '%s vs %s' % (mn, SEL[sel4])
        sv = sext(g, 32)
        assert disp == sv, 'cmp disp %#x vs %#x' % (disp, sv)
    n_checked += 1
print('ground-truth immediate cross-check: %d records OK' % n_checked)

# --- emit the .sinc ---
L = []
A = L.append
A('# ba22_group9.sinc - group 9: 32-bit-immediate ALU + compare family')
A('#')
A('# Encoding (48-bit MSB-first token insn48, fields in ba22_group8.sinc):')
A('#   bits 47..44 : group nibble = 9 (1001)')
A('#   bits 43..42 : sub-dispatch')
A('#     00 -> b.addi rD,rA,g   (g = rev32 of bits 31..0, SIGNED)')
A('#     01 -> b.andi rD,rA,h   (h = rev32, UNSIGNED display)')
A('#     10 -> b.ori  rD,rA,h')
A('#     11 -> compare family rA,g; sel4 = bits 41..38 (bit 37 WILD):')
A('#            6 sfeqi  7 sfnei  8 sfgesi  9 sfgeui  A sfgtsi')
A('#            B sfgtui C sflesi D sfleui  E sfltsi  F sfltui')
A('#            sel4 <= 5 -> decode HOLE (1-byte .word fallback).')
A('#   bits 41..37 : rD (addi/andi/ori) / sel4 bits 41..38 (compare)')
A('#   bits 36..32 : rA')
A('#')
A('# Display signedness follows the constructor: G9O* sext the reversed')
A('# value (prints -0x... when negative, like group-3 O); G9U* does not')
A('# (prints unsigned, like group-8 G8O0 offsets).')
A('#')
A('# f.abs.s (EQFLAG_DISAS alias of b.andi with h == 0x7fffffff, 28')
A('# records in V135) is intentionally NOT modeled: modeling it would')
A('# create an overlapping pattern on a common encoding. Ground-truth')
A('# comparison treats those records as b.andi rD,rA,0x7fffffff.')
A('#')
A('# Compare pcode mirrors group 3 (fl = comparison; u-variants compare')
A('# the unsigned immediate). Phase-1 display-only: semantics TODO.')
A('')
A('# --- register name attachment (prints rN instead of 0xN) ---')
REGS = '\n'.join('  %s' % ' '.join('r%d' % i for i in range(b * 8, b * 8 + 8))
                 for b in range(4))
A('attach variables [ g9_rD ] [')
A(REGS)
A('];')
A('attach variables [ g9_rA ] [')
A(REGS)
A('];')
A('')
A('# --- signed rev32 immediate (addi + compare family) ---')
A('G9O0: g9o0val is g9_ofraw [')
A('  g9o0val = %s;' % sext_expr(signed_body))
A('] {')
A('  export *[const]:4 g9o0val;')
A('}')
A('')
A('# --- unsigned rev32 immediate (andi/ori h operand, DUNSIG display) ---')
A('G9U0: g9u0val is g9_ofraw [')
A('  g9u0val = %s;' % unsigned_body)
A('] {')
A('  export *[const]:4 g9u0val;')
A('}')
A('')
A('# --- sub2=0: b.addi rD = rA + g ---')
A(':b.addi g9_rD,g9_rA,G9O0 is g9_grp4=9 & g9_sub2=0 & g9_rD & g9_rA & G9O0 {')
A('  g9_rD = g9_rA + G9O0;')
A('}')
A('')
A('# --- sub2=1: b.andi rD = rA & h ---')
A(':b.andi g9_rD,g9_rA,G9U0 is g9_grp4=9 & g9_sub2=1 & g9_rD & g9_rA & G9U0 {')
A('  g9_rD = g9_rA & G9U0;')
A('}')
A('')
A('# --- sub2=2: b.ori rD = rA | h ---')
A(':b.ori g9_rD,g9_rA,G9U0 is g9_grp4=9 & g9_sub2=2 & g9_rD & g9_rA & G9U0 {')
A('  g9_rD = g9_rA | G9U0;')
A('}')
A('')
A('# --- sub2=3: compare family (rA vs g; u-variants use unsigned g) ---')
CMP = [
    (6,  'b.sfeqi',  'fl = (g9_rA == G9O0);'),
    (7,  'b.sfnei',  'fl = (g9_rA != G9O0);'),
    (8,  'b.sfgesi', 'fl = (g9_rA s>= G9O0);'),
    (9,  'b.sfgeui', 'fl = (g9_rA >= (G9O0 & 0xffffffff));'),
    (10, 'b.sfgtsi', 'fl = (g9_rA s> G9O0);'),
    (11, 'b.sfgtui', 'fl = (g9_rA > (G9O0 & 0xffffffff));'),
    (12, 'b.sflesi', 'fl = (g9_rA s<= G9O0);'),
    (13, 'b.sfleui', 'fl = (g9_rA <= (G9O0 & 0xffffffff));'),
    (14, 'b.sfltsi', 'fl = (g9_rA s< G9O0);'),
    (15, 'b.sfltui', 'fl = (g9_rA < (G9O0 & 0xffffffff));'),
]
for sel, mn, pcode in CMP:
    A(':%s g9_rA,G9O0 is g9_grp4=9 & g9_sub2=3 & g9_sel4=%d & g9_rA & G9O0 {' % (mn, sel))
    A('  %s' % pcode)
    A('}')
    A('')

out = '\n'.join(L)
import os
LANG = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'data', 'languages'))
open(os.path.join(LANG, 'ba22_group9.sinc'), 'w').write(out)
print('wrote ba22_group9.sinc (%d lines)' % len(L))