#!/usr/bin/env python3
"""Generate ba22_group12.sinc (group nibble 0xC) from the binutils table.

Group 12 = 4-byte bg.* load/store instructions (byte0 0xc0..0xcf) on a
NEW 32-bit token (insn32). 9 table entries, exhaustive partition (zero
holes). Displacement letters Y/X/W/V are OPTYPE_SIG|OPTYPE_LSB (signed,
unlike group 2's unsigned N/M/K/J).

Display rule (verified by hand on 3 GT records + eval pass over all
15,714): display = sext_n(rev_n(raw)) << letter_shift, printed signed.
  Y: 16 bits, shift 0 (sb/lbz)
  X: 15 bits, shift 1 (sh/lhz, halfword)
  W: 14 bits, shift 2 (sw/lwz/lws, word)
  V: 13 bits, shift 3 (sd/ld, doubleword)

Register fields: B/D at pattern bitpos 6..10, A at 11..15 (MSB-first).
Selector: sub2 = bitpos 4..5; within sub2=2: bit16 (sh/lhz);
within sub2=3: bits 16..17 (sw/lwz/lws/sd|ld); within 11x: bit18 (sd/ld).

Every emitted expression is EVALUATED against g12win-objdump.json before
anything is written.
"""
import json, re, sys
from collections import defaultdict

import os
TABLE = os.environ.get('BA2_TABLE', os.path.expanduser('~/ba2-toolchain/src/binutils-2.22-ba-r33675/bfd/ba-isa-ba2.c'))
LANG = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'data', 'languages'))
SRC = open(TABLE, errors='replace').read()

# ---- letter table ----
letters = {}
seg = SRC[:SRC.find('ba_letter') + 20000]
for m in re.finditer(r"\{\s*'([A-Za-z])',\s*OPTYPE_([A-Z_| ]+?),\s*(\d+),\s*(\d+)\s*\}", seg):
    letters[m.group(1)] = (m.group(2), int(m.group(3)), int(m.group(4)))

# ---- group-12 opcode rows (32-bit patterns, byte0 = 0xc) ----
ROW = re.compile(r'\{\s*"([A-Za-z0-9_.]+)",\s*"([A-Za-z0-9_(),]+)",\s*'
                 r'"([0-9a-zA-Z -]+)",\s*(?:EF\([a-z_0-9]+\)|0),\s*([A-Z_0-9]+),\s*(it_\w+)\s*\}')
entries = []
for m in ROW.finditer(SRC):
    name, ops, pat = m.group(1), m.group(2), m.group(3)
    toks = pat.split()
    if toks[0] != '0xc':
        continue
    bits = []
    for tok in toks:
        if tok.startswith('0x'):
            nib = int(tok[2:], 16)
            bits += [('c', str((nib >> k) & 1)) for k in range(3, -1, -1)]
        else:
            for ch in tok:
                bits.append(('c', ch) if ch in '01' else (('f', None) if ch == '-' else ('l', ch)))
    assert len(bits) == 32, (name, len(bits))
    fixed = {p: int(b[1]) for p, b in enumerate(bits) if b[0] == 'c'}
    fields = defaultdict(list)
    for p, b in enumerate(bits):
        if b[0] == 'l':
            fields[b[1]].append(p)
    mn = 'b.' + name[3:]   # bg.* -> b.*
    entries.append({'name': name, 'mn': mn, 'ops': ops, 'fixed': fixed,
                    'fields': {k: v for k, v in fields.items()}})
assert len(entries) == 9, len(entries)

# ---- helpers (bitpos 0 = MSB of byte0; SLEIGH bit = 31 - bitpos) ----
def sleigh(p0, p1):
    return (31 - p1, 31 - p0)

def fixed_runs(fx):
    ps = sorted(fx)
    runs, cur = [], [ps[0]]
    for p in ps[1:]:
        if p == cur[-1] + 1:
            cur.append(p)
        else:
            runs.append(cur); cur = [p]
    runs.append(cur)
    return runs

def run_value(fx, run):
    v = 0
    for p in run:
        v = (v << 1) | fx[p]
    return v

def msb_first(chars):
    v = 0
    for c in chars:
        v = (v << 1) | c
    return v

def rev_expr(field, n):
    terms = []
    for k in range(n):
        mask = '(0x%08x)' % (1 << k)
        s = (n - 1) - 2 * k
        terms.append('((%s & %s) << %d)' % (field, mask, s) if s >= 0
                     else '((%s & %s) >> %d)' % (field, mask, -s))
    return ' |\n      '.join(terms)

def sext_expr(body, n):
    m = '(1 << %d)' % (n - 1)
    return '(((%s) ^ %s) - %s)' % (body, m, m)

# ---- immediate specs (cross-checked against the letter table) ----
IMM = {
    'Y': dict(n=16, sig=True,  shift=0, ctor='G12Y', val='g12yval'),
    'X': dict(n=15, sig=True,  shift=1, ctor='G12X', val='g12xval'),
    'W': dict(n=14, sig=True,  shift=2, ctor='G12W', val='g12wval'),
    'V': dict(n=13, sig=True,  shift=3, ctor='G12V', val='g12vval'),
}
for L, sp in IMM.items():
    fl, w, s = letters[L]
    assert w == sp['n'], (L, w, sp['n'])
    assert ('SIG' in fl) == sp['sig'], (L, fl)
    assert 'LSB' in fl, (L, fl)
    # shift column = 3rd number in letter table
    assert s == sp['shift'], (L, s, sp['shift'])

# letter -> unique bitpos range (assert; one ctor per letter)
lranges = defaultdict(set)
for e in entries:
    for L, ps in e['fields'].items():
        if L in IMM:
            lranges[L].add((ps[0], ps[-1], len(ps)))
for L in IMM:
    assert len(lranges[L]) == 1, (L, lranges[L])
    sp = IMM[L]
    p0, p1, n = list(lranges[L])[0]
    assert n == sp['n'], (L, n, sp['n'])
    sp['range'] = (p0, p1)
    sp['raw'] = 'g12_raw_%d_%d' % (p0, p1)

# emitted RHS per immediate ctor: sext_n(rev_n(raw)) << shift
for L, sp in IMM.items():
    body = rev_expr(sp['raw'], sp['n'])
    vexpr = sext_expr(body, sp['n'])
    if sp['shift'] > 0:
        sp['rhs'] = '(%s) << %d' % (vexpr, sp['shift'])
    else:
        sp['rhs'] = vexpr   # sext_expr already parenthesizes

# ---- register fields: name by bitpos range ----
regfields = {}   # (p0,p1) -> name
regletters = defaultdict(set)
for e in entries:
    for tok in e['ops'].split(','):
        tok = tok.strip()
        # handle "Y(rA)" style: extract letter inside parens
        if '(' in tok:
            inner = tok[tok.index('(') + 1:tok.index(')')]
            if inner.startswith('r') and inner[1:] in ('A', 'B', 'D'):
                L = inner[1:]
                ps = e['fields'][L]
                assert ps == list(range(ps[0], ps[0] + 5)), (e['name'], L, ps)
                key = (ps[0], ps[-1])
                regfields[key] = 'g12_reg%d_%d' % key
                regletters[key].add(L)
        elif tok.startswith('r') and tok[1:] in ('A', 'B', 'D'):
            L = tok[1:]
            ps = e['fields'][L]
            assert ps == list(range(ps[0], ps[0] + 5)), (e['name'], L, ps)
            key = (ps[0], ps[-1])
            regfields[key] = 'g12_reg%d_%d' % key
            regletters[key].add(L)

# ---- fixed-run fields: name by SLEIGH range ----
fixfields = {}   # (p0,p1) -> (name, sleigh_lo, sleigh_hi)
fixuse = defaultdict(set)   # (lo,hi) -> set of values (for comments)
for e in entries:
    e['runs'] = []
    for run in fixed_runs(e['fixed']):
        p0, p1 = run[0], run[-1]
        lo, hi = sleigh(p0, p1)
        name = 'g12_f%d_%d' % (lo, hi)
        val = run_value(e['fixed'], run)
        fixfields[(p0, p1)] = (name, lo, hi)
        fixuse[(lo, hi)].add(val)
        e['runs'].append((name, lo, hi, val))

# pairwise disjointness of fixed sets (no SLEIGH ambiguity)
for i in range(len(entries)):
    for j in range(i + 1, len(entries)):
        a, b = entries[i]['fixed'], entries[j]['fixed']
        shared = set(a) & set(b)
        assert any(a[p] != b[p] for p in shared), \
            ('overlap', entries[i]['name'], entries[j]['name'])

def render_ops(e, b):
    """Render the predicted operand string from binutils ops template."""
    ops = e['ops']  # e.g. "Y(rA),rB" or "rD,Y(rA)"
    parts = ops.split(',')
    rendered = []
    for part in parts:
        part = part.strip()
        if part.startswith('r') and '(' not in part:
            # plain register: rA, rB, rD
            L = part[1:]
            ps = e['fields'][L]
            rendered.append('r%d' % msb_first([b[p] for p in ps]))
        elif '(' in part:
            # displacement register form: L(rX)
            disp_letter = part[:part.index('(')]
            reg_letter = part[part.index('(') + 1:part.index(')')]
            sp = IMM[disp_letter]
            ps = e['fields'][disp_letter]
            raw = 0
            for p in ps:
                raw = (raw << 1) | b[p]
            ns = {sp['raw']: raw}
            v = eval(sp['rhs'], ns)
            # format displacement
            if v < 0:
                disp_str = '-0x%x' % (-v)
            else:
                disp_str = '0x%x' % v
            # base register
            rps = e['fields'][reg_letter[1:]]
            reg_str = 'r%d' % msb_first([b[p] for p in rps])
            rendered.append('%s(%s)' % (disp_str, reg_str))
        else:
            raise ValueError('unrecognized operand: %s' % part)
    return ','.join(rendered)

# ================= cross-check: emitted text vs ground truth =================
recs = json.load(open('/tmp/ba2-test/g12win-objdump.json'))
n_ok = n_bad = n_hole = 0
mism = []
for r in recs:
    bs = bytes(int(x, 16) for x in r['bytes'])
    assert len(bs) == 4, (hex(r['addr']), r['bytes'])
    b = []
    for v in bs:
        b += [(v >> k) & 1 for k in range(7, -1, -1)]
    matches = [e for e in entries if all(b[p] == v for p, v in e['fixed'].items())]
    assert len(matches) <= 1, (hex(r['addr']), matches)
    if not matches:
        n_hole += 1
        assert r['mnemonic'] == '.word', (hex(r['addr']), r['bytes'])
        continue
    e = matches[0]
    got_ops = r['ops'].replace(' ', '')
    # Render predicted operands from the binutils ops template
    otoks = e['ops']   # e.g. "Y(rA),rB" or "rD,Y(rA)"
    # Parse into operand descriptors
    rendered = render_ops(e, b)
    if e['mn'] == r['mnemonic'] and rendered == got_ops:
        n_ok += 1
    else:
        n_bad += 1
        if len(mism) < 10:
            mism.append((hex(r['addr']), ' '.join(r['bytes']),
                         'got=%s %s' % (r['mnemonic'], r['ops']),
                         'pred=%s %s' % (e['mn'], rendered)))
assert n_hole == 0, n_hole
assert n_bad == 0, mism
print('emitted-text eval: ok=%d holes=%d bad=%d (GT records=%d)' % (n_ok, n_hole, n_bad, len(recs)))

# ================= emit ba22_group12.sinc =================
L = []
A = L.append
A('# ba22_group12.sinc - group 12: 4-byte load/store ops (bg.*)')
A('#   (group nibble 0xC: byte0 0xc0..0xcf, 32-bit MSB-first insn32 token)')
A('#')
A('# Encoding families (binutils ba-isa-ba2.c group-12 rows, 9 entries;')
A('# selector = sub2 (pattern bitpos 4..5) + intra-family selector bits):')
A('#   c0-c3  00 b.sb  Y(rA),rB    Y=bitpos 16..31 (rev16, signed <<0)')
A('#   c4-c7  01 b.lbz rD,Y(rA)    Y=bitpos 16..31 (rev16, signed <<0)')
A('#   c8-cb  10 bit16=0: b.sh X(rA),rB / =1: b.lhz rD,X(rA)')
A('#          X=bitpos 17..31 (rev15, signed <<1)')
A('#   cc-cf  11 bits16..17: 00 b.sw W(rA),rB / 01 b.lwz rD,W(rA) /')
A('#          10 b.lws rD,W(rA) / 11 bit18=0: b.sd V(rA),rB / =1: b.ld rD,V(rA)')
A('#          W=bitpos 18..31 (rev14, signed <<2), V=bitpos 19..31 (rev13, signed <<3)')
A('#')
A('# Register fields: B/D=bitpos 6..10, A=bitpos 11..15 (MSB-first, 5 bits).')
A('#')
A('# Display rules (verified vs objdump ground truth, 15714/15714):')
A('#   All displacement letters Y/X/W/V are OPTYPE_SIG|OPTYPE_LSB:')
A('#   display = sext_n(rev_n(raw)) << letter_shift, printed signed.')
A('#   Negative displacements print -0x...; zero and positive print 0x....')
A('#')
A('# Holes: NONE - the 9 entries partition byte0 0xc0..0xcf exhaustively.')
A('#')
A('# pcode: load/store semantics mirroring group 8 (same mnemonics, different')
A('# encoding). Address = displacement + base; load/store per access size.')
A('')
A('# --- token definition (32-bit, MSB-first) ---')
A('define token insn32 (32)')
# Fixed-run fields
for key in sorted(fixfields):
    p0, p1 = key
    name, lo, hi = fixfields[key]
    vals = sorted(fixuse[(lo, hi)])
    vs = ','.join('0x%x' % v for v in vals)
    A('  %s = (%d,%d)  # fixed run bitpos %d..%d (values: %s)' % (name, lo, hi, p0, p1, vs))
# Register fields
for key in sorted(regfields):
    p0, p1 = key
    A('  %s = %s  # register field, bitpos %d..%d (%s)' % (
        regfields[key], sleigh(p0, p1), p0, p1, '/'.join(sorted(regletters[key]))))
# Immediate raw fields
seen_raw = set()
for Ltr in IMM:
    sp = IMM[Ltr]
    if sp['raw'] in seen_raw:
        continue
    seen_raw.add(sp['raw'])
    p0, p1 = sp['range']
    A('  %s = %s  # %s field, bitpos %d..%d (LSB-first, %d bits, SIG <<%d)' % (
        sp['raw'], sleigh(p0, p1), Ltr, p0, p1, sp['n'], sp['shift']))
A(';')
A('')
A('# --- register name attachment (prints rN instead of 0xN) ---')
REGS = '\n'.join('  %s' % ' '.join('r%d' % i for i in range(x * 8, x * 8 + 8))
                 for x in range(4))
for key in sorted(regfields):
    p0, p1 = key
    A('# register field %s (bitpos %d..%d, MSB-first; letters %s)' % (
        regfields[key], p0, p1, '/'.join(sorted(regletters[key]))))
    A('attach variables [ %s ] [' % regfields[key])
    A(REGS)
    A('];')
A('')
A('# --- immediate display constructors (raw field = MSB-first window read;')
A('#     rev_n maps pattern char i -> value bit i; SIG sexts from bit n-1;')
A('#     then << letter_shift) ---')
for Ltr in IMM:
    sp = IMM[Ltr]
    p0, p1 = sp['range']
    fl = letters[Ltr][0]
    A('# %s: %d-bit, %s signed, shift=%d (letter table: %s)' % (
        Ltr, sp['n'], 'SIG' if sp['sig'] else 'unsigned', sp['shift'], fl))
    A('%s: %s is %s [' % (sp['ctor'], sp['val'], sp['raw']))
    A('  %s = %s;' % (sp['val'], sp['rhs']))
    A('] {')
    A('  export *[const]:4 %s;' % sp['val'])
    A('}')
    A('')

A('# --- instruction constructors (one per table entry; fixed-bit runs first,')
A('#     then operand bindings; entries are pairwise disjoint) ---')
# Pcode: load/store semantics (same as group 8)
PCODE_MAP = {
    'b.sb':  ('store', 1),
    'b.lbz': ('load', 1),
    'b.sh':  ('store', 2),
    'b.lhz': ('load', 2),
    'b.sw':  ('store', 4),
    'b.lwz': ('load', 4),
    'b.lws': ('load', 4),
    'b.sd':  ('store', 8),
    'b.ld':  ('load', 8),
}
for e in entries:
    # Build header operands
    header = []
    cons = []
    # Parse ops template to determine operand order
    ops = e['ops']  # e.g. "Y(rA),rB" or "rD,Y(rA)"
    parts = [p.strip() for p in ops.split(',')]
    for part in parts:
        if part.startswith('r') and '(' not in part:
            # plain register (rD or rB)
            Ltr = part[1:]
            ps = e['fields'][Ltr]
            header.append(regfields[(ps[0], ps[-1])])
            cons.append(regfields[(ps[0], ps[-1])])
        elif '(' in part:
            # displacement register: L(rX)
            disp_letter = part[:part.index('(')]
            reg_letter = part[part.index('(') + 1:part.index(')')]
            sp = IMM[disp_letter]
            rps = e['fields'][reg_letter[1:]]
            header.append('%s(%s)' % (sp['ctor'], regfields[(rps[0], rps[-1])]))
            cons.append(regfields[(rps[0], rps[-1])])
            cons.append(sp['ctor'])
        else:
            raise ValueError('unrecognized operand: %s' % part)
    # Fixed-run constraints
    for (name, lo, hi, val) in e['runs']:
        cons.append('%s=0x%x' % (name, val))
    pcode_kind, psize = PCODE_MAP[e['mn']]
    # Determine which operand is the displacement and which is the register
    # For stores: disp(rA),rB -> [disp+rA] = rB
    # For loads: rD,disp(rA) -> rD = [disp+rA]
    # Find the displacement ctor name and the value/dest register
    disp_ctor = None
    base_field = None
    val_field = None
    for part in parts:
        if '(' in part:
            disp_letter = part[:part.index('(')]
            reg_letter = part[part.index('(') + 1:part.index(')')]
            disp_ctor = IMM[disp_letter]['ctor']
            rps = e['fields'][reg_letter[1:]]
            base_field = regfields[(rps[0], rps[-1])]
        else:
            Ltr = part[1:]
            ps = e['fields'][Ltr]
            val_field = regfields[(ps[0], ps[-1])]
    A('# %s %s' % (e['name'], e['ops']))
    A(':%s %s is %s %s {' % (e['mn'], ','.join(header), ' & '.join(cons), ''))
    if pcode_kind == 'store':
        A('  tmp:4 = %s + %s;' % (disp_ctor, base_field))
        A('  *[ram]:%d (tmp) = %s;' % (psize, val_field))
    else:
        A('  tmp:4 = %s + %s;' % (disp_ctor, base_field))
        A('  %s = *[ram]:%d (tmp);' % (val_field, psize))
    A('}')
    A('')

sinc = '\n'.join(L)
open(LANG + '/ba22_group12.sinc', 'w').write(sinc)
print('wrote ba22_group12.sinc (%d lines, %d constructors)' % (len(L), len(entries)))

# ================= patch ba22.slaspec include =================
sl = open(LANG + '/ba22.slaspec').read()
if 'ba22_group12.sinc' not in sl:
    sl = sl.replace('@include "ba22_group11.sinc"',
                    '@include "ba22_group11.sinc"\n@include "ba22_group12.sinc"')
    open(LANG + '/ba22.slaspec', 'w').write(sl)
    print('added @include ba22_group12.sinc to ba22.slaspec')
else:
    print('ba22.slaspec already includes group 12')
print('DONE')