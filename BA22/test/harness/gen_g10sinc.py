#!/usr/bin/env python3
"""Generate ba22_group10.sinc (group nibble 0xA) from the binutils table.

Group 10 = 6-byte bw.*/fw.* instructions (byte0 0xa0..0xaf) on the 48-bit
MSB-first insn48 token (bits 47..44 = 0xa). Field conventions verified by
stages A/B/C and the full-table predictor (model_g10_predict.py 1377/1377):
  REG letters (A,B,D,R,Q): plain MSB-first field extraction + attach vars.
  LSB letters (I,H,o,p,u,z,g): value bit i = i-th pattern char -> rev_n
    idiom; SIG letters sign-extend from the reversed MSB.
  SIG prints signed, o/H print unsigned, REL (u,z) prints
    (inst_start + value) & 0xFFFFFFFF  -- the mask is REQUIRED: 125 GT
    records have targets wrapping past 2^32 (e.g. b.jal 0xd435fab4).
  g prints the raw signed value (no PC fold).

Every emitted expression is EVALUATED against g10win-objdump.json before
anything is written. Also patches the insn48 token block in
ba22_group8.sinc (marker-delimited) and adds the @include to ba22.slaspec.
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
    letters[m.group(1)] = (m.group(2), int(m.group(3)))

# ---- group-10 opcode rows ----
ROW = re.compile(r'\{\s*"([A-Za-z0-9_.]+)",\s*"([A-Za-z0-9_(),]+)",\s*'
                 r'"([0-9a-zA-Z -]+)",\s*(?:EF\([a-z_0-9]+\)|0),\s*([A-Z_0-9]+),\s*(it_\w+)\s*\}')
entries = []
for m in ROW.finditer(SRC):
    name, ops, pat = m.group(1), m.group(2), m.group(3)
    toks = pat.split()
    if toks[0] != '0xa':
        continue
    bits = []
    for tok in toks:
        if tok.startswith('0x'):
            nib = int(tok[2:], 16)
            bits += [('c', str((nib >> k) & 1)) for k in range(3, -1, -1)]
        else:
            for ch in tok:
                bits.append(('c', ch) if ch in '01' else (('f', None) if ch == '-' else ('l', ch)))
    assert len(bits) == 48, (name, len(bits))
    fixed = {p: int(b[1]) for p, b in enumerate(bits) if b[0] == 'c'}
    fields = defaultdict(list)
    for p, b in enumerate(bits):
        if b[0] == 'l':
            fields[b[1]].append(p)
    if name.startswith('bw.'):
        mn = 'b.' + name[3:]
    elif name.startswith('fw.'):
        mn = 'f.' + name[3:]
    else:
        mn = name
    entries.append({'name': name, 'mn': mn, 'ops': ops, 'fixed': fixed,
                    'fields': {k: v for k, v in fields.items()}})
assert len(entries) == 64, len(entries)

# ---- helpers (bitpos 0 = MSB of byte0; SLEIGH bit = 47 - bitpos) ----
def sleigh(p0, p1):
    return (47 - p1, 47 - p0)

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
    'I': dict(n=5,  sig=True,  rel=False, ctor='G10I', val='g10ival'),
    'H': dict(n=5,  sig=False, rel=False, ctor='G10H', val='g10hval'),
    'o': dict(n=24, sig=False, rel=False, ctor='G10O', val='g10oval'),
    'p': dict(n=24, sig=True,  rel=False, ctor='G10P', val='g10pval'),
    'g': dict(n=32, sig=True,  rel=False, ctor='G10G', val='g10gval'),
    'u': dict(n=28, sig=True,  rel=True,  ctor='G10U', val='g10uval'),
    'z': dict(n=32, sig=True,  rel=True,  ctor='G10Z', val='g10zval'),
}
for L, sp in IMM.items():
    fl, w = letters[L]
    assert w == sp['n'], (L, w, sp['n'])
    assert ('SIG' in fl) == sp['sig'], (L, fl)
    assert ('REL' in fl) == sp['rel'], (L, fl)
    assert 'LSB' in fl, (L, fl)

# letter -> unique bitpos range (assert; one ctor per letter)
lranges = defaultdict(set)
for e in entries:
    for L, ps in e['fields'].items():
        lranges[L].add((ps[0], ps[-1], len(ps)))
for L in IMM:
    assert len(lranges[L]) == 1, (L, lranges[L])
    sp = IMM[L]
    p0, p1, n = list(lranges[L])[0]
    assert n == sp['n']
    sp['range'] = (p0, p1)
    sp['raw'] = 'g10_raw_%d_%d' % (p0, p1)

# emitted RHS per immediate ctor
for L, sp in IMM.items():
    body = rev_expr(sp['raw'], sp['n'])
    vexpr = sext_expr(body, sp['n']) if sp['sig'] else body
    if sp['rel']:
        sp['rhs'] = '(inst_start + %s) & 0xFFFFFFFF' % vexpr
    elif sp['sig']:
        sp['rhs'] = vexpr            # sext_expr already parenthesizes the body
    else:
        sp['rhs'] = '(%s)' % vexpr   # parens: required for python eval, harmless in SLEIGH

# ---- register fields: name by bitpos range ----
regfields = {}   # (p0,p1) -> name
regletters = defaultdict(set)
for e in entries:
    for tok in e['ops'].split(','):
        tok = tok.strip()
        if tok.startswith('r') and tok[1:] in ('A', 'B', 'D', 'R', 'Q'):
            L = tok[1:]
            ps = e['fields'][L]
            assert ps == list(range(ps[0], ps[0] + 5)), (e['name'], L, ps)
            key = (ps[0], ps[-1])
            regfields[key] = 'g10_reg%d_%d' % key
            regletters[key].add(L)

# ---- fixed-run fields: name by SLEIGH range ----
fixfields = {}   # (p0,p1) -> (name, sleigh_lo, sleigh_hi)
fixuse = defaultdict(set)   # (lo,hi) -> set of values (for comments)
for e in entries:
    e['runs'] = []
    for run in fixed_runs(e['fixed']):
        p0, p1 = run[0], run[-1]
        lo, hi = sleigh(p0, p1)
        name = 'g10_f%d_%d' % (lo, hi)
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

# ================= cross-check: emitted text vs ground truth =================
recs = json.load(open('/tmp/ba2-test/g10win-objdump.json'))
n_ok = n_bad = n_hole = 0
mism = []
for r in recs:
    bs = bytes(int(x, 16) for x in r['bytes'])
    if len(bs) != 6:
        n_hole += 1
        assert r['mnemonic'] == '.word', r
        continue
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
    otoks = [t.strip() for t in e['ops'].split(',')]
    gtoks = got_ops.split(',')
    assert len(otoks) == len(gtoks), (hex(r['addr']), e['ops'], r['ops'])
    rendered = []
    for otok, gtok in zip(otoks, gtoks):
        if otok[0] == 'r':
            ps = e['fields'][otok[1:]]
            rendered.append('r%d' % msb_first([b[p] for p in ps]))
        else:
            sp = IMM[otok]
            ps = e['fields'][otok]
            raw = 0
            for p in ps:
                raw = (raw << 1) | b[p]
            ns = {sp['raw']: raw, 'inst_start': r['addr']}
            v = eval(sp['rhs'], ns)
            if sp['rel']:
                rendered.append('0x%x' % (v & 0xFFFFFFFF))
            elif sp['sig']:
                rendered.append('-0x%x' % -v if v < 0 else '0x%x' % v)
            else:
                rendered.append('0x%x' % (v & 0xFFFFFFFF))
    if e['mn'] == r['mnemonic'] and ','.join(rendered) == got_ops:
        n_ok += 1
    else:
        n_bad += 1
        if len(mism) < 10:
            mism.append((hex(r['addr']), ' '.join(r['bytes']),
                         'got=%s %s' % (r['mnemonic'], r['ops']),
                         'pred=%s %s' % (e['mn'], ','.join(rendered))))
assert n_hole == 102, n_hole
assert n_bad == 0, mism
print('emitted-text eval: ok=%d holes=%d bad=%d (GT records=%d)' % (n_ok, n_hole, n_bad, len(recs)))

# ================= emit ba22_group10.sinc =================
L = []
A = L.append
A('# ba22_group10.sinc - group 10: 6-byte branch/jump/ALU/multiply family')
A('#   (group nibble 0xA: byte0 0xa0..0xaf, 48-bit MSB-first insn48 token)')
A('#')
A('# Encoding families (binutils ba-isa-ba2.c group-10 rows, 64 entries):')
A('#   a0-a3  branch family: bits 8..9 select')
A('#           00/01/10/11 x {beqi bnei bgesi bgtsi | lesi bltsi bgeui bgtui')
A('#                          | bleui bltui beq bne | bges bgts bgeu bgtu}')
A('#           branchi: rB=bits 15..19, I=bits 10..14 (rev5, signed),')
A('#                    u=bits 20..47 (rev28, signed, PC-relative)')
A('#           branch:  rA=bits 10..14, rB=bits 15..19, u as above')
A('#   a4      b.jal(8-9=00) b.j(01) b.bf(10) b.bnf(11): z=bits 16..47')
A('#   a5      b.ja(8-9=00, g=bits 16..47 signed raw) / b.jma(01,b15=0)')
A('#             b.jmal(01,b15=1) / b.lma(10,b15=0) / b.sma(10,b15=1)')
A('#             / b.casewi(11,b15=0); rD or rB = bits 10..14, z as above')
A('#   a6      f.beq.s f.bne.s f.bge.s f.bgt.s (bits 8..9 = 00..11):')
A('#             rA=bits 10..14, rB=bits 15..19, u as branch family')
A('#   a7      NO ENTRIES -> decode HOLE (34 GT records, 1-byte .word)')
A('#   a8-ab   selector = byte5 bits 0..2 (pattern bitpos 45..47):')
A('#             000 b.mfspr 001 b.mtspr 010 b.addci 011 b.divi')
A('#             100 b.divui 101 b.muli  110 b.xori  111 -> HOLE')
A('#             rD/rA/rB straddle the byte0/byte1 boundary (bits 6..15);')
A('#             o/p = bits 16..39, H = bits 21..25 (muli)')
A('#   ac-af   multiply family (selector = pattern bitpos 42..47, bits')
A('#             40..41 WILD): 24 mnemonics; rD/rA/rB + H(bits 21..25')
A('#             LSB-first unsigned) / R / Q (bits 21..25)')
A('#')
A('# Display rules (all verified vs objdump ground truth, 1377/1377):')
A('#   REG fields print rN (attach variables). LSB immediate fields are')
A('#   bit-reversed (rev_n); SIG letters sign-extend (print -0x... when')
A('#   negative); o/H print unsigned. REL letters (u,z) print the ABSOLUTE')
A('#   target (inst_start + value) & 0xFFFFFFFF - the 32-bit mask is load-')
A('#   bearing: 125 GT targets wrap past 2^32 (e.g. b.jal 0xd435fab4).')
A('#   g (b.ja) prints the raw signed value, no PC fold.')
A('#')
A('# pcode: phase-1 display-only. Only b.j/b.jal assign PC (same verified')
A('# addr+offset convention as group 0 bt.j); every other constructor has')
A('# an empty body (flag/multiply semantics TODO). BA_IF_DELAY delay-slot')
A('# placement remains unmodeled (affects decompiler, not boundaries).')
A('#')
A('# Holes: byte0 0xa7 and the uncovered selector combinations match no')
A('# constructor -> Ghidra emits no instruction (GT .word records absent).')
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
A('#     rev_n maps pattern char i -> value bit i; SIG sexts from bit n-1) ---')
for Ltr in ('I', 'H', 'o', 'p', 'g', 'u', 'z'):
    sp = IMM[Ltr]
    p0, p1 = sp['range']
    fl = letters[Ltr][0]
    A('# %s: %d-bit, %s%s (letter table: %s)' % (
        Ltr, sp['n'], 'SIG ' if sp['sig'] else '', 'REL' if sp['rel'] else 'unsigned', fl))
    A('%s: %s is %s [' % (sp['ctor'], sp['val'], sp['raw']))
    A('  %s = %s;' % (sp['val'], sp['rhs']))
    A('] {')
    A('  export *[const]:4 %s;' % sp['val'])
    A('}')
    A('')

A('# --- instruction constructors (one per table entry; fixed-bit runs first,')
A('#     then operand bindings; entries are pairwise disjoint) ---')
PCODE = {'b.j': 'PC = G10Z;', 'b.jal': 'PC = G10Z;'}
cur_b0 = None
for e in entries:
    # family section comment on byte0 change
    b0run = [r for r in e['runs'] if r[1] == 40]  # SLEIGH lo=40 -> bitpos 0..7 run
    header = []
    for otok in [t.strip() for t in e['ops'].split(',')]:
        if otok[0] == 'r':
            ps = e['fields'][otok[1:]]
            header.append(regfields[(ps[0], ps[-1])])
        else:
            header.append(IMM[otok]['ctor'])
    cons = []
    for (name, lo, hi, val) in e['runs']:
        cons.append('%s=0x%x' % (name, val))
    for otok in [t.strip() for t in e['ops'].split(',')]:
        if otok[0] == 'r':
            ps = e['fields'][otok[1:]]
            cons.append(regfields[(ps[0], ps[-1])])
        else:
            cons.append(IMM[otok]['ctor'])
    pcode = PCODE.get(e['mn'], '')
    A('# %s %s' % (e['name'], e['ops']))
    A(':%s %s is %s %s {' % (e['mn'], ','.join(header), ' & '.join(cons), ''))
    if pcode:
        A('  %s' % pcode)
    A('}')
    A('')

sinc = '\n'.join(L)
open(LANG + '/ba22_group10.sinc', 'w').write(sinc)
print('wrote ba22_group10.sinc (%d lines, %d constructors)' % (len(L), len(entries)))

# ================= patch insn48 token block in ba22_group8.sinc =================
g8 = open(LANG + '/ba22_group8.sinc').read()
tok = ['  # --- group 10 fields (ba22_group10.sinc) - same token; fields are global ---',
       '  # (auto-generated by gen_g10sinc.py; regenerate, do not hand-edit)']
for key in sorted(fixfields):
    p0, p1 = key
    name, lo, hi = fixfields[key]
    vals = sorted(fixuse[(lo, hi)])
    vs = ','.join('0x%x' % v for v in vals)
    tok.append('  %s = (%d,%d)  # fixed run bitpos %d..%d (values: %s)' % (name, lo, hi, p0, p1, vs))
for key in sorted(regfields):
    p0, p1 = key
    tok.append('  %s = %s  # register field, bitpos %d..%d (%s)' % (
        regfields[key], sleigh(p0, p1), p0, p1, '/'.join(sorted(regletters[key]))))
seen_raw = set()
for Ltr in ('I', 'H', 'o', 'p', 'g', 'u', 'z'):
    sp = IMM[Ltr]
    if sp['raw'] in seen_raw:
        continue   # o/p and g/z share a window: one declaration, two ctors
    seen_raw.add(sp['raw'])
    p0, p1 = sp['range']
    tok.append('  %s = %s  # %s field, bitpos %d..%d (LSB-first, %d bits)' % (
        sp['raw'], sleigh(p0, p1), Ltr, p0, p1, sp['n']))
tok.append('  # --- end group 10 fields ---')
block = '\n'.join(tok)
M0 = '  # --- group 10 fields (ba22_group10.sinc) - same token; fields are global ---'
M1 = '  # --- end group 10 fields ---'
if M0 in g8 and M1 in g8:
    pre, rest = g8.split(M0, 1)
    _, post = rest.split(M1, 1)
    g8 = pre + block + post
else:
    anchor = '  g9_sel4  = (38,41)'
    i = g8.index(anchor)
    j = g8.index('\n;', i)   # token-closing ';' at column 0 (NOT the one inside the g9_sel4 comment)
    g8 = g8[:j] + '\n' + block + g8[j:]
open(LANG + '/ba22_group8.sinc', 'w').write(g8)
print('patched ba22_group8.sinc token block (%d fields)' % (len(fixfields) + len(regfields) + len(IMM)))

# ================= patch ba22.slaspec include =================
sl = open(LANG + '/ba22.slaspec').read()
if 'ba22_group10.sinc' not in sl:
    sl = sl.replace('@include "ba22_group9.sinc"',
                    '@include "ba22_group9.sinc"\n@include "ba22_group10.sinc"')
    open(LANG + '/ba22.slaspec', 'w').write(sl)
    print('added @include ba22_group10.sinc to ba22.slaspec')
else:
    print('ba22.slaspec already includes group 10')
print('DONE')