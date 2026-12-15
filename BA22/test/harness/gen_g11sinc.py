#!/usr/bin/env python3
"""Generate ba22_group11.sinc (group nibble 0xB) from the binutils table.

Group 11 = 6-byte bw.cop* coprocessor instructions (byte0 0xb0..0xbf) on
the 48-bit MSB-first insn48 token (bits 47..44 = 0xb). Only 3 table
entries (copdss/copd/cop); selector = pattern bitpos 4..5. Field
conventions carry over from group 10 (verified there, re-verified here
against g11win-objdump.json before anything is written):
  REG letters (A,B,D): plain MSB-first field extraction + attach vars.
  LSB letters (H,g,y,x): value bit i = i-th pattern char -> rev_n idiom;
    SIG letter (g) sign-extends from the reversed MSB; H/x/y unsigned.
  No REL letters in this group -> no PC fold.

Every emitted expression is EVALUATED against g11win-objdump.json before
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

# ---- group-11 opcode rows ----
ROW = re.compile(r'\{\s*"([A-Za-z0-9_.]+)",\s*"([A-Za-z0-9_(),]+)",\s*'
                 r'"([0-9a-zA-Z -]+)",\s*(?:EF\([a-z_0-9]+\)|0),\s*([A-Z_0-9]+),\s*(it_\w+)\s*\}')
entries = []
for m in ROW.finditer(SRC):
    name, ops, pat = m.group(1), m.group(2), m.group(3)
    toks = pat.split()
    if toks[0] != '0xb':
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
assert len(entries) == 3, len(entries)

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
    'H': dict(n=5,  sig=False, rel=False, ctor='G11H', val='g11hval'),
    'g': dict(n=32, sig=True,  rel=False, ctor='G11G', val='g11gval'),
    'y': dict(n=27, sig=False, rel=False, ctor='G11Y', val='g11yval'),
    'x': dict(n=10, sig=False, rel=False, ctor='G11X', val='g11xval'),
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
    sp['raw'] = 'g11_raw_%d_%d' % (p0, p1)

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
            regfields[key] = 'g11_reg%d_%d' % key
            regletters[key].add(L)

# ---- fixed-run fields: name by SLEIGH range ----
fixfields = {}   # (p0,p1) -> (name, sleigh_lo, sleigh_hi)
fixuse = defaultdict(set)   # (lo,hi) -> set of values (for comments)
for e in entries:
    e['runs'] = []
    for run in fixed_runs(e['fixed']):
        p0, p1 = run[0], run[-1]
        lo, hi = sleigh(p0, p1)
        name = 'g11_f%d_%d' % (lo, hi)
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
recs = json.load(open('/tmp/ba2-test/g11win-objdump.json'))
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
assert n_hole == 128, n_hole
assert n_bad == 0, mism
print('emitted-text eval: ok=%d holes=%d bad=%d (GT records=%d)' % (n_ok, n_hole, n_bad, len(recs)))

# ================= emit ba22_group11.sinc =================
L = []
A = L.append
A('# ba22_group11.sinc - group 11: 6-byte coprocessor ops (bw.cop*)')
A('#   (group nibble 0xB: byte0 0xb0..0xbf, 48-bit MSB-first insn48 token)')
A('#')
A('# Encoding families (binutils ba-isa-ba2.c group-11 rows, 3 entries;')
A('# selector = pattern bitpos 4..5 = byte0 bits 4..5):')
A('#   b0-b3  00 b.copdss rD,rA,rB,y  rD=bits 6..10, rA=bits 11..15,')
A('#          rB=bits 16..20, y=bits 21..47 (rev27, unsigned)')
A('#   b4-b7  01 b.copd   rD,g,H      rD=bits 6..10, H=bits 11..15')
A('#          (rev5, unsigned), g=bits 16..47 (rev32, signed raw)')
A('#   b8-bb  10 b.cop    g,x         g=bits 16..47 (rev32, signed raw),')
A('#          x=bits 6..15 (rev10, unsigned)')
A('#   bc-bf  11 -> decode HOLE (128 GT records, 1-byte .word)')
A('#')
A('# Display rules (verified vs objdump ground truth, 468/468):')
A('#   REG fields print rN (attach variables). LSB immediate fields are')
A('#   bit-reversed (rev_n); SIG letters sign-extend (print -0x... when')
A('#   negative — g in copd/cop); H/x/y print unsigned. No REL letters,')
A('#   no PC fold in this group.')
A('#')
A('# pcode: phase-1 display-only. copdss/copd/cop are coprocessor ops')
A('# with unverified semantics — every constructor has an empty body')
A('# (same precedent as groups 7/10).')
A('#')
A('# Holes: byte0 0xbc..0xbf (selector 11) matches no constructor ->')
A('# Ghidra emits no instruction (GT .word records absent).')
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
for Ltr in IMM:
    sp = IMM[Ltr]
    p0, p1 = sp['range']
    fl = letters[Ltr][0]
    A('# %s: %d-bit, %s%s (letter table: %s)' % (
        Ltr, sp['n'], 'SIG signed' if sp['sig'] else 'unsigned',
        ' REL' if sp['rel'] else '', fl))
    A('%s: %s is %s [' % (sp['ctor'], sp['val'], sp['raw']))
    A('  %s = %s;' % (sp['val'], sp['rhs']))
    A('] {')
    A('  export *[const]:4 %s;' % sp['val'])
    A('}')
    A('')

A('# --- instruction constructors (one per table entry; fixed-bit runs first,')
A('#     then operand bindings; entries are pairwise disjoint) ---')
PCODE = {}   # cop ops: no verified pcode (display-only phase 1)
for e in entries:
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
open(LANG + '/ba22_group11.sinc', 'w').write(sinc)
print('wrote ba22_group11.sinc (%d lines, %d constructors)' % (len(L), len(entries)))

# ================= patch insn48 token block in ba22_group8.sinc =================
g8 = open(LANG + '/ba22_group8.sinc').read()
tok = ['  # --- group 11 fields (ba22_group11.sinc) - same token; fields are global ---',
       '  # (auto-generated by gen_g11sinc.py; regenerate, do not hand-edit)']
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
for Ltr in IMM:
    sp = IMM[Ltr]
    if sp['raw'] in seen_raw:
        continue   # o/p and g/z share a window: one declaration, two ctors
    seen_raw.add(sp['raw'])
    p0, p1 = sp['range']
    tok.append('  %s = %s  # %s field, bitpos %d..%d (LSB-first, %d bits)' % (
        sp['raw'], sleigh(p0, p1), Ltr, p0, p1, sp['n']))
tok.append('  # --- end group 11 fields ---')
block = '\n'.join(tok)
M0 = '  # --- group 11 fields (ba22_group11.sinc) - same token; fields are global ---'
M1 = '  # --- end group 11 fields ---'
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
if 'ba22_group11.sinc' not in sl:
    sl = sl.replace('@include "ba22_group10.sinc"',
                    '@include "ba22_group10.sinc"\n@include "ba22_group11.sinc"')
    open(LANG + '/ba22.slaspec', 'w').write(sl)
    print('added @include ba22_group11.sinc to ba22.slaspec')
else:
    print('ba22.slaspec already includes group 11')
print('DONE')