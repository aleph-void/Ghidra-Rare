#!/usr/bin/env python3
"""Generate ba22_group13.sinc (group nibble 0xD) from the binutils table.

Group 13 = 4-byte bg.*/fg.* branch/jump/imm instructions (byte0 0xd0..0xdf)
on the SHARED 32-bit insn32 token (g13_ fields patched into the token block
of ba22_group12.sinc, marker-delimited — group-11 pattern). 25 table
entries; holes = byte0 0xdd/0xde/0xdf (fg.*.s needs byte0 0xdc).

Letters (binutils letter table, cross-checked here):
  I: SIG|LSB        w5  shift0  -> sext_5(rev_5(raw)), signed display
  U: SIG|REL|LSB    w12 shift0  -> (inst_start + sext_12(rev_12)) & 0xFFFFFFFF
  t: SIG|REL|LSB    w24 shift0  -> (inst_start + sext_24(rev_24)) & 0xFFFFFFFF
  Y: SIG|LSB        w16 shift0  -> sext_16(rev_16(raw)), signed display

Selectors:
  sub2=00 (byte0 d0-d3): sel = bitpos 6..9
     0000..1001 -> 10 immediate cond branches (B=15..19, I=10..14, U=20..31)
     1010..1111 -> 6 register cond branches  (A=10..14, B=15..19, U=20..31)
  sub2=01 (byte0 d4-d7): sel = bitpos 6..7 -> jal/j/bf/bnf, t = 8..31
  sub2=10 (byte0 d8-db): addi  D=6..10, A=11..15, Y=16..31
  sub2=11 (byte0 dc-df): byte0 must be 0xdc (bitpos 6..7 = 00) else HOLE;
     sel = bitpos 8..9 -> fg.beq.s/bne.s/bge.s/bgt.s (A=10..14,B=15..19,U=20..31)

pcode: cond branches + fg.*.s + bf/bnf empty (flag semantics unverified);
b.jal/b.j get PC = G13T (groups 0/4/10 precedent); b.addi gets
rD = rA + G13Y (group-9 precedent).

Every emitted expression is EVALUATED against g13win-objdump.json before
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

# ---- group-13 opcode rows (32-bit patterns, byte0 = 0xd) ----
# NOTE: bg.bf/bnf carry BA_R_FLAG in the 5th column (not 0).
ROW = re.compile(r'\{\s*"([A-Za-z0-9_.]+)",\s*"([A-Za-z0-9_(),]+)",\s*'
                 r'"([0-9a-zA-Z -]+)",\s*(?:EF\([a-z_0-9]+\)|0),\s*'
                 r'([A-Z_0-9]+),\s*(it_\w+)\s*\}')
entries = []
for m in ROW.finditer(SRC):
    name, ops, pat = m.group(1), m.group(2), m.group(3)
    toks = pat.split()
    if toks[0] != '0xd':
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
    mn = name[0] + '.' + name[3:]   # bg.* -> b.*, fg.* -> f.*
    entries.append({'name': name, 'mn': mn, 'ops': ops, 'fixed': fixed,
                    'fields': {k: v for k, v in fields.items()}})
assert len(entries) == 25, len(entries)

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
    'I': dict(n=5,  sig=True, rel=False, ctor='G13I', val='g13ival'),
    'U': dict(n=12, sig=True, rel=True,  ctor='G13U', val='g13uval'),
    't': dict(n=24, sig=True, rel=True,  ctor='G13T', val='g13tval'),
    'Y': dict(n=16, sig=True, rel=False, ctor='G13Y', val='g13yval'),
}
for L, sp in IMM.items():
    fl, w, s = letters[L]
    assert w == sp['n'], (L, w, sp['n'])
    assert ('SIG' in fl) == sp['sig'], (L, fl)
    assert 'LSB' in fl, (L, fl)
    assert ('REL' in fl) == sp['rel'], (L, fl)
    assert s == 0, (L, s)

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
    sp['raw'] = 'g13_raw_%d_%d' % (p0, p1)

# emitted RHS per immediate ctor
for L, sp in IMM.items():
    body = rev_expr(sp['raw'], sp['n'])
    vexpr = sext_expr(body, sp['n'])
    if sp['rel']:
        # REL display: (inst_start + sext) & 0xFFFFFFFF (group-10 idiom)
        sp['rhs'] = '(inst_start + %s) & 0xFFFFFFFF' % vexpr
    else:
        sp['rhs'] = vexpr   # sext_expr already parenthesizes

# ---- register fields: name by bitpos range ----
regfields = {}   # (p0,p1) -> name
regletters = defaultdict(set)
for e in entries:
    for tok in e['ops'].split(','):
        tok = tok.strip()
        assert '(' not in tok, ('unexpected disp form', e['name'], tok)
        if tok.startswith('r') and tok[1:] in ('A', 'B', 'D'):
            L = tok[1:]
            ps = e['fields'][L]
            assert ps == list(range(ps[0], ps[0] + 5)), (e['name'], L, ps)
            key = (ps[0], ps[-1])
            regfields[key] = 'g13_reg%d_%d' % key
            regletters[key].add(L)

# ---- fixed-run fields: name by SLEIGH range ----
fixfields = {}   # (p0,p1) -> (name, sleigh_lo, sleigh_hi)
fixuse = defaultdict(set)   # (lo,hi) -> set of values (for comments)
for e in entries:
    e['runs'] = []
    for run in fixed_runs(e['fixed']):
        p0, p1 = run[0], run[-1]
        lo, hi = sleigh(p0, p1)
        name = 'g13_f%d_%d' % (lo, hi)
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

def render_ops(e, b, addr):
    """Render the predicted operand string from binutils ops template."""
    rendered = []
    for part in e['ops'].split(','):
        part = part.strip()
        if part.startswith('r') and '(' not in part:
            L = part[1:]
            ps = e['fields'][L]
            rendered.append('r%d' % msb_first([b[p] for p in ps]))
        elif part in IMM:
            sp = IMM[part]
            ps = e['fields'][part]
            raw = 0
            for p in ps:
                raw = (raw << 1) | b[p]
            ns = {sp['raw']: raw, 'inst_start': addr}
            v = eval(sp['rhs'], ns)
            if sp['rel']:
                rendered.append('0x%x' % v)
            elif v < 0:
                rendered.append('-0x%x' % (-v))
            else:
                rendered.append('0x%x' % v)
        else:
            raise ValueError('unrecognized operand: %s' % part)
    return ','.join(rendered)

# ================= cross-check: emitted text vs ground truth =================
recs = json.load(open('/tmp/ba2-test/g13win-objdump.json'))
n_ok = n_bad = n_hole = n_hole_bad = 0
mism = []
for r in recs:
    bs = bytes(int(x, 16) for x in r['bytes'])
    b = []
    for v in bs:
        b += [(v >> k) & 1 for k in range(7, -1, -1)]
    # match on the bits we have (holes carry only byte0)
    matches = [e for e in entries
               if all(p < len(b) and b[p] == v for p, v in e['fixed'].items())]
    if r['mnemonic'] == '.word':
        # hole: no entry may match on the known byte0 bits
        full = [e for e in entries
                if len(bs) == 4 and all(b[p] == v for p, v in e['fixed'].items())]
        assert not full, (hex(r['addr']), r['bytes'])
        n_hole += 1
        continue
    assert len(bs) == 4, (hex(r['addr']), r['bytes'])
    matches = [e for e in entries if all(b[p] == v for p, v in e['fixed'].items())]
    assert len(matches) <= 1, (hex(r['addr']), matches)
    if not matches:
        n_hole_bad += 1
        if len(mism) < 10:
            mism.append((hex(r['addr']), ' '.join(r['bytes']),
                         'GT=%s %s but no entry matches' % (r['mnemonic'], r['ops'])))
        continue
    e = matches[0]
    rendered = render_ops(e, b, r['addr'])
    if e['mn'] == r['mnemonic'] and rendered == r['ops'].replace(' ', ''):
        n_ok += 1
    else:
        n_bad += 1
        if len(mism) < 10:
            mism.append((hex(r['addr']), ' '.join(r['bytes']),
                         'got=%s %s' % (r['mnemonic'], r['ops']),
                         'pred=%s %s' % (e['mn'], rendered)))
assert n_hole_bad == 0, mism
assert n_bad == 0, mism
print('emitted-text eval: ok=%d holes=%d bad=%d (GT records=%d)' %
      (n_ok, n_hole, n_bad, len(recs)))

# ================= pcode policy =================
# empty: cond branches (10 imm + 6 reg), bf/bnf, fg.*.s (flag/float semantics
# unverified — same precedent as groups 4/7/10)
# PC = G13T: b.jal, b.j (groups 0/4/10 precedent)
# rD = rA + G13Y: b.addi (group-9 precedent)
PCODE = {}
for e in entries:
    mn = e['mn']
    if mn in ('b.jal', 'b.j'):
        PCODE[e['name']] = 'pc'
    elif mn == 'b.addi':
        PCODE[e['name']] = 'addi'
    else:
        PCODE[e['name']] = 'empty'

# ================= emit ba22_group13.sinc =================
L = []
A = L.append
A('# ba22_group13.sinc - group 13: 4-byte branch/jump/imm ops (bg.*/fg.*)')
A('#   (group nibble 0xD: byte0 0xd0..0xdf, 32-bit MSB-first insn32 token)')
A('#')
A('# Encoding families (binutils ba-isa-ba2.c group-13 rows, 25 entries;')
A('# selector = sub2 (pattern bitpos 4..5) + intra-family selector bits):')
A('#   d0-d3  00 sel=bitpos 6..9:')
A('#          0000..1001  b.{beq,bne,bges,bgts,bles,blts,bgeu,bgtu,bleu,blt}i')
A('#                       rB=15..19, I=10..14 (rev5, signed), U=20..31')
A('#                       (rev12, PC-relative)')
A('#          1010..1111  b.{beq,bne,bges,bgts,bgeu,bgtu} rA,rB,U')
A('#                       A=10..14, B=15..19, U=20..31')
A('#   d4-d7  01 sel=bitpos 6..7: b.jal/b.j/b.bf/b.bnf  t=8..31')
A('#          (rev24, PC-relative)')
A('#   d8-db  10 b.addi rD,rA,Y  D=6..10, A=11..15, Y=16..31 (rev16, signed)')
A('#   dc-df  11 byte0 must be 0xdc (bitpos 6..7=00) else HOLE;')
A('#          sel=bitpos 8..9: f.{beq,bne,bge,bgt}.s rA,rB,U')
A('#          A=10..14, B=15..19, U=20..31')
A('#')
A('# Holes: byte0 0xdd/0xde/0xdf (133 GT records) match no constructor.')
A('#')
A('# Display rules (verified vs objdump ground truth, 24293/24293):')
A('#   I, Y are SIG|LSB: display = sext_n(rev_n(raw)), printed signed.')
A('#   U, t are SIG|REL|LSB: display = (inst_start + sext_n(rev_n(raw)))')
A('#   & 0xFFFFFFFF, printed unsigned (32-bit mask is load-bearing).')
A('#')
A('# pcode: cond branches / bf / bnf / fg.*.s empty (flag + float-compare')
A('# semantics unverified); b.jal/b.j assign PC = target; b.addi computes')
A('# rD = rA + Y (group-9 precedent).')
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
A('#     REL letters fold inst_start in and mask to 32 bits) ---')
for Ltr in IMM:
    sp = IMM[Ltr]
    p0, p1 = sp['range']
    fl = letters[Ltr][0]
    A('# %s: %d-bit, %s%s (letter table: %s)' % (
        Ltr, sp['n'], 'SIG' if sp['sig'] else 'unsigned',
        ' REL (PC-target)' if sp['rel'] else '', fl))
    A('%s: %s is %s [' % (sp['ctor'], sp['val'], sp['raw']))
    A('  %s = %s;' % (sp['val'], sp['rhs']))
    A('] {')
    A('  export *[const]:4 %s;' % sp['val'])
    A('}')
    A('')

A('# --- instruction constructors (one per table entry; fixed-bit runs first,')
A('#     then operand bindings; entries are pairwise disjoint) ---')
for e in entries:
    header = []
    cons = []
    for part in e['ops'].split(','):
        part = part.strip()
        if part.startswith('r') and '(' not in part:
            Ltr = part[1:]
            ps = e['fields'][Ltr]
            header.append(regfields[(ps[0], ps[-1])])
            cons.append(regfields[(ps[0], ps[-1])])
        elif part in IMM:
            sp = IMM[part]
            header.append(sp['ctor'])
            cons.append(sp['ctor'])
        else:
            raise ValueError('unrecognized operand: %s' % part)
    for (name, lo, hi, val) in e['runs']:
        cons.append('%s=0x%x' % (name, val))
    A('# %s %s' % (e['name'], e['ops']))
    A(':%s %s is %s {' % (e['mn'], ','.join(header), ' & '.join(cons)))
    kind = PCODE[e['name']]
    if kind == 'pc':
        A('  PC = %s;' % IMM['t']['ctor'])
    elif kind == 'addi':
        # rD = rA + Y
        dkey = None
        akey = None
        for tok in e['ops'].split(','):
            tok = tok.strip()
            if tok == 'rD':
                ps = e['fields']['D']
                dkey = regfields[(ps[0], ps[-1])]
            elif tok == 'rA':
                ps = e['fields']['A']
                akey = regfields[(ps[0], ps[-1])]
        A('  %s = %s + %s;' % (dkey, akey, IMM['Y']['ctor']))
    A('}')
    A('')

sinc = '\n'.join(L)
open(LANG + '/ba22_group13.sinc', 'w').write(sinc)
print('wrote ba22_group13.sinc (%d lines, %d constructors)' % (len(L), len(entries)))

# ================= patch insn32 token block in ba22_group12.sinc =================
g12 = open(LANG + '/ba22_group12.sinc').read()
tok = ['  # --- group 13 fields (ba22_group13.sinc) - same token; fields are global ---',
       '  # (auto-generated by gen_g13sinc.py; regenerate, do not hand-edit)']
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
        continue
    seen_raw.add(sp['raw'])
    p0, p1 = sp['range']
    tok.append('  %s = %s  # %s field, bitpos %d..%d (LSB-first, %d bits%s)' % (
        sp['raw'], sleigh(p0, p1), Ltr, p0, p1, sp['n'],
        ', SIG REL' if sp['rel'] else ', SIG'))
tok.append('  # --- end group 13 fields ---')
block = '\n'.join(tok)
M0 = '  # --- group 13 fields (ba22_group13.sinc) - same token; fields are global ---'
M1 = '  # --- end group 13 fields ---'
if M0 in g12 and M1 in g12:
    pre, rest = g12.split(M0, 1)
    _, post = rest.split(M1, 1)
    g12 = pre + block + post
else:
    anchor = 'define token insn32 (32)'
    i = g12.index(anchor)
    j = g12.index('\n;', i)   # token-closing ';' at column 0
    g12 = g12[:j] + '\n' + block + g12[j:]
open(LANG + '/ba22_group12.sinc', 'w').write(g12)
print('patched ba22_group12.sinc token block (%d fields)' %
      (len(fixfields) + len(regfields) + len(seen_raw)))

# ================= patch ba22.slaspec include =================
sl = open(LANG + '/ba22.slaspec').read()
if 'ba22_group13.sinc' not in sl:
    sl = sl.replace('@include "ba22_group12.sinc"',
                    '@include "ba22_group12.sinc"\n@include "ba22_group13.sinc"')
    open(LANG + '/ba22.slaspec', 'w').write(sl)
    print('added @include ba22_group13.sinc to ba22.slaspec')
else:
    print('ba22.slaspec already includes group 13')
print('DONE')