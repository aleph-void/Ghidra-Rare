#!/usr/bin/env python3
import os
"""Auto-derive group-10 (byte0 0xA0-0xAF) dispatch model from the binutils
table in ba-isa-ba2.c, then cross-check against the V135 ground truth.

Output: g10-model.json  {mnemonic: {lens: [...], fixed: {bytepos: {bit:(val)}},
           layout: 'pattern'|'fields'}}
Layout 'fields' = register-field instructions (rA/rB/rD/rQ/... OPTYPE_REG);
the register layout is DERIVED EMPIRICALLY from ground truth, the table
string only provides the fixed template.
"""
import json, re, sys
from collections import defaultdict

TABLE = os.environ.get('BA2_TABLE', os.path.expanduser('~/ba2-toolchain/src/binutils-2.22-ba-r33675/bfd/ba-isa-ba2.c'))
SRC = open(TABLE).read()

# ---- parse letters ----
letters = {}
for m in re.finditer(r"\{\s*'([A-Za-z])',\s*OPTYPE_([A-Z_| ]+?),\s*(\d+),\s*(\d+)\s*\}", SRC[:SRC.find('ba_letter') + 20000]):
    name, flags, width, _pad = m.group(1), m.group(2), int(m.group(3)), int(m.group(4))
    letters[name] = (flags, width)

# ---- parse opcode table rows: { "name", "ops", "0xa 00 ...", EF(...), 0, it_x }, ----
rows = []
ROW = re.compile(r'\{\s*"([A-Za-z0-9_.]+)",\s*"([A-Za-z0-9_(),]+)",\s*"([0-9a-zA-Z -]+)",\s*(EF\([a-z_0-9]+\)|0),\s*([A-Z_0-9]+),\s*(it_\w+)\s*\}')
for m in ROW.finditer(SRC):
    rows.append({'name': m.group(1), 'ops': m.group(2), 'pat': m.group(3),
                 'ef': m.group(4), 'it': m.group(6)})

# group 10: byte0 top nibble = 0xa
g10 = [r for r in rows if r['pat'].split()[0] == '0xa']
print("group-10 table entries:", len(g10))

def expand(pat):
    """Return list of 128 bit values (0/1/None) + ops-per-bit info."""
    bits = []          # (letter or None, pad)
    for tok in pat.split()[1:]:
        if len(tok) == 1 and tok in '01':
            bits.append((('c', tok), None))
        elif len(tok) > 1 and re.fullmatch(r'[A-Z](\s*\d*)?', tok):
            pass
    # more robust: scan tokens
    bits = []
    for tok in pat.split():
        if tok.startswith('0x'):
            nib = int(tok[2:], 16)
            for k in range(3, -1, -1):
                bits.append(('c', str((nib >> k) & 1)))
            continue
        for ch in tok:
            if ch in ('0', '1'):
                bits.append(('c', ch))
            else:
                bits.append(('l', ch, 0))
    return bits

model = {}
for r in g10:
    bits = expand(r['pat'])
    nbits = len(bits)
    assert nbits in (48, 64, 128), (r['name'], nbits)
    flags_ops = r['ops']
    has_reg = bool(re.search(r'r[A-Za-z]', flags_ops)) or any(
        b[0] == 'l' and b[1] in letters and 'REG' in letters[b[1]][0] for b in bits)
    fixed = {}
    for pos in range(16):
        window = bits[pos * 8:(pos + 1) * 8]  # MSB-first: byte0 = tokens[0..7]
        for k, b in enumerate(window):
            bitpos = pos * 8 + k              # bit numbering MSB-first within token
            if b[0] == 'c' and b[1] in ('0', '1'):
                fixed[bitpos] = int(b[1])
    gt = r['name']
    if gt.startswith(('bw.', 'bn.')):
        gt = 'b.' + gt[3:]
    elif gt.startswith('bt.'):
        gt = 't.' + gt[3:]
    elif gt.startswith('fw.'):
        gt = 'f.' + gt[3:]
    model[gt] = {'table': r['name'], 'ops': flags_ops, 'fixed': fixed,
                 'it': r['it'], 'ef': r['ef'], 'nbits': nbits}
    model[gt]['reg_layout'] = has_reg

# ---- cross-check against ground truth ----
recs = json.load(open('/tmp/ba2-test/g10win-objdump.json'))
by_mn = defaultdict(list)
for rec in recs:
    by_mn[rec['mnemonic']].append(rec)

problems = []
for mn, rs in by_mn.items():
    if mn not in model:
        problems.append(f"GT mnemonic {mn} not in table")
        continue
    ent = model[mn]
    lens = sorted(set(len(r['bytes']) for r in rs))
    ent['lens'] = lens
    ent['count'] = len(rs)
    # check fixed bits per length
    patlen = ent['nbits']
    for L in lens:
        if L * 8 != patlen:
            continue
        sub = [r for r in rs if len(r['bytes']) == L]
        for pos in range(L):
            for bitpos, want in ent['fixed'].items():
                if bitpos // 8 != pos:
                    continue
                bit = 7 - (bitpos % 8)  # MSB-first bitpos -> LSB-first index within byte
                for r in sub:
                    v = int(r['bytes'][pos], 16)
                    got = (v >> bit) & 1
                    if got != want:
                        problems.append(f"{mn} @{r['addr']}: byte{pos} bit{bitpos} want {want} got {got} ({r['bytes']})")

# holes: table-predicted rejects
for name, ent in model.items():
    pass

print("\n--- fixed-bit mismatches vs ground truth: %d ---" % len(problems))
for p in problems[:40]:
    print(" ", p)

# ---- empirical field layout derivation (regs instructions) ----
def derive_fields(mn):
    """Find candidate bit ranges shared by all records of mn: for each reg
    operand in ops order, try to find 5-bit window consistent across records
    matching distinctness (rA != rB usually)."""
    rs = [r for r in by_mn[mn] if len(r['bytes']) == 6 and r['mnemonic'] == mn]
    if not rs:
        return None
    regs = [t.strip() for t in model[mn]['ops'].split(',') if re.fullmatch(r'r[A-Z]', t.strip())]
    return regs

print("\n--- reg-field instructions (ops) ---")
for name, ent in sorted(model.items()):
    ops = ent['ops']
    if re.search(r'r[A-Z]', ops):
        n = sum(1 for r in recs if r['mnemonic'] == name)
        print("  %-10s ops=%-20s n=%d lens=%s" % (name, ops, n, ent.get('lens')))

json.dump(model, open('/tmp/ba2-test/g10-model.json', 'w'), indent=1, sort_keys=True)
print("\nwrote /tmp/ba2-test/g10-model.json")