#!/usr/bin/env python3
"""Compare Ghidra group-7 probe output vs binutils ground truth.

Group-5 specifics vs compare_g4.py:
  - 853 ground-truth records are `.word` (decode holes: byte0 0x5C..0x5F
    with byte2 high nibble NOT in {0xC, 0xD}). The predicted hole set
    matches the objdump `.word` set EXACTLY both directions (verified in
    the hole-model check). Holes are EXCLUDED from the match rate and
    ASSERTED absent from the Ghidra probe output (probe drops .byte/
    undefined results).
  - Expected: 2,079 match / 853 hole_ok / 0 mismatch / 0 missing.
"""
import json, re, sys

gt = {r['addr']: (r['mnemonic'], r['ops'], r['bytes']) for r in json.load(open('/tmp/ba2-test/g7win-objdump.json'))}
N_HOLES = 1340

def norm(s):
    return re.sub(r'\s+', '', s)

got = {}
with open('/tmp/ba2-test/fw-g7-decode.txt') as f:
    for line in f:
        line = line.rstrip('\n')
        if not line: continue
        addr_s, txt = line.split('\t', 1)
        got[int(addr_s, 16)] = txt

n_match = n_mismatch = n_missing = n_hole_ok = n_hole_bad = 0
mismatches = []
for addr, (mn, ops, byt) in sorted(gt.items()):
    if mn == '.word':
        # hole: Ghidra must NOT have decoded this address
        if addr in got:
            n_hole_bad += 1
            if len(mismatches) < 20: mismatches.append((addr, byt, '.word (hole)', '', got[addr]))
        else:
            n_hole_ok += 1
        continue
    if addr not in got:
        n_missing += 1
        if len(mismatches) < 20: mismatches.append((addr, byt, mn, ops, '<MISSING>'))
        continue
    gtxt = got[addr]
    parts = gtxt.split(None, 1)
    gmn = parts[0]
    gops = parts[1] if len(parts) > 1 else ''
    if norm(gmn) == norm(mn) and norm(gops) == norm(ops):
        n_match += 1
    else:
        n_mismatch += 1
        if len(mismatches) < 20: mismatches.append((addr, byt, mn, ops, gtxt))

total = len(gt) - N_HOLES
print("total=%d match=%d mismatch=%d missing=%d hole_ok=%d hole_bad=%d" %
      (len(gt), n_match, n_mismatch, n_missing, n_hole_ok, n_hole_bad))
if total:
    print("exact-match rate (non-hole): %.4f%%" % (100.0 * n_match / total))
if mismatches:
    print("\nfirst mismatches (addr, bytes, expected, got):")
    for m in mismatches:
        print("  0x%x  %s  expected='%s %s'  got='%s'" % (m[0], ' '.join(m[1]), m[2], m[3], m[4]))
sys.exit(0 if n_mismatch == 0 and n_missing == 0 and n_hole_bad == 0 else 1)