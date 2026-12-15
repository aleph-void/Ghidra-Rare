#!/usr/bin/env python3
"""Compare Ghidra group-2 probe output vs binutils ground truth."""
import json, re, sys

gt = {r['addr']: (r['mnemonic'], r['ops'], r['bytes']) for r in json.load(open('/tmp/ba2-test/g2win-objdump.json'))}

def norm(s):
    s = re.sub(r'\s+', '', s)      # kill all whitespace
    return s

got = {}
undecoded = []
with open('/tmp/ba2-test/fw-g2-decode.txt') as f:
    for line in f:
        line = line.rstrip('\n')
        if not line: continue
        addr_s, txt = line.split('\t', 1)
        got[int(addr_s, 16)] = txt

n_match = n_mismatch = n_missing = 0
mismatches = []
for addr, (mn, ops, byt) in sorted(gt.items()):
    if addr not in got:
        n_missing += 1
        if len(mismatches) < 20: mismatches.append((addr, byt, mn, ops, '<MISSING>'))
        continue
    gtxt = got[addr]
    # ghidra toString: "mnem ops..." - split mnemonic off
    parts = gtxt.split(None, 1)
    gmn = parts[0]
    gops = parts[1] if len(parts) > 1 else ''
    if norm(gmn) == norm(mn) and norm(gops) == norm(ops):
        n_match += 1
    else:
        n_mismatch += 1
        if len(mismatches) < 20: mismatches.append((addr, byt, mn, ops, gtxt))

total = len(gt)
print("total=%d match=%d mismatch=%d missing=%d" % (total, n_match, n_mismatch, n_missing))
if total:
    print("exact-match rate: %.4f%%" % (100.0 * n_match / total))
if mismatches:
    print("\nfirst mismatches (addr, bytes, expected, got):")
    for m in mismatches:
        print("  0x%x  %s  expected='%s %s'  got='%s'" % (m[0], ' '.join(m[1]), m[2], m[3], m[4]))
sys.exit(0 if n_mismatch == 0 and n_missing == 0 else 1)
