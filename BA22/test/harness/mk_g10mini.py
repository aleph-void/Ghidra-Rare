#!/usr/bin/env python3
"""Build g10mini-expect.txt: a diverse mini smoke set from the GT records.
Two non-hole records per byte0 value (a0..af) + three hole records.
Expected text = GT 'mnemonic ops' verbatim (holes -> <UNDEF>)."""
import json
from collections import defaultdict

recs = json.load(open('/tmp/ba2-test/g10win-objdump.json'))
by_b0 = defaultdict(list)
holes = []
for r in recs:
    b0 = int(r['bytes'][0], 16)
    if r['mnemonic'] == '.word':
        holes.append(r)
    else:
        by_b0[b0].append(r)

picked = []
for b0 in sorted(by_b0):
    picked += by_b0[b0][:2]
picked += holes[:3]

with open('/tmp/ba2-test/g10mini-expect.txt', 'w') as f:
    for r in sorted(picked, key=lambda r: r['addr']):
        exp = '<NODECODE>' if r['mnemonic'] == '.word' else '%s %s' % (r['mnemonic'], r['ops'])
        f.write('%x\t%s\n' % (r['addr'], exp))
print('wrote g10mini-expect.txt: %d records (%d holes)' %
      (len(picked), sum(1 for r in picked if r['mnemonic'] == '.word')))