#!/usr/bin/env python3
"""Build g12mini-expect.txt: a diverse mini smoke set from the GT records.
Two records per byte0 value (c0..cf) = 32 records. No holes (group 12 is
exhaustive). Expected text = GT 'mnemonic ops' verbatim."""
import json
from collections import defaultdict

recs = json.load(open('/tmp/ba2-test/g12win-objdump.json'))
by_b0 = defaultdict(list)
holes = []
for r in recs:
    b0 = int(r['bytes'][0], 16)
    if r['mnemonic'] == '.word':
        holes.append(r)
    else:
        by_b0[b0].append(r)

assert not holes, "group 12 should have no holes"

picked = []
for b0 in sorted(by_b0):
    picked += by_b0[b0][:2]

with open('/tmp/ba2-test/g12mini-expect.txt', 'w') as f:
    for r in sorted(picked, key=lambda r: r['addr']):
        f.write('%x\t%s %s\n' % (r['addr'], r['mnemonic'], r['ops']))
print('wrote g12mini-expect.txt: %d records (0 holes)' % len(picked))