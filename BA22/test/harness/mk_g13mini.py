#!/usr/bin/env python3
"""Build g13mini-expect.txt: a diverse mini smoke set from the GT records.
Two records per byte0 value (d0..df) = 32 records, hole addresses included
(expected text <NODECODE>). Expected text = GT 'mnemonic ops' verbatim."""
import json
from collections import defaultdict

recs = json.load(open('/tmp/ba2-test/g13win-objdump.json'))
by_b0 = defaultdict(list)
for r in recs:
    b0 = int(r['bytes'][0], 16)
    by_b0[b0].append(r)

assert sorted(by_b0) == list(range(0xd0, 0xe0)), sorted(by_b0)

picked = []
for b0 in sorted(by_b0):
    picked += sorted(by_b0[b0], key=lambda r: r['addr'])[:2]

with open('/tmp/ba2-test/g13mini-expect.txt', 'w') as f:
    for r in sorted(picked, key=lambda r: r['addr']):
        exp = '<NODECODE>' if r['mnemonic'] == '.word' else '%s %s' % (r['mnemonic'], r['ops'])
        f.write('%x\t%s\n' % (r['addr'], exp))
print('wrote g13mini-expect.txt: %d records (%d holes)' %
      (len(picked), sum(1 for r in picked if r['mnemonic'] == '.word')))