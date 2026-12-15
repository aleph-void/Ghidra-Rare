#!/usr/bin/env python3
"""Extract group-11 ground truth (first byte 0xB0-0xBF) from v135-objdump.txt.

Output mirrors g7win/g8win/g9win: g11win-objdump.json (records: addr int,
bytes list, mnemonic, ops) + g11win-addrs.txt (hex, one per line).
1-byte `.word` hole records are kept as-is; model_g11.py re-reads the
full 6-byte window from the firmware image for them.
"""
import json, re

LINE = re.compile(r'^\s*([0-9a-f]+):\t((?:[0-9a-f]{2} )+)\s*\t(\S+)\s*\t?(.*)$')

recs = []
with open('/tmp/ba2-test/v135-objdump.txt') as f:
    for line in f:
        m = LINE.match(line.rstrip('\n'))
        if not m:
            continue
        addr = int(m.group(1), 16)
        bytes_ = m.group(2).split()
        if not bytes_:
            continue
        first = int(bytes_[0], 16)
        if 0xb0 <= first <= 0xbf:
            recs.append({'addr': addr, 'bytes': bytes_,
                         'mnemonic': m.group(3), 'ops': m.group(4).strip()})

with open('/tmp/ba2-test/g11win-objdump.json', 'w') as f:
    json.dump(recs, f)
with open('/tmp/ba2-test/g11win-addrs.txt', 'w') as f:
    for r in recs:
        f.write('%x\n' % r['addr'])

from collections import Counter
c = Counter(r['mnemonic'] for r in recs)
bl = Counter(len(r['bytes']) for r in recs)
print("records:", len(recs))
print("byte lengths:", dict(bl))
for mn, n in c.most_common():
    print("  %-10s %d" % (mn, n))