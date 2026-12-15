#!/usr/bin/env python3
"""Extract group-7 ground truth (first byte 0x70-0x7F) from v135-objdump.txt.

Output mirrors g4win: g7win-objdump.json (records: addr int, bytes list,
mnemonic, ops) + g7win-addrs.txt (hex, one per line).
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
        if 0x70 <= first <= 0x7f:
            recs.append({'addr': addr, 'bytes': bytes_,
                         'mnemonic': m.group(3), 'ops': m.group(4).strip()})

with open('/tmp/ba2-test/g7win-objdump.json', 'w') as f:
    json.dump(recs, f)
with open('/tmp/ba2-test/g7win-addrs.txt', 'w') as f:
    for r in recs:
        f.write('%x\n' % r['addr'])

from collections import Counter
c = Counter(r['mnemonic'] for r in recs)
bl = Counter(len(r['bytes']) for r in recs)
print("records:", len(recs))
print("byte lengths:", dict(bl))
for mn, n in c.most_common():
    print("  %-10s %d" % (mn, n))