#!/usr/bin/env python3
"""Decode a binary with pyba2's Instruction.lift, print disassembly."""
import os, sys
sys.path.insert(0, os.environ.get('BA2_PYBA2', '/tmp/pyba2'))
from isa.instructions import Instruction
import numpy as np

def decode(buf, vma=0, max_insns=100000):
    pos = 0
    count = 0
    while pos + 2 <= len(buf) and count < max_insns:
        chunk = np.frombuffer(buf[pos:pos+6], dtype=np.uint8)
        ins, size = None, 0
        err = None
        try:
            ins, size = Instruction.lift(chunk, vma + pos)
        except Exception as e:
            err = str(e)
        if err or size == 0:
            print(f"{vma+pos:08x}: <{'nomatch' if not err else 'err:' + err}> bytes={chunk[:4].tobytes().hex()}")
            size = 2
        else:
            ops = ", ".join(f"{k}={v}" for k, v in ins._operands.items())
            try:
                esil = ins.esil()
            except Exception:
                esil = ""
            print(f"{vma+pos:08x}: {ins.MNEMONIC:10s} {ops:44s} [{size}B] esil={esil}")
        pos += size
        count += 1

if __name__ == '__main__':
    fn = sys.argv[1]
    vma = int(sys.argv[2], 0) if len(sys.argv) > 2 else 0
    with open(fn, 'rb') as f:
        buf = f.read()
    decode(buf, vma)
