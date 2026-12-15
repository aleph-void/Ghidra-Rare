#!/usr/bin/env python3
"""Assemble group-0 BA2 instructions per pyba2 encoding model.

Encoding strings (MSB-first bit concatenation, per pyba2 decorators.py):
  bt.movi rD,G : "0x0 00 DDDDD 0 gggg"   (first g = LSB of G)
  bt.addi rD,G : "0x0 00 DDDDD 1 gggg"
  bt.mov  rD,rA: "0x0 01 DDDDD AAAAA"
  bt.add  rD,rA: "0x0 10 DDDDD AAAAA"
  bt.j    T    : "0x0 11 tttttt tttttt"  (first t = LSB of T)
LSB-flagged fields: stream bit i (from field start) = value bit i.
"""
import struct

def pack(enc_bits):
    """enc_bits: string of '0','1' (MSB-first). Returns 16-bit int."""
    v = 0
    for c in enc_bits:
        v = (v << 1) | int(c)
    return v

def lsb_bits(value, width):
    """Value -> stream bit string, first bit = LSB."""
    bits = []
    for i in range(width):
        bits.append('1' if (value >> i) & 1 else '0')
    return bits

def reg_bits(r):
    return ['1' if (r >> (4 - i)) & 1 else '0' for i in range(5)]

def movi(rd, g):
    gb = lsb_bits(g & 0xF, 4)
    return pack('0000' + '00' + ''.join(reg_bits(rd)) + '0' + ''.join(gb))

def addi(rd, g):
    gb = lsb_bits(g & 0xF, 4)
    return pack('0000' + '00' + ''.join(reg_bits(rd)) + '1' + ''.join(gb))

def mov(rd, ra):
    return pack('0000' + '01' + ''.join(reg_bits(rd)) + ''.join(reg_bits(ra)))

def add(rd, ra):
    return pack('0000' + '10' + ''.join(reg_bits(rd)) + ''.join(reg_bits(ra)))

def bj(t):
    tb = lsb_bits(t & 0x3FF, 10)
    return pack('0000' + '11' + ''.join(tb))

if __name__ == '__main__':
    cases = [
        ('bt.movi r5, -1',   movi(5, -1 & 0xF)),
        ('bt.movi r5, 7',    movi(5, 7)),
        ('bt.movi r0, -8',   movi(0, -8 & 0xF)),
        ('bt.addi r10, -8',  addi(10, -8 & 0xF)),
        ('bt.addi r10, 3',   addi(10, 3)),
        ('bt.mov r3, r7',    mov(3, 7)),
        ('bt.add r3, r7',    add(3, 7)),
        ('bt.j +511',        bj(511)),
        ('bt.j -512',        bj(-512 & 0x3FF)),
        ('bt.j -1',          bj(-1 & 0x3FF)),
        ('bt.j +2',          bj(2)),
        ('bt.j +0',          bj(0)),
    ]
    with open('test.bin', 'wb') as f:
        for name, val in cases:
            print(f"{name:20s} -> 0x{val:04x}")
            f.write(struct.pack('>H', val))
    print(f"wrote {len(cases)*2} bytes to test.bin")
