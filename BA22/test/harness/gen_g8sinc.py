#!/usr/bin/env python3
"""Generate ba22_group8.sinc (BA22 group 8: bw.* 6-byte wide load/store).

Emits the file with the 32-term rev32 expressions computed programmatically
(no hand-typing typos). Field math cross-checked against model_g8.py:
  g8_ofraw field value bit k == token position k (big-endian token,
  first-fetched bit at the high end); rev32 maps ofraw bit k -> result
  bit 31-k, identical to model_g8.py's rev(bits(t,31,0),32).
"""

TERMS = []
for k in range(32):
    # (raw & (1<<k)) equals 1<<k, so moving bit k to result bit 31-k
    # needs a LEFT shift of 31-2k (or RIGHT shift 2k-31 for k >= 16).
    # Same idiom as group 0's T (10-bit: <<9,7,5,3,1 >>1,3,5,7,9) and
    # group 2's N (8-bit: <<7,5,3,1 >>1,3,5,7).
    if 31 - 2 * k >= 0:
        TERMS.append("((g8_ofraw & 0x%08X) << %d)" % (1 << k, 31 - 2 * k))
    else:
        TERMS.append("((g8_ofraw & 0x%08X) >> %d)" % (1 << k, 2 * k - 31))

def rev32_lines(indent, wrapped):
    """rev32 expression, 8 terms per line. wrapped=True adds outer parens."""
    lines = []
    for i in range(0, 32, 8):
        chunk = " | ".join(TERMS[i:i+8])
        lead = "( " if (wrapped and i == 0) else ("  | " if i > 0 else "")
        tail = " )" if (wrapped and i == 24) else ""
        lines.append(indent + lead + chunk + tail)
    return "\n".join(lines)

REV32 = rev32_lines("  ", True)

HEADER = """# BA22 group 8: bw.* 6-byte wide load/store instructions (group nibble 0x8)
#
# Encoding layout (48-bit MSB-first token insn48; bits 47..44 = 1000;
# sub2 = bits 43..42; rX = bits 41..37 (rB stores / rD loads); rA = bits
# 36..32; offset region = bits 31..0):
#
#   sub2=0 (byte0 0x80..0x83): b.sb   off(rA),rX    K=0  off = rev32(bits 31..0)
#   sub2=1 (byte0 0x84..0x87): b.lbz  rX,off(rA)    K=0  off = rev32(bits 31..0)
#   sub2=2 (byte0 0x88..0x8B): bit31=0 b.sh  off(rA),rX / bit31=1 b.lhz rX,off(rA)
#                                                        K=1  off = rev32 & ~1
#   sub2=3 (byte0 0x8C..0x8F): bits 31..30: 00 b.sw / 01 b.lwz / 10 b.lws
#                                              (K=2, off = rev32 & ~3)
#                              bits 31..29: 110 b.sd / 111 b.ld
#                                            (K=3, off = rev32 & ~7)
#
# The offset region is a 32-bit LSB-first field whose TOP K bits are the
# instruction selector and whose remaining 32-K bits form the offset,
# reversed and shifted up (letter table: h=32<<0, i=31<<1, w=30<<2,
# v=29<<3; all carry OPTYPE_DUNSIG => displayed UNSIGNED). Equivalent
# form used here: rev32 of the full 32-bit region, then mask off the low
# K result bits (they carry the selector). Verified empirically:
# model_g8.py 11,347/11,347 records (group nibble, sub2, selector bits,
# rA, rX and masked-rev32 offset all checked).
#
# Offsets print UNSIGNED: 0 negatives in 11,347 records; 2,491 offsets
# >= 0x80000000 print as positive hex (e.g. b.ld r17,0xfefffef8(r14)).
#
# NO decode holes: the sub2 x selector space is exhaustively partitioned
# (every address whose first byte is 0x80..0x8F decodes; all records are
# 6 bytes in V135).
#
# Naming: binutils/pyba2 entries are `bw.*`; objdump prints every group-8
# mnemonic as `b.*` (EQFLAG_DISAS equiv layer, same as groups 3-7).
# Ground truth is authoritative.
#
# pcode: mirrors group 2 (same nine operations, wide offset field):
# tmp:4 = off + rA; *[ram]:N (tmp) [ = rX | rX = *[ram]:N (tmp) ].
# b.lws pcode = b.lwz (32-bit regfile makes sign-extension the identity).
# b.sd/b.ld modeled as 8-byte accesses (TODO: unverified, consistent with
# group 2; pyba2 carries no ESIL for either variant).
"""

TOKEN = """
define token insn48 (48)
  g8_grp4  = (44,47)  # bits 47..44 - group nibble, always 8 (1000)
  g8_sub2  = (42,43)  # bits 43..42 - sub-dispatch (00 sb / 01 lbz / 10 sh|lhz / 11 sw|lwz|lws|sd|ld)
  g8_rX    = (37,41)  # bits 41..37 - rB (stores) / rD (loads), plain MSB-first 5-bit reg
  g8_rA    = (32,36)  # bits 36..32 - base register rA
  g8_ofraw = (0,31)   # bits 31..0  - offset region (top K bits = selector, LSB-first rest)
  g8_b31   = (31,31)  # bit 31 - sh(0)/lhz(1) selector
  g8_b3031 = (30,31)  # bits 31..30 - sw(00)/lwz(01)/lws(10)/sd|ld(11) selector
  g8_b29   = (29,29)  # bit 29 - sd(0)/ld(1) selector within bits 31..29 = 11x
;

attach variables [ g8_rX ] [
  r0  r1  r2  r3  r4  r5  r6  r7
  r8  r9  r10 r11 r12 r13 r14 r15
  r16 r17 r18 r19 r20 r21 r22 r23
  r24 r25 r26 r27 r28 r29 r30 r31
];
attach variables [ g8_rA ] [
  r0  r1  r2  r3  r4  r5  r6  r7
  r8  r9  r10 r11 r12 r13 r14 r15
  r16 r17 r18 r19 r20 r21 r22 r23
  r24 r25 r26 r27 r28 r29 r30 r31
];
"""

def constructor(ident, out, desc, mask=None):
    body = rev32_lines("    ", True)
    if mask is not None:
        body += " & %s" % mask
    return """
# %s
%s: %s is g8_ofraw [
  %s =%s;
] {
  export *[const]:4 %s;
}
""" % (desc, ident, out, out, "\n" + body, out)

CTORS = ""
CTORS += """
# Offset constructors: rev32 of the 32-bit offset region with the low K
# result bits masked off (they carry the top-K selector bits). Unsigned.
"""
CTORS += constructor("G8O0", "g8o0val", "G8O0: full 32-bit reversal (sb/lbz, K=0)")
CTORS += constructor("G8O1", "g8o1val", "G8O1: halfword (sh/lhz, K=1) - mask selector bit", "0xFFFFFFFE")
CTORS += constructor("G8O2", "g8o2val", "G8O2: word (sw/lwz/lws, K=2) - mask 2 selector bits", "0xFFFFFFFC")
CTORS += constructor("G8O3", "g8o3val", "G8O3: doubleword (sd/ld, K=3) - mask 3 selector bits", "0xFFFFFFF8")

INSNS = """
# --- sub2=0: b.sb [off+rA] = rX (byte) ---
:b.sb G8O0(g8_rA),g8_rX is g8_grp4=8 & g8_sub2=0 & g8_rX & g8_rA & G8O0 {
  tmp:4 = G8O0 + g8_rA;
  *[ram]:1 (tmp) = g8_rX;
}

# --- sub2=1: b.lbz rX = [off+rA] (byte) ---
:b.lbz g8_rX,G8O0(g8_rA) is g8_grp4=8 & g8_sub2=1 & g8_rX & g8_rA & G8O0 {
  tmp:4 = G8O0 + g8_rA;
  g8_rX = *[ram]:1 (tmp);
}

# --- sub2=2, bit31=0: b.sh [off+rA] = rX (halfword) ---
:b.sh G8O1(g8_rA),g8_rX is g8_grp4=8 & g8_sub2=2 & g8_b31=0 & g8_rX & g8_rA & G8O1 {
  tmp:4 = G8O1 + g8_rA;
  *[ram]:2 (tmp) = g8_rX;
}

# --- sub2=2, bit31=1: b.lhz rX = [off+rA] (halfword) ---
:b.lhz g8_rX,G8O1(g8_rA) is g8_grp4=8 & g8_sub2=2 & g8_b31=1 & g8_rX & g8_rA & G8O1 {
  tmp:4 = G8O1 + g8_rA;
  g8_rX = *[ram]:2 (tmp);
}

# --- sub2=3, bits31..30=00: b.sw [off+rA] = rX (word) ---
:b.sw G8O2(g8_rA),g8_rX is g8_grp4=8 & g8_sub2=3 & g8_b3031=0 & g8_rX & g8_rA & G8O2 {
  tmp:4 = G8O2 + g8_rA;
  *[ram]:4 (tmp) = g8_rX;
}

# --- sub2=3, bits31..30=01: b.lwz rX = [off+rA] (word) ---
:b.lwz g8_rX,G8O2(g8_rA) is g8_grp4=8 & g8_sub2=3 & g8_b3031=1 & g8_rX & g8_rA & G8O2 {
  tmp:4 = G8O2 + g8_rA;
  g8_rX = *[ram]:4 (tmp);
}

# --- sub2=3, bits31..30=10: b.lws rX = [off+rA] (word; pcode = lwz, see header) ---
:b.lws g8_rX,G8O2(g8_rA) is g8_grp4=8 & g8_sub2=3 & g8_b3031=2 & g8_rX & g8_rA & G8O2 {
  tmp:4 = G8O2 + g8_rA;
  g8_rX = *[ram]:4 (tmp);
}

# --- sub2=3, bits31..29=110: b.sd [off+rA] = rX (8-byte, TODO unverified) ---
:b.sd G8O3(g8_rA),g8_rX is g8_grp4=8 & g8_sub2=3 & g8_b3031=3 & g8_b29=0 & g8_rX & g8_rA & G8O3 {
  tmp:4 = G8O3 + g8_rA;
  *[ram]:8 (tmp) = g8_rX;
}

# --- sub2=3, bits31..29=111: b.ld rX = [off+rA] (8-byte, TODO unverified) ---
:b.ld g8_rX,G8O3(g8_rA) is g8_grp4=8 & g8_sub2=3 & g8_b3031=3 & g8_b29=1 & g8_rX & g8_rA & G8O3 {
  tmp:4 = G8O3 + g8_rA;
  g8_rX = *[ram]:8 (tmp);
}
"""

import os
LANG = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'data', 'languages'))
with open(os.path.join(LANG, "ba22_group8.sinc"), "w") as f:
    f.write(HEADER + TOKEN + CTORS + INSNS)

print("written; rev32 sanity:")
# sanity: evaluate rev32 + masks in python for a few sample tokens
def bits(t, hi, lo): return (t >> lo) & ((1 << (hi - lo + 1)) - 1)
def rev(v, n):
    r = 0
    for i in range(n):
        if v & (1 << i): r |= 1 << (n - 1 - i)
    return r
import json
recs = json.load(open('/tmp/ba2-test/g8win-objdump.json'))
fw = open('/tmp/kwatch-v135-extracted', 'rb').read()
import re
HEX = re.compile(r'(-?0x[0-9a-f]+)')
KMAP = {'b.sb':0,'b.lbz':0,'b.sh':1,'b.lhz':1,'b.sw':2,'b.lwz':2,'b.lws':2,'b.sd':3,'b.ld':3}
# Eval the ACTUAL emitted expression text (same string constructor() embeds)
# so a formula bug in TERMS can never slip past again.
REV_WRAPPED = rev32_lines("", True)
RHS = {
    0: REV_WRAPPED,
    1: REV_WRAPPED + " & 0xFFFFFFFE",
    2: REV_WRAPPED + " & 0xFFFFFFFC",
    3: REV_WRAPPED + " & 0xFFFFFFF8",
}
bad = 0
for r in recs:
    t = 0
    for i in range(6): t = (t << 8) | int(r['bytes'][i], 16)
    K = KMAP[r['mnemonic']]
    of = bits(t, 31, 0)
    # emulate the SLEIGH constructor: rev32 then mask low K bits
    val = rev(of, 32) & ~((1 << K) - 1)
    val_sleigh = eval(RHS[K], {"g8_ofraw": of})
    off = int(HEX.search(r['ops']).group(1), 16)
    if val != off or val_sleigh != val:
        bad += 1
        if bad <= 5: print("  MISMATCH 0x%x %s: model=%#x sleigh=%#x gt=%#x" % (r['addr'], r['mnemonic'], val, val_sleigh, off))
print("constructor emulation: %d/%d ok (model AND emitted-text eval)" % (len(recs) - bad, len(recs)))