#!/usr/bin/env python3
"""Patch the body of a group-8 offset constructor in ba22_group8.sinc.

Usage: patch_ctor.py <CTOR_NAME> <expr_file_or_->
  Reads replacement RHS expression from the file given (or stdin if '-').
  Replaces everything between 'CTOR: out is g8_ofraw [' and the matching
  ']' disasm-action close, i.e. the '<out> = ...;' statement.
"""
import os, re, sys

SINC = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                     '..', '..', 'data', 'languages', 'ba22_group8.sinc'))

ctor = sys.argv[1]
src = sys.argv[2]
rhs = open(src).read().strip() if src != '-' else sys.stdin.read().strip()

s = open(SINC).read()
# Match the constructor's disasm-action block:  NAME: outval is g8_ofraw [  ...  ] {
pat = re.compile(
    r'(%s: g8o\dval is g8_ofraw \[\n).*?(\n\] \{\n  export)' % re.escape(ctor),
    re.S)
outval = 'g8o' + ctor[3] + 'val'
new_body = '\\g<1>  %s = %s;\\g<2>' % (outval, rhs)
s2, n = pat.subn(new_body, s)
if n != 1:
    print("PATCH FAILED: %d substitutions for %s" % (n, ctor)); sys.exit(1)
open(SINC, 'w').write(s2)
print("patched %s -> %s = %s;" % (ctor, outval, rhs[:60]))