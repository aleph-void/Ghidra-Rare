#!/usr/bin/env bash
# BA22 test suite:  test/run-tests.sh [--real <workdir>] [<workdir>]
# Steps to add as the module grows (see docs/VERIFICATION.md):
#   - the generator reproduces the checked-in generated SLEIGH
#   - emulator cases pass, and a deliberately broken expectation is reported
#   - every SLEIGH constructor is reached
#   - decode differential vs a reference disassembler: 0 unexplained differences
#   - with --real: real-code checks on freely licensed or self-built binaries
# GHIDRA_INSTALL_DIR must point at a Ghidra install with this module linked (tools/link-modules.sh).
set -euo pipefail
: "${GHIDRA_INSTALL_DIR:?set GHIDRA_INSTALL_DIR}"
HERE=$(cd "$(dirname "$0")" && pwd)
MOD=$(cd "$HERE/.." && pwd)
fail=0
step() { echo; echo "== $*"; }

step "SLEIGH compile"
for s in "$MOD"/data/languages/*.slaspec; do
	out=$("$GHIDRA_INSTALL_DIR/support/sleigh" "$s" 2>&1) || { echo "$out"; fail=1; }
	echo "$out" | grep -E "^(ERROR|Error)" && fail=1
	echo "$(basename "$s" .slaspec).sla $(wc -c < "${s%.slaspec}.sla" | tr -d ' ') bytes"
done

if [[ $fail -ne 0 ]]; then echo; echo "FAILED"; exit 1; fi
echo; echo "ALL TESTS PASSED"
