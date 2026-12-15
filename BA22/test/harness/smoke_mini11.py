from ghidra.program.model.address import AddressSet
from ghidra.app.cmd.disassemble import DisassembleCommand
import re

prog = currentProgram
listing = prog.getListing()
af = prog.getAddressFactory().getDefaultAddressSpace()

def norm(s):
    return re.sub(r'\s+', '', s)

# Read expected (addr, mnemonic+ops) pairs; '<NODECODE>' = must not decode
expect = []
with open('/tmp/ba2-test/g11mini-expect.txt') as f:
    for line in f:
        line = line.rstrip('\n')
        if not line:
            continue
        off, exp = line.split('\t', 1)
        expect.append((int(off, 16), exp))

n_ok = n_bad = 0
for off, exp in expect:
    addr = af.getAddress(off)
    try:
        listing.clearCodeUnits(addr, addr.add(1), True)
    except Exception:
        pass
    cmd = DisassembleCommand(addr, AddressSet(addr, addr.add(6)), True)
    cmd.applyTo(prog, monitor)
    inst = listing.getInstructionAt(addr)
    txt = inst.toString() if inst is not None else None
    if exp == '<NODECODE>':
        ok = txt is None or txt.startswith('.byte') or txt.startswith('undefined')
    else:
        ok = txt is not None and norm(txt) == norm(exp)
    n_ok += ok
    n_bad += (not ok)
    print("%s 0x%06x  got='%s'  expected='%s'" % ('OK ' if ok else 'BAD', off, txt, exp))
print("mini result: %d ok / %d bad" % (n_ok, n_bad))