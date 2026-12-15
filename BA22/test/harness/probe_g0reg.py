from ghidra.program.model.address import AddressSet
from ghidra.app.cmd.disassemble import DisassembleCommand

prog = currentProgram
listing = prog.getListing()
af = prog.getAddressFactory().getDefaultAddressSpace()

# Read the list of addresses to probe (hex, one per line)
LIMIT = int(getattr(__builtins__, '_LIMIT', 0) or 0) if False else 0
addrs = []
with open('/tmp/ba2-test/g0win-addrs.txt') as f:
    for line in f:
        line = line.strip()
        if line:
            addrs.append(int(line, 16))
# Optional limit for timing tests via a marker file
try:
    with open('/tmp/ba2-test/limit.txt') as lf:
        LIMIT = int(lf.read().strip())
        addrs = addrs[:LIMIT]
except Exception:
    pass

out = []
n_ok = 0
n_fail = 0
for a in addrs:
    addr = af.getAddress(a)
    try:
        listing.clearCodeUnits(addr, addr.add(1), True)
    except Exception:
        pass
    cmd = DisassembleCommand(addr, AddressSet(addr, addr.add(1)), True)
    cmd.applyTo(prog, monitor)
    inst = listing.getInstructionAt(addr)
    txt = None
    if inst is not None:
        try:
            txt = inst.toString()
        except Exception:
            txt = None
    if txt is not None and not txt.startswith(".byte") and not txt.startswith("undefined"):
        out.append("%x\t%s" % (a, txt))
        n_ok += 1
    else:
        n_fail += 1

print("probed=%d ok=%d fail=%d" % (len(addrs), n_ok, n_fail))
with open('/tmp/ba2-test/fw-g0-reg-decode.txt', 'w') as f:
    f.write("\n".join(out) + "\n")
print("wrote /tmp/ba2-test/fw-g0-reg-decode.txt")