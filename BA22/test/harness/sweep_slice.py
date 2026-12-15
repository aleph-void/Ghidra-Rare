from ghidra.program.model.address import AddressSet
from ghidra.app.cmd.disassemble import DisassembleCommand

prog = currentProgram
listing = prog.getListing()
mem = prog.memory

img = mem.getBlock(prog.getAddressFactory().getDefaultAddressSpace().getAddress(0))
af = prog.getAddressFactory().getDefaultAddressSpace()
START = 0x0
END = 0x2000
start = af.getAddress(START)
end = af.getAddress(END)

addr = start
n_ok = 0
n_fail = 0
lines = []
while addr.compareTo(end) < 0:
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
        lines.append("%s\t%s" % (addr, txt))
        n_ok += 1
        try:
            ln = inst.getLength()
        except Exception:
            ln = 1
        if ln < 1:
            ln = 1
        addr = addr.add(ln)
    else:
        n_fail += 1
        addr = addr.add(1)

print("swept [%s,%s) ok=%d fail=%d" % (start, end, n_ok, n_fail))
f = open("/tmp/ba2-test/fw-sweep.txt", "w")
f.write("\n".join(lines) + "\n")
f.close()
print("wrote /tmp/ba2-test/fw-sweep.txt lines=%d" % len(lines))