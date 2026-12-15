from ghidra.program.model.address import AddressSet
from ghidra.app.cmd.disassemble import DisassembleCommand

prog = currentProgram
listing = prog.getListing()
mem = prog.memory

# Range to sweep: the imported image block (starts at 0x0)
img = mem.getBlock(prog.getAddressFactory().getDefaultAddressSpace().getAddress(0))
a0 = img.getStart()
aend = img.getEnd()

# Optional: limit via env-style args not available; sweep a window given by program args
import sys
# Default: sweep everything; can be narrowed by editing START/END hex below.
START = 0x0
END = 0xEAD80  # file size 961920

af = prog.getAddressFactory().getDefaultAddressSpace()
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
    if inst is not None and inst.getNumComponents() > 0 and str(inst.getMnemonic()) != "":
        txt = inst.toString()
        # skip pure ".byte"/undefined-ish
        if not txt.startswith(".byte") and not txt.startswith("undefined"):
            lines.append("%s\t%s" % (addr, txt))
            n_ok += 1
            addr = addr.add(inst.getLength())
            continue
    n_fail += 1
    addr = addr.add(1)

print("swept [%s,%s) ok=%d fail=%d" % (start, end, n_ok, n_fail))
f = open("/tmp/ba2-test/fw-sweep.txt", "w")
f.write("\n".join(lines) + "\n")
f.close()
print("wrote /tmp/ba2-test/fw-sweep.txt lines=%d" % len(lines))