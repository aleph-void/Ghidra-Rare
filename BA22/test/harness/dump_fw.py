from ghidra.program.model.address import AddressSet
from ghidra.app.cmd.disassemble import DisassembleCommand

prog = currentProgram
print("language:", str(prog.getLanguage()))
mem = prog.memory
blocks = list(mem.getBlocks())
for b in blocks:
    print("block: %s [%s, %s)" % (b.getName(), b.getStart(), b.getEnd()))

# The imported image block is the one starting at 0x0
img = None
for b in blocks:
    if b.getStart().equals(prog.getAddressFactory().getDefaultAddressSpace().getAddress(0)):
        img = b
        break
assert img is not None, "no block at 0x0"
a0 = img.getStart()
aend = img.getEnd()
print("force-disassembling [%s, %s)" % (a0, aend))
cmd = DisassembleCommand(a0, AddressSet(a0, aend), True)
cmd.applyTo(prog, monitor)

listing = prog.getListing()
it = listing.getInstructions(True)
lines = []
while it.hasNext():
    inst = it.next()
    lines.append("%s\t%s" % (inst.getAddress(), inst.toString()))
print("total instructions:", len(lines))
f = open("/tmp/ba2-test/fw-listing.txt", "w")
f.write("\n".join(lines) + "\n")
f.close()
print("wrote /tmp/ba2-test/fw-listing.txt")