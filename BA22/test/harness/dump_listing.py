from ghidra.program.model.address import AddressSet
from ghidra.app.cmd.disassemble import DisassembleCommand
prog = currentProgram
print("language:", str(prog.getLanguage()))
mem = prog.memory
print("mem:", mem)
listing = prog.getListing()
it = listing.getInstructions(True)
n0 = sum(1 for _ in it)
print("auto instructions:", n0)
if n0 == 0:
    # force disassemble the whole imported region: probe for block extent
    af = prog.getAddressFactory().getDefaultAddressSpace()
    # test binary is 24 bytes; use a generous window but stay inside defined mem
    a0 = af.getAddress(0)
    aend = af.getAddress(0x100)
    cmd = DisassembleCommand(a0, AddressSet(a0, aend), True)
    cmd.applyTo(prog, monitor)
it = listing.getInstructions(True)
lines = []
while it.hasNext():
    inst = it.next()
    lines.append("%s\t%s" % (inst.getAddress(), inst.toString()))
print("total instructions:", len(lines))
for l in lines:
    print(l)
f = open("/tmp/ba2-test/ghidra-listing.txt", "w")
f.write("\n".join(lines) + "\n")
f.close()
