from ghidra.program.model.address import AddressSet
from ghidra.app.cmd.disassemble import DisassembleCommand

prog = currentProgram
listing = prog.getListing()
af = prog.getAddressFactory().getDefaultAddressSpace()

for t in [0x0, 0x22, 0xc5, 0xc7]:
    addr = af.getAddress(t)
    print("=== 0x%x ===" % t)
    print("  isUndefined(before) =", listing.isUndefined(addr, addr))
    inst = listing.getInstructionAt(addr)
    data = listing.getDataAt(addr)
    und = listing.getUndefinedDataAt(addr)
    print("  inst=%r data=%r undata=%r" % (
        str(inst) if inst else None, str(data) if data else None, str(und) if und else None))
    # try clearing a 2-byte window
    listing.clearCodeUnits(addr, addr.add(1), True)
    print("  isUndefined(after clear[addr,addr+1]) =", listing.isUndefined(addr, addr))
    cmd = DisassembleCommand(addr, AddressSet(addr, addr.add(1)), True)
    ok = cmd.applyTo(prog, monitor)
    post = listing.getInstructionAt(addr)
    print("  applyTo=%s msg=%s POST=%s" % (ok, cmd.getStatusMsg(), str(post) if post else None))