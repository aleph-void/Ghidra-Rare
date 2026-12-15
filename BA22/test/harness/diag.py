from ghidra.program.model.address import AddressSet
from ghidra.app.cmd.disassemble import DisassembleCommand

prog = currentProgram
listing = prog.getListing()
mem = prog.memory
af = prog.getAddressFactory().getDefaultAddressSpace()

targets = [0x0, 0xc5, 0xc7, 0xcd, 0x13b, 0xe53, 0x22]
for t in targets:
    addr = af.getAddress(t)
    # raw bytes
    buf = bytearray(2)
    try:
        mem.getBlock(addr).getBytes(addr, buf)
        raw = " ".join("%02x" % b for b in buf)
    except Exception as e:
        raw = "ERR:%s" % e
    # pre-existing state
    pre_inst = listing.getInstructionAt(addr)
    pre_data = listing.getDataAt(addr)
    pre = "inst=%s" % (str(pre_inst) if pre_inst else None)
    if pre_data is not None:
        pre += " data=%s" % str(pre_data)
    # also check the byte before (alignment / mid-instruction)
    prev = listing.getInstructionAt(af.getAddress(t - 1)) if t > 0 else None
    pre += " | prevInstAt-1=%s" % (str(prev) if prev else None)
    # clear any pre-existing code unit (auto-analysis may have defined data/instr)
    try:
        listing.clearCodeUnits(addr, addr.add(1), True)
    except Exception as e:
        print("0x%-5x clear ERR %s" % (t, e))
    # run disassemble
    cmd = DisassembleCommand(addr, AddressSet(addr, addr.add(1)), True)
    ok = cmd.applyTo(prog, monitor)
    msg = cmd.getStatusMsg()
    post = listing.getInstructionAt(addr)
    print("0x%-5x [%s] PRE %s | applyTo=%s msg=%s | POST=%s" % (
        t, raw, pre, ok, msg, (str(post) if post else None)))