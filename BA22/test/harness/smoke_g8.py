from ghidra.program.model.address import AddressSet
from ghidra.app.cmd.disassemble import DisassembleCommand

prog = currentProgram
listing = prog.getListing()
af = prog.getAddressFactory().getDefaultAddressSpace()

# Group-8 display smoke test: high-bit offsets + a few normal ones
addrs = [0xc0b0c, 0xc0e3a, 0xdb3de, 0xdb61e, 0xda142, 0xe41, 0xe82, 0xe97, 0xe9f]
expected = {
    0xc0b0c: 'b.lws r15,0x60e47f70(r30)',
    0xc0e3a: 'b.lws r0,0xdfc1df40(r6)',
    0xdb3de: 'b.ld r17,0xfefffef8(r14)',
    0xdb61e: 'b.ld r1,0xfefffef8(r31)',
    0xda142: 'b.sd 0xe19ebc18(r30),r15',
    0xe41:   'b.lwz r7,0xf0c0(r2)',
    0xe82:   'b.lwz r5,0xf0c0(r2)',
    0xe97:   'b.sw 0xf0c0(r2),r7',
    0xe9f:   'b.lbz r7,0xf094(r2)',
}

for a in addrs:
    addr = af.getAddress(a)
    try:
        listing.clearCodeUnits(addr, addr.add(1), True)
    except Exception:
        pass
    cmd = DisassembleCommand(addr, AddressSet(addr, addr.add(1)), True)
    cmd.applyTo(prog, monitor)
    inst = listing.getInstructionAt(addr)
    txt = inst.toString() if inst is not None else '<UNDEF>'
    exp = expected[a]
    import re
    norm = lambda s: re.sub(r'\s+', '', s)
    ok = 'OK ' if norm(txt) == norm(exp) else 'BAD'
    print("%s 0x%x  got='%s'  expected='%s'" % (ok, a, txt, exp))