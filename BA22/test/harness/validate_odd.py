from ghidra.program.model.address import AddressSet
from ghidra.app.cmd.disassemble import DisassembleCommand
import json, os

prog = currentProgram
listing = prog.getListing()
af = prog.getAddressFactory().getDefaultAddressSpace()

# load expected (passed via a marker file the harness writes next to the script)
exp = json.load(open('/tmp/ba2-test/odd-expected.json'))

def norm_mn(m):
    return 'bt.' + m.split('.', 1)[1] if m.startswith('b.') else m

addrs = [int(l.strip(), 16) for l in open('/tmp/ba2-test/odd-addrs.txt') if l.strip()]
ok = fail = 0
results = []
for t in addrs:
    addr = af.getAddress(t)
    key = "%x" % t
    e = exp.get(key)
    # defensive clear, then disassemble exactly this address
    try:
        listing.clearCodeUnits(addr, addr.add(1), True)
    except Exception:
        pass
    cmd = DisassembleCommand(addr, AddressSet(addr, addr.add(1)), True)
    applied = cmd.applyTo(prog, monitor)
    inst = listing.getInstructionAt(addr)
    got = str(inst) if inst else None
    if got is None:
        fail += 1
        results.append((t, e['mn'] if e else '?', e['ops'] if e else '?', 'NONE', cmd.getStatusMsg()))
    else:
        # compare mnemonic
        got_mn = got.split()[0]
        exp_mn = norm_mn(e['mn']) if e else '?'
        if got_mn == exp_mn:
            ok += 1
            results.append((t, e['mn'], e['ops'], got, 'OK'))
        else:
            fail += 1
            results.append((t, e['mn'], e['ops'], got, 'MNEMONIC-MISMATCH'))

for (t, emn, eops, got, status) in results:
    print("0x%-6x exp=%-7s %-18s got=%-22s %s" % (t, emn, eops, got, status))
print("=== odd-address validation: OK=%d FAIL=%d of %d ===" % (ok, fail, len(addrs)))