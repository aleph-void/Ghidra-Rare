# BA22

BA22 processor module for Ghidra (SLEIGH), disassembly-only (phase 1). BA22 is the
**Beyond Semiconductor BA2x** core ("Beyond Architecture 2" — a variable-length 2/3/4/6-byte RISC ISA
with 32 GPRs, designed by the OpenRISC lineage but a ground-up Beyond design) as licensed by Beken for
its BK32xx Bluetooth LE SoC family; the reference image is the BK3288-based K-WATCH fitness tracker
(model `002300BF`, firmware V135).

> **Status: phase 1, decode validated.** All 13 instruction groups (0, 2–13) validated 100%
> exact-match against `ba-elf-objdump` ground truth over the full V135 firmware image (279,253
> instructions, 0 mismatches); groups 1/14/15 are confirmed decode-hole windows. P-code is
> display-only except load/store (groups 8, 12) and a few group-0/13 PC and addi constructors.
> Only Ghidra 12.2 proven. **Not clean-room — see "Provenance and license" below before reuse.**

## Languages

| Language ID | Description |
|---|---|
| `BA22:BE:32:default` | BA22, big-endian token layout, 32-bit registers. No ELF format support (raw images only) |

## Sources

- GravisZro/BA2-toolchain (built locally, recipe `da16e37`), binutils-2.22-ba-r33675:
  `bfd/ba-isa-ba2.c` (opcode tables — **GPL-2.0**, source read, see below) and `include/ba-isa.h`
  (CPU model). `ba-elf-objdump` (Linux aarch64 build, run under Docker `ubuntu:22.04`) is the
  ground-truth oracle, used only as a black box.
- alephsecurity/pyba2 `isa/instructions.py` (258 instructions with encodings; **unlicensed**,
  dormant since 2019; its ESIL is entirely "TODO"). Used for the operand-field bit layouts and the
  LSB-first immediate convention.
- Beyond Semiconductor's ISA manual and basim ISS exist but are gated behind an application-only
  portal (beyondsemi.com); no public copy was available, so nothing from them informed this module.

## Provenance and license

**This module does not currently meet the clean-room bar for an MIT-licensed Ghidra-Rare module**
(see [CONTRIBUTING.md](../CONTRIBUTING.md)). The encoding models were derived by *reading* the
GPL-2.0 `ba-isa-ba2.c` opcode tables (group row counts, selector semantics, hole windows), even
though every emitted constructor was validated against the black-box `ba-elf-objdump`. Two candidate
intake paths, decision pending:

1. **GPL-2.0-or-later community module** in the original community repo, carrying the binutils
   GPL lineage honestly (the derivation is table-reading, not link-time, but the tables are the
   structure being reproduced).
2. **MIT module after clean-room regeneration**: discard the current `.sinc` content and rebuild all
   encoding models from `ba-elf-objdump` black-box behavior alone (per-byte0-window differential
   probing, no reading of binutils sources), keeping only the harness methodology.

Until that decision is made this tree is staged locally and must not be published or upstreamed.

## Raw images

No ELF loader or opinion file (phase 1). Import a raw firmware image, choose `BA22:BE:32:default`,
base address 0, and run with analysis. **`define alignment=1;` is load-bearing** — BA2 instructions
are variable-length with no alignment constraint, and Ghidra's default alignment would corrupt the
dispatch. Code found by auto-analysis only; no entry-point heuristics yet.

## Encoding map

Variable-width (2–6 bytes), dispatched by the top 4 bits (group nibble). Nibbles 1, E, F are
decode holes (no binutils table entries).

| Nibble | Size | Instructions |
|---|---|---|
| 0 | 2 | `bt.*` — movi/addi/mov/add/j/trap (sub-dispatch bits 11..10) |
| 2 | 3 | `b.*` load/store (lwz/lbz/sb/sw/...) |
| 3 | 3 | `b.*`/`bn.*` immediate, compare, extend, spr |
| 4 | 3 | `b.*` branches/jumps |
| 5 | 3 | `bn.mlwz/msw/mld/msd`, `b.lwza/swa` memory ops |
| 6 | 3 | `b.*` ALU/MAC/shift |
| 7 | 3 | `f.*` float + `b.*` saturating/atomic/shift |
| 8 | 6 | `b.*` wide load/store (selector space total — zero holes) |
| 9 | 6 | `b.addi/andi/ori` + `b.sf*ei` compare family |
| A | 6 | `bw.*`/`fw.*` branch/jump/ALU/multiply |
| B | 6 | `bw.cop*` coprocessor ops |
| C | 4 | `bg.*` load/store (exhaustive byte0 partition — zero holes) |
| D | 4 | `b.*`/`f.*` branch/jump/immediate/float-compare |

Immediate fields are stored LSB-first in the bit stream (first bit fetched = value LSB); constructors
reverse, sign-extend and (for PC-relative operands) fold `inst_start`, printing absolute targets.
Big-endian token layout throughout.

## Results

Bar: [docs/VERIFICATION.md](../docs/VERIFICATION.md). Phase-1 scope: decode only.

| Area | State |
|---|---|
| Decode | Per-group exact-match vs `ba-elf-objdump -d` over the extracted V135 image: g0 72,866/72,866; g2 41,061/41,061; g3 32,607 (+32 holes); g4 36,103 (+617); g5 2,079 (+853); g6 29,312 (+28); g7 1,900 (+1,340); g8 11,347/11,347 (0 holes); g9 10,126 (+73); g10 1,377 (+102); g11 468 (+128); g12 15,714/15,714 (0 holes); g13 24,293 (+133). Total 279,253 exact, 3,306 holes — every hole rejected by both objdump and Ghidra. Odd-address checks passed. **Not done:** random-word sweep, every-entry constructor pass, gas round trip (no public BA2 assembler syntax reference) |
| Semantics | Display-only p-code for 11 of 13 groups. Real p-code: group-0 `bt.j` (`PC = T`), group-8/12 load/store address p-code mirroring the operands, group-13 `b.jal`/`b.j` (`PC = target`) and `b.addi` (`rD = rA + imm`). No emulator, no decompiler validation, no calling convention |
| Real code | One image only: the V135 firmware (not freely redistributable; excluded from this repo — regenerate from the device per [test/README.md](test/README.md)). 295,306-slot census, 174 distinct mnemonics; summary numbers in `test/v135-mnemonic-histogram.txt` (counts only, no code bytes) |
| Doesn't work | `b.loop` unmodelable from public sources; SP is an artificial register (real convention unconfirmed — see `ba22.slaspec` TODO); no ELF loader, no function start/ending heuristics, no stack pointer recovery |
| Unverified | Hardware behavior of anything (no emulator, no device execution); hole windows 1/14/15 rest solely on absence of binutils table entries; Ghidra 12.1.x untested (only 12.2 proven); group-7 float operand formatting not checked against real FP code |

Confirmed bugs/quirks in the reference tools:

- pyba2's ESIL semantics are all `TODO` strings — it is an encoding reference only, never a
  semantics reference.
- The toolchain's `BA_IF_DELAY` flag is dead (250 zero table rows): BA2 has **no delay slots**;
  conditional branches are plain `if cond then PC = target`.
- libmagic labels ELF machine EM_BA (0x8472) "OpenRISC (obsolete)" — a mislabel; EM_BA is the
  Beyond BA2 family.

## Tests

```sh
GHIDRA_INSTALL_DIR=/path/to/ghidra BA22/test/run-tests.sh   # SLEIGH compile step
```

The full validation harness (87 scripts: ground-truth builders, encoding models, `.sinc`
generators, headless Ghidra probes, comparators, regression runners) is in
[test/](test/README.md) with the re-run recipe; the `.sinc` generators write into this module's
`data/languages/` via script-relative paths. The SLEIGH compile step emits a benign
"178 NOP constructors found" warning (the display-only groups' unused ctor stubs).