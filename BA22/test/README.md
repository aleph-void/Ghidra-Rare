# BA22 validation harness

Snapshot of the per-group validation harness used to bring the SLEIGH
module to 100% exact-match against `ba-elf-objdump` ground truth across
all 13 instruction groups (numbers in `../README.md`). Committed so the
methodology and the generators are preserved. The harness ran ad-hoc out
of `/tmp/ba2-test/` during development; the scripts keep their original
hard-coded working-directory paths except for the `.sinc` generators,
which write into this module's `data/languages/` via script-relative
paths.

## Layout

- `run-tests.sh` — the repository-standard suite (SLEIGH compile step).
- `harness/` — all validation scripts. Paths inside assume the original
  working directory `/tmp/ba2-test/` and the extracted firmware at
  `/tmp/kwatch-v135-extracted`; recreate that layout (or rewrite paths)
  to re-run. Exceptions: `gen_g8..g13sinc.py` and `patch_ctor.py`
  resolve the language directory relative to themselves, so they
  regenerate *this* module's `.sinc` files in place; the binutils table
  path is overridable via `BA2_TABLE` (default
  `~/ba2-toolchain/src/binutils-2.22-ba-r33675/bfd/ba-isa-ba2.c`) and
  pyba2 via `BA2_PYBA2` (default `/tmp/pyba2`).
- `vectors/` — small **synthetic, self-assembled** test inputs
  (`g8mini.bin`, `g9mini.bin`, `mixed.bin`, `test.bin`). No firmware-
  derived bytes are committed.
- `v135-mnemonic-histogram.txt` — aggregate mnemonic counts of the V135
  image (295,306 slots, 174 distinct mnemonics). Summary numbers only;
  no code bytes.

## Script families (`harness/`)

| Prefix | Role |
|---|---|
| `build_gNwin.py` | Extract ground-truth records (addr, bytes, mnemonic, ops) for group N's byte0 window from `v135-objdump.txt` → `gNwin-objdump.json` + `gNwin-addrs.txt` |
| `model_gN.py` | Group-N encoding model (selector maps, letter conventions); validates the model against every GT record |
| `gen_gNsinc.py` | Emit `ba22_groupN.sinc` from the model; every emitted rev/sext/PC-fold expression is evaluated against all GT records before writing |
| `probe_gN.py` | Headless Ghidra probe: per-address `clearCodeUnits` + `DisassembleCommand` (`-noanalysis`) against `gNwin-addrs.txt` |
| `compare_gN.py` | Diff Ghidra listing vs GT records; exact-match + hole agreement |
| `mk_gNmini.py` / `smoke_mini*.py` | Synthetic mini-vector smoke sets (2 records per byte0 value incl. holes; `<NODECODE>` = must not decode) and the Ghidra-side smoke runner |
| `run_regress_g0_gN.sh` | Regression: re-run groups 0..N end-to-end |
| `validate_odd.py`, `sweep_fw.py`, `dump_listing.py`, `pyba2_disasm.py`, `assemble.py`, `diag*.py`, `stage*.py`, `bj_*.py`, `analyze_bj.py` | One-off diagnostics/support (odd-address checks, firmware sweeps, listing dumps, pyba2 cross-decode, branching analysis) |

## Not committed (regenerable / firmware-derived)

- `g*-objdump.json`, `g*-expect.txt`, `odd-expected.json`, `rhs_*.txt`,
  all `*.log`, `fw-*.txt`, listing dumps — derived from the V135 image,
  which is not freely redistributable. Regenerate with `build_gNwin.py`
  (needs `v135-objdump.txt`, itself produced by `ba-elf-objdump -d` on
  the extracted image) or `mk_gNmini.py`.
- Ghidra project dirs (`*proj*`, `regproj*`, `g0proj`, ...),
  `__pycache__`, `*.bak`, `*.sla.bak`, `real_g.bin` (raw firmware bytes).

## Re-running the full validation (recipe)

1. Build the BA2 toolchain from <https://github.com/GravisZro/BA2-toolchain>
   (the `ba-elf-objdump` binary is a Linux aarch64 build; run it under
   Docker, e.g. `ubuntu:22.04`), extract the firmware image, and produce
   `v135-objdump.txt` with `ba-elf-objdump -d`.
2. Recreate the `/tmp/ba2-test/` layout (or rewrite paths in the scripts).
3. Per group N: `build_gNwin.py` → `model_gN.py` → `gen_gNsinc.py` →
   compile (`run-tests.sh` or `sleigh`) → `probe_gN.py` → `compare_gN.py`.
4. `run_regress_g0_g13.sh` equivalent for the full sweep.

Headless invocation used by the probes (Ghidra ≥ 12, pyghidra):

```
<ghidra-venv>/bin/python -m pyghidra.ghidra_launch \
  --install-dir <ghidra-libexec> \
  ghidra.app.util.headless.AnalyzeHeadless <proj> <name> \
  -import <firmware> -overwrite -processor "BA22:BE:32:default" -noanalysis
```

`-overwrite` is required; the project dir must exist each run; probes
clear the code unit before disassembling so auto-analysis artifacts can't
block overwrite.