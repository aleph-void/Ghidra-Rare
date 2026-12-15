#!/bin/bash
# Regression: re-probe groups 0,2-13 with the new .sla (group 13 added).
set -u
GH=/opt/homebrew/Cellar/ghidra/12.2/libexec
PY=~/Library/ghidra/ghidra_12.2_PUBLIC/venv/bin/python
BIN=/tmp/kwatch-v135-extracted
cd /tmp/ba2-test || exit 1

run() {
  g=$1; script=$2
  rm -rf "regproj$g"; mkdir -p "regproj$g"
  "$PY" -m pyghidra.ghidra_launch --install-dir "$GH" \
    ghidra.app.util.headless.AnalyzeHeadless "/tmp/ba2-test/regproj$g" "reg-g$g" \
    -import "$BIN" -overwrite -processor "BA22:BE:32:default" \
    -scriptPath /tmp/ba2-test -postScript "$script" -noanalysis \
    > "reg-g$g.log" 2>&1
  echo "g$g: $(grep -E 'probed=' reg-g$g.log | tail -1)"
}

for g in 0 2 3 4 5 6 7 8 9 10 11 12 13; do
  run "$g" "probe_g$g.py" &
done
wait
echo "ALL PROBES DONE"