#!/usr/bin/env bash
# Run compile.sh rerun_sample_app five times; save app.log, make_process.log, and
# dmesg lines that appeared during each run. Uses sudo for dmesg (password once via sudo -v).

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
SAMPLE_DIR="$(cd "$(dirname "$0")" && pwd)"
OUT="${OUT:-$SAMPLE_DIR/rerun_capture_$(date +%Y%m%d_%H%M%S)}"

mkdir -p "$OUT"

echo "需要读取内核 ring buffer（dmesg），请输入 sudo 密码（仅校验一次）："
sudo -v

for i in 1 2 3 4 5; do
  echo "=== Run $i/5 ==="
  sudo dmesg > "$OUT/dmesg_before_run${i}.txt"
  set +e
  (cd "$ROOT" && bash SampleCode/SampleEnclave/compile.sh rerun_sample_app)
  compile_rc=$?
  set -e
  echo "$compile_rc" > "$OUT/compile_sh_exit_run${i}.txt"
  sudo dmesg > "$OUT/dmesg_after_run${i}.txt"
  if [[ -f "$SAMPLE_DIR/app.log" ]]; then
    cp "$SAMPLE_DIR/app.log" "$OUT/app_run${i}.log"
  else
    echo "(no app.log — build or launch failed before app ran, compile_sh exit=$compile_rc)" > "$OUT/app_run${i}.log"
  fi
  if [[ -f "$SAMPLE_DIR/make_process.log" ]]; then
    cp "$SAMPLE_DIR/make_process.log" "$OUT/make_process_run${i}.log"
  else
    echo "(no make_process.log)" > "$OUT/make_process_run${i}.log"
  fi
  if [[ -f "$SAMPLE_DIR/app.exitcode" ]]; then
    cp "$SAMPLE_DIR/app.exitcode" "$OUT/app_exitcode_run${i}.txt"
  fi
  diff --old-line-format='' --new-line-format='%L' --unchanged-line-format='' \
    "$OUT/dmesg_before_run${i}.txt" "$OUT/dmesg_after_run${i}.txt" \
    > "$OUT/dmesg_new_run${i}.log" || true
  echo "Saved run $i (compile.sh exit=$compile_rc) -> $OUT"
done

echo "Done. Artifacts: $OUT"
ls -la "$OUT"
