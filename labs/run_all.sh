#!/usr/bin/env bash
# Run every defensive TI/OSINT drill (each lab's run.py) so the samples never bit-rot.
# Pure Python 3 stdlib — no deps, no network, synthetic data only.
# Reports PASS/FAIL per drill; exits non-zero if any drill fails.
#
# A lab dir with a .skip_run_all marker is skipped.
set -u

cd "$(dirname "$0")" || exit 2
pass=0; fail=0; skipped=0; ran=0
failed_list=()

for dir in */; do
  dir="${dir%/}"
  [ -d "$dir" ] || continue
  if [ -f "$dir/.skip_run_all" ]; then
    echo "SKIP  $dir/ (.skip_run_all)"; skipped=$((skipped+1)); continue
  fi
  [ -f "$dir/run.py" ] || continue
  if ( cd "$dir" && python3 -I run.py >/dev/null 2>/tmp/_lab_err ); then
    echo "PASS  $dir/run.py"; pass=$((pass+1))
  else
    echo "FAIL  $dir/run.py"; sed 's/^/        /' /tmp/_lab_err; fail=$((fail+1)); failed_list+=("$dir/run.py")
  fi
  ran=$((ran+1))
done

echo "------------------------------------------------------------"
echo "ran $ran drill(s); PASS=$pass FAIL=$fail; skipped=$skipped"
echo "(all drills are offline + synthetic; no real source/data, no network)"
if [ "$fail" -ne 0 ]; then
  printf 'FAILED:\n'; printf '  - %s\n' "${failed_list[@]}"; exit 1
fi
echo "ALL DRILLS OK"
