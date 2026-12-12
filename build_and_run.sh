#!/bin/bash
# Compiles everything and runs one workload under the observer.
# Usage: ./build_and_run.sh [workload] [ipc] [role]
#   workload: market-data | cpu-intensive | io-intensive   (default: market-data)
#   ipc:      shm | unix | net                              (default: shm)
#   role:     consumer | producer                           (default: consumer)
# Output: results/<workload>-<ipc>-<role>.json (written by run.sh)
# The analysis artefacts (analysis/results, analysis/plots) are never touched.

set -euo pipefail

workload=${1:-market-data}
ipc=${2:-shm}
role=${3:-consumer}
MAX_SEC=${MAX_SEC:-30}

root=$(cd "$(dirname "$0")" && pwd)
cd "$root"

if command -v bazelisk >/dev/null 2>&1; then BZ=bazelisk; else BZ=bazel; fi

echo ">> Building with $BZ"
$BZ build //...

# The default market-data feed (~100 updates) ends before the observer attaches,
# so use the 10k feed for the demo and restore the original afterwards.
if [ "$workload" = market-data ]; then
	tmp=$(mktemp -d)
	cp market-data/updates.txt "$tmp/updates.orig"
	cp market-data/updates__10k.txt market-data/updates.txt
	trap 'cp "$tmp/updates.orig" market-data/updates.txt; rm -rf "$tmp"' EXIT
fi

echo ">> Running: $workload $ipc $role (max ${MAX_SEC}s)"
sudo -v
./run.sh "$workload" "$ipc" "$role" &
rp=$!
for _ in $(seq "$MAX_SEC"); do
	kill -0 "$rp" 2>/dev/null || break
	sleep 1
done
kill -TERM "$rp" 2>/dev/null || true
wait "$rp" 2>/dev/null || true
sudo pkill observer 2>/dev/null || true

out=results/$workload-$ipc-$role.json
echo ">> Output: $out"
tail -n 3 "$out"
python3 - "$out" <<'PY'
import json, sys
rows = [json.loads(l) for l in open(sys.argv[1]) if l.startswith("{")]
while rows and rows[-1]["syscall_count"] == 0:
    rows.pop()
total = sum(r["syscall_count"] for r in rows)
errs = sum(r["syscall_errors"] for r in rows)
hist = [sum(r["syscall_duration_histogram"][i] for r in rows) for i in range(5)]
print(f">> {len(rows)} samples, {total} syscalls, {errs} errors")
print(">> histogram [<10us,<100us,<1ms,<10ms,>=10ms]:", hist)
PY
