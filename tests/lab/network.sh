#!/usr/bin/env bash
# Runs the program on every value of the test corpus under strace and fails on any call that has to do with a
# network. A connection that is made on purpose has to show up in the same trace, or the trace proves nothing.
set -euo pipefail

mkdir -p /tmp/values
python3 - <<'PY'
import glob, json
count = 0
for path in sorted(glob.glob("/w/tests/fixtures/*.jsonl")):
    for line in open(path):
        open(f"/tmp/values/{count}.txt", "w").write(json.loads(line)["value"])
        count += 1
print(count, "values")
PY

: > /tmp/trace.txt
runs=0
for value in /tmp/values/*.txt; do
  for flags in "" "--json --known-secrets"; do
    strace -f -qq -e trace=network -o /tmp/one.txt /lab/sessionpeek $flags < "$value" > /dev/null || true
    cat /tmp/one.txt >> /tmp/trace.txt
    runs=$((runs + 1))
  done
done
for failing in "--file /nonexistent" "--nope" "completions bash" "man" "--help"; do
  strace -f -qq -e trace=network -o /tmp/one.txt /lab/sessionpeek $failing < /dev/null > /dev/null 2>&1 || true
  cat /tmp/one.txt >> /tmp/trace.txt
  runs=$((runs + 1))
done

strace -f -qq -e trace=network -o /tmp/control.txt bash -c 'exec 3<>/dev/tcp/127.0.0.1/9' 2> /dev/null || true
if ! grep -q 'connect(' /tmp/control.txt; then
  echo "the trace did not see a connection that was made on purpose" >&2
  exit 1
fi
if [ -s /tmp/trace.txt ]; then
  echo "network calls found:" >&2
  head /tmp/trace.txt >&2
  exit 1
fi
echo "network: $runs runs, no network call; the control connection shows as $(wc -l < /tmp/control.txt) lines"
