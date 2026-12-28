#!/usr/bin/env bash
# Holds the program at its last system call and searches its whole memory for the value and for the parts that it
# decoded from it. The build without the overwriting has to show them, or the search proves nothing.
set -euo pipefail

python3 - <<'PY'
import base64, json

def b64(data):
    return base64.urlsafe_b64encode(data).decode().rstrip("=")

marker = "MARKERPAYLOADx9Qz7Lk2Vw8Rt4Yp6"
signature = "SIGNATUREMARKERb4Hc5Js1Df0Gu8Ae3Xn7"
header = b64(b'{"alg":"HS256","typ":"JWT"}')
payload = b64(json.dumps({"sub": "alice", "note": "n" * 1500 + marker + "n" * 1500, "exp": 4102444800}).encode())
open("/tmp/token.txt", "w").write(f"Set-Cookie: sid={header}.{payload}.{signature}; Path=/\n")
needles = [("payload text", payload), ("signature text", signature), ("decoded marker", marker[-12:]), ("header and payload", f"{header}.{payload}")]
open("/tmp/names.txt", "w").write("\n".join(name for name, _ in needles))
open("/tmp/hexes.txt", "w").write(" ".join(text.encode().hex() for _, text in needles))
PY

# Which parts of the value are found in memory when the program is held at its exit.
look() {
  local binary=$1 flags=$2
  strace -f -qq -e trace=exit_group -e inject=exit_group:delay_enter=4s -o /dev/null "$binary" $flags < /tmp/token.txt > /dev/null 2>&1 &
  local tracer=$!
  local pid=""
  for _ in $(seq 1 100); do
    pid=$(pgrep -n -f "^$binary" || true)
    [ -n "$pid" ] && break
    sleep 0.05
  done
  [ -n "$pid" ] || { echo "the program did not start" >&2; exit 1; }
  sleep 1.5
  # shellcheck disable=SC2046
  python3 /lab/scan.py "$pid" $(cat /tmp/hexes.txt)
  wait "$tracer" || true
}

failed=0
for flags in "" "--known-secrets" "--json"; do
  kept=$(look /lab/sessionpeek "$flags")
  loose=$(look /lab/sessionpeek-nowipe "$flags")
  echo "flags '$flags': overwriting built in: ${kept}; overwriting taken out: ${loose}"
  if [ "$kept" != "nothing" ]; then
    echo "  the value or a part of it is still in memory at the exit" >&2
    failed=1
  fi
  if [ "$loose" = "nothing" ]; then
    echo "  the search finds nothing in the build without the overwriting, so it proves nothing" >&2
    failed=1
  fi
done
exit $failed
