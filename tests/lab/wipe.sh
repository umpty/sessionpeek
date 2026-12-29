#!/usr/bin/env bash
# Holds the program at its last system call and searches its whole memory for the value and for the parts that it
# decoded from it. Every case has a build in which the overwriting is taken out as a control: when the search finds
# nothing there, it proves nothing and the case fails.
set -euo pipefail

rm -rf /tmp/cases && mkdir /tmp/cases
python3 - <<'PY'
import base64, hashlib, hmac, json, os, zlib

def b64(data):
    return base64.urlsafe_b64encode(data).decode().rstrip("=")

def halves(data):
    return data[len(data) // 2:]

cases = []

ALL = ("", "--known-secrets", "--json", "--reveal", "--json --reveal --known-secrets")

def add(name, text, needles, flags=ALL):
    cases.append((name, text, needles, flags))

fill = "n" * 1500

# 1 JWT, with a signature that is not the one of the key, and a long payload with a marker in the middle
marker = "MARKERJWTPAYLOADx9Qz7Lk2Vw8Rt4Yp6"
header = b64(b'{"alg":"HS256","typ":"JWT"}')
payload = b64(json.dumps({"sub": "alice", "note": fill + marker + fill, "exp": 4102444800}).encode())
signature = os.urandom(32)
add("jwt", f"Set-Cookie: sid={header}.{payload}.{b64(signature)}; Path=/",
    [("payload text", payload.encode()), ("signature text", b64(signature).encode()), ("decoded marker", marker[-12:].encode()), ("second half of the decoded signature", halves(signature))])

# 2 compressed session with a hidden token inside
token = "MARKERCSRFTOKENb4Hc5Js1Df0Gu8Ae3Xn7"
inner = json.dumps({"user_id": 1, "csrf_token": token, "pad": fill}).encode()
body = b64(zlib.compress(inner))
sig = os.urandom(20)
add("compressed session", f".{body}.azKJOA.{b64(sig)}",
    [("decoded token", token[-14:].encode()), ("second half of the decoded signature", halves(sig)), ("compressed text", body.encode())])

# 3 signed text of Django
text = "MARKERDJANGOTEXTq1w2e3r4t5"
sig = os.urandom(32)
add("django signed text", f"pref={text}:1xiDSV:{b64(sig)}",
    [("the signed text", text.encode()), ("second half of the decoded signature", halves(sig))])

# 4 signed text of Express
text = "MARKEREXPRESSTEXTz9x8c7v6b5.alice"
sig = os.urandom(32)
add("express signed text", f"s:{text}.{base64.b64encode(sig).decode().rstrip('=')}",
    [("the signed text", text.encode()), ("second half of the decoded signature", halves(sig))])

# 5 a name that is a piece of a value
name = "MARKERNAMEPIECEp0o9i8u7y6"
add("name in front of an equals sign", f"{name}=hello-world-value", [("the name", name[-8:].encode())])

# 6 a word in front of a value
scheme = "MARKERSCHEMEWORDm5n4b3v2c1"
add("word in front of a value", f"Authorization: {scheme} kF3x9Qm2LpA8vR7tYw1ZcB5nHd0JeUsG", [("the word", scheme[-14:].encode())])

# 7 hex of JSON with two hidden fields, no options
token = "MARKERHEXTOKENr5Tg6Yh7Uj8Ik9"
second = "MARKERHEXSECONDw2Se3Dr4Ft5Gy6"
inner = json.dumps({"user_id": 1, "csrf_token": token, "pad": fill[:400], "api_secret": second, "tail": fill}).encode()
add("hex of json with hidden fields", inner.hex(), [("first decoded token", token[-14:].encode()), ("second decoded token", second[-14:].encode()), ("decoded middle", inner[len(inner) // 2 + 40:][:20]), ("hex text", inner.hex()[:60].encode())])

# 8 Rails signed value, tried against the list of known secrets
sig = os.urandom(64)
data = base64.b64encode(json.dumps({"user": "alice"}).encode()).decode()
add("rails signed value", f"{data}--{sig.hex()}", [("second half of the decoded signature", halves(sig)), ("signature text", sig.hex().encode())])

# 9 a name of 40 letters in front of an equals sign, searched in pieces of 8 so that a copy of a part is found too
letters = "".join(chr(97 + b % 26) for b in os.urandom(40))
tail = "".join(chr(97 + b % 26) for b in os.urandom(43))
add("name of 40 letters", f"{letters}={tail}", [(f"piece {at}", letters[at:at + 8].encode()) for at in (0, 8, 16, 24, 32)])
mixed = "".join((chr(65 + b % 26) if b > 127 else chr(97 + b % 26)) for b in os.urandom(40))
add("name of 40 letters in both cases", f"{mixed}={tail}", [(f"piece {at}", mixed[at:at + 8].encode()) for at in (0, 8, 16, 24, 32)])

alnum = "".join("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"[b % 62] for b in os.urandom(40))
add("name of 40 letters and digits", f"{alnum}={tail}", [(f"piece {at}", alnum[at:at + 8].encode()) for at in (0, 8, 16, 24, 32)])

index = 0
for name, text, needles, flags in cases:
    for flag in flags:
        open(f"/tmp/cases/{index}.in", "w").write(text + "\n")
        open(f"/tmp/cases/{index}.hex", "w").write(" ".join(needle.hex() for _, needle in needles))
        open(f"/tmp/cases/{index}.names", "w").write("\n".join(label for label, _ in needles))
        open(f"/tmp/cases/{index}.title", "w").write(f"{name} {flag}".strip())
        open(f"/tmp/cases/{index}.flag", "w").write(flag)
        index += 1
open("/tmp/cases/count", "w").write(str(index))
PY

# Which needles are found in memory while the program is held at its exit.
look() {
  local binary=$1 case=$2
  strace -f -qq -e trace=exit_group -e inject=exit_group:delay_enter=4s -o /dev/null "$binary" $(cat "/tmp/cases/$case.flag") < "/tmp/cases/$case.in" > /dev/null 2>&1 &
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
  python3 /lab/scan.py "$pid" $(cat "/tmp/cases/$case.hex")
  wait "$tracer" || true
}

failed=0
for ((case = 0; case < $(cat /tmp/cases/count); case++)); do
  kept=$(look /lab/sessionpeek "$case")
  loose=$(look /lab/sessionpeek-nowipe "$case")
  echo "$(cat "/tmp/cases/$case.title"): overwriting built in: ${kept}; overwriting taken out: ${loose}"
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
