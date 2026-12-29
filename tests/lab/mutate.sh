#!/usr/bin/env bash
# Takes each safety check out on purpose and expects the test suite to fail. Runs in a container, because a
# missing limit makes an endless loop or a stack overflow. Needs Docker. Removes what it made.
set -euo pipefail

here=$(cd "$(dirname "$0")/../.." && pwd)
name=sessionpeek-mutate
image=${LAB_IMAGE:-rust:1.100-trixie}
trap 'docker rm -f "$name" > /dev/null 2>&1 || true' EXIT
docker rm -f "$name" > /dev/null 2>&1 || true
docker run -d --name "$name" --cpus 3 --memory 2g --pids-limit 1024 "$image" sleep 7200 > /dev/null
docker exec "$name" mkdir -p /w
for path in Cargo.toml Cargo.lock rust-toolchain.toml clippy.toml deny.toml README.md CONTRIBUTING.md docs src benches tests; do
  docker cp "$here/$path" "$name:/w/$path"
done
docker exec -w /w -e CARGO_BUILD_JOBS=3 -e CARGO_PROFILE_DEV_OPT_LEVEL=2 "$name" cargo test --no-run --quiet
# Without this a test that fails on its own makes every change look caught.
if ! docker exec -w /w -e CARGO_BUILD_JOBS=3 -e CARGO_PROFILE_DEV_OPT_LEVEL=2 "$name" timeout -k 5 900 cargo test --quiet > "${TMPDIR:-/tmp}/umpty-sessionpeek-mutation-base.log" 2>&1; then
  echo "the tests fail before anything is taken out, so the round proves nothing" >&2
  exit 1
fi

survived=0
log=${TMPDIR:-/tmp}/umpty-sessionpeek-mutation.log

# try FILE TEXT_TAKEN_OUT TEXT_PUT_IN: the test suite has to fail
try() {
  local file=$1 from=$2 to=$3
  docker exec -w /w "$name" cp "$file" /tmp/original
  if ! docker exec -w /w -e FROM="$from" -e TO="$to" "$name" perl -0pi -e 'BEGIN { $f = $ENV{FROM}; $t = $ENV{TO}; $f =~ s/\\n/\n/g; $t =~ s/\\n/\n/g } $n += s/\Q$f\E/$t/; END { exit($n ? 0 : 3) }' "$file"; then
    echo "NOT APPLIED: $file: $from"
    survived=1
    return
  fi
  # The tests run a program of their own: a limit that is taken out must not leave it running behind the next round.
  if docker exec -w /w -e CARGO_BUILD_JOBS=3 -e CARGO_PROFILE_DEV_OPT_LEVEL=2 "$name" timeout -k 5 600 cargo test --quiet > "$log" 2>&1; then
    echo "SURVIVED: $file: $from"
    survived=1
  elif grep -q "could not compile" "$log"; then
    echo "NOT A MUTATION, it does not compile: $file: $from"
    survived=1
  else
    echo "caught: $file: $from ($(grep -c 'FAILED' "$log") tests failed)"
  fi
  docker exec "$name" bash -c 'pkill -9 -f "[/]w/target/debug" || true'
  docker exec -w /w "$name" cp /tmp/original "$file"
}

try src/cli.rs 'if !cli.values.is_empty() {' 'if false {'
try src/cli.rs 'let _ = writeln!(\n        err,\n        "sessionpeek: wrong usage: {reason}.' 'let _ = writeln!(\n        err,\n        "{error} sessionpeek: wrong usage: {reason}.'
try src/report.rs 'out.push_str(&text::clean(line, usize::MAX));' 'out.push_str(line);'
try src/analyze.rs '    if empty {
        for candidate in candidates.iter_mut() {' '    if false {
        for candidate in candidates.iter_mut() {'
try src/content.rs 'if let Some(masked) = email(value) {' 'if let Some(masked) = None::<String> {'
try src/content.rs 'let hidden = is_credential_key(&lower) ||' 'let hidden = false ||'
try src/formats/mod.rs 'pub const INFLATE_LIMIT: usize = 1 << 20;' 'pub const INFLATE_LIMIT: usize = 1 << 27;'
try src/json.rs 'pub const MAX_DEPTH: usize = 48;' 'pub const MAX_DEPTH: usize = 100_000_000;'
try src/formats/etf.rs 'const MAX_DEPTH: usize = 16;' 'const MAX_DEPTH: usize = 100_000_000;'
try src/input.rs 'pub const MAX_INPUT: usize = 256 * 1024;' 'pub const MAX_INPUT: usize = 64 * 1024 * 1024;'
try src/cli.rs 'rustix::process::setrlimit(rustix::process::Resource::Core, none).is_ok()' 'true'
try src/input.rs '.remove(LocalModes::ECHO | LocalModes::ICANON | LocalModes::ISIG);' '.remove(LocalModes::ICANON | LocalModes::ISIG);'
try src/secrets.rs 'format!("{first}{}", "*".repeat(length - 1))' 'secret.to_owned()'
try src/cli.rs 'if reports.iter().any(|report| analyze::weak_count(report) > 0) {' 'if false {'
try src/report.rs 'if !report.not_known.is_empty() {' 'if false {'
try src/cookie.rs 'if !attributes.secure {\n        findings.push(Finding::weak(\n            "SP-COOKIE-SECURE",' 'if false {\n        findings.push(Finding::weak(\n            "SP-COOKIE-SECURE",'
try src/formats/jwt.rs 'if algorithm.eq_ignore_ascii_case("none") {' 'if algorithm == "none" {'
try src/formats/serialized.rs 'if bytes.starts_with(&JAVA) {' 'if false {'
try src/formats/mod.rs 'found.retain(|candidate| candidate.confidence == Confidence::Certain);' ''
try src/formats/rails.rs 'if iv.len() != 12 || tag.len() != 16 || data.is_empty() {' 'if false {'
try src/formats/itsdangerous.rs '(true, _) => Confidence::Likely,\n        (false, _) => Confidence::Guess,' '(true, _) | (false, _) => Confidence::Likely,'
try src/formats/django.rs '"Django signed value (signed cookie or TimestampSigner)",\n            Confidence::Guess,' '"Django signed value (signed cookie or TimestampSigner)",\n            Confidence::Certain,'
try src/formats/jwt.rs '.retain(|field| !matches!(field.name.as_str(), "exp" | "nbf" | "iat"));' '.retain(|_| true);'
try src/formats/jwt.rs '            "SP-JWT-NO-SIG",
            format!("the signature is empty although the algorithm is {shown}"),' '            "SP-JWT-NO-SIG-OFF",
            format!("the signature is empty although the algorithm is {shown}"),'
try src/formats/jwt.rs 'None => candidate.find(Finding::note(
            "SP-JWT-NO-EXP",' 'None => candidate.find(Finding::note(
            "SP-JWT-NO-EXP-OFF",'
try src/content.rs '        || is_phone(value)' '        || false'
try src/formats/opaque.rs '} else if version <= 2 {' '} else if version < 2 {'
try src/secrets.rs '    "django.contrib.sessions.backends.signed_cookies",' ''
try src/secrets.rs '"itsdangerous.Signer"]' ']'
try src/input.rs 'let _ = termios::tcflush(self.fd, termios::QueueSelector::IFlush);' ''
try src/input.rs 'const SILENCE_TENTHS: u8 = 5;' 'const SILENCE_TENTHS: u8 = 0;'
try src/input.rs '        && SCHEMES\n            .iter()\n            .any(|known| known.eq_ignore_ascii_case(scheme))' '        && false'
try src/analyze.rs 'if other && !empty {' 'if false {'
try src/analyze.rs '(recognised && !empty, empty, other && !empty)' '((recognised || name.is_some()) && !empty, empty, other && !empty)'
try src/content.rs '|| looks_like_token(value) || looks_like_secret(value);' '|| looks_like_token(value);'
try src/content.rs 'if length > 40 || mixed || looks_like_token(key) || key.contains' 'if length > 4000 || mixed || key.contains'
try src/content.rs 'let mixed = length >= 8' 'let mixed = false && length >= 8'
try src/formats/mod.rs 'candidate.confidence = candidate.confidence.min(Confidence::Likely);' ''
try src/input.rs 'b"\x1b[201~" => break '"'"'read ending.take().unwrap_or(Ok(())),' 'b"\x1b[201~" => {}'
try src/input.rs 'if !timed && !pasting && !value.is_empty() {' 'if !timed && !value.is_empty() {'
try src/analyze.rs 'const SESSION_PIECES: &[&str] = &["session", "sessid", "remember", "logged"];' 'const SESSION_PIECES: &[&str] = &["session", "sessid", "logged"];'
try src/analyze.rs '|| (word.contains("auth") && !word.starts_with("author"))' ''
try src/analyze.rs 'let other = name.is_some_and(|name| !session_like(name)) && !recognised;' 'let other = name.is_some_and(|name| !session_like(name));'
try src/content.rs '|| (digits >= LONG_NUMBER && !timelike)' '|| false'
try src/cli.rs 'rustix::process::DumpableBehavior::NotDumpable' 'rustix::process::DumpableBehavior::Dumpable'
try src/input.rs '4 if pasting => {' '4 if false => {'
try src/input.rs 'ending = Some(Err(InputError::TooLarge));' 'break '"'"'read Err(InputError::TooLarge);'
try src/input.rs 'const MARKED_SILENCE_TENTHS: u8 = 30;' 'const MARKED_SILENCE_TENTHS: u8 = 3;'
try src/content.rs 'if reveal {\n        text::name(text)' 'if true {\n        text::name(text)'
try src/formats/readable.rs 'content::safe_key(name)\n                },' 'crate::text::name(name)\n                },'
try src/formats/readable.rs '(SIGNATURE_LENGTHS.contains(&content.len())' '(false'
try src/formats/readable.rs 'let signed = looks_signed(text);' 'let signed = false;'
try src/formats/remember.rs 'algorithm.is_none_or(|name| name == "MD5")' 'false'
try src/formats/mod.rs 'field.name = format!("field {}", number + 1);' 'let _ = number;'
try src/formats/aspnet.rs 'crate::content::label(&guid(&bytes[4..20]), subject.context.reveal)' 'guid(&bytes[4..20])'
try src/formats/tornado.rs 'value.as_bytes()[..end].to_vec()' 'value.as_bytes()[..end - 1].to_vec()'
try src/formats/generic.rs 'if signed {\n        candidate.fact("a field of it is named like a signature' 'if false {\n        candidate.fact("a field of it is named like a signature'
try src/analyze.rs '"session", "sessid", "remember", "logged"' '"session", "remember", "logged"'
try src/analyze.rs 'if character.is_ascii_uppercase()' 'if false'
try src/analyze.rs '&& !softened && only_an_id(item, &candidates)' '&& only_an_id(item, &candidates)'
try src/analyze.rs 'ValueStatus::IdOnly => line.is_some_and(|line| line.judged),' 'ValueStatus::IdOnly => true,'
try src/analyze.rs 'judged: !empty && !softened,' 'judged: !empty,'
try src/formats/remember.rs '|| digest.len() != expected' '|| false'
try src/formats/tornado.rs '(length == content.len()).then_some(content)' 'Some(content)'
try src/formats/tornado.rs '|| digest.len() != 64 {' '|| false {'
try src/formats/opaque.rs "26 => all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'v'))," '26 => true,'
try src/formats/opaque.rs "|| all(|byte| matches!(byte, b'0'..=b'9' | b'A'..=b'F'))" '|| true'
try src/formats/opaque.rs '&& !node.is_empty()' '&& true'
try src/formats/opaque.rs 'pub fn is_express_id(value: &str) -> bool {\n    value.len() == 32' 'pub fn is_express_id(value: &str) -> bool {\n    value.len() >= 1'
try src/formats/opaque.rs '&& letters.clone().any(|byte| byte.is_ascii_lowercase())' '&& false'
try src/formats/opaque.rs 'longest >= 8 ||' 'false ||'
try src/formats/opaque.rs '(longest >= 5 && printable * 10 >= bytes.len() * 7)' 'false'
try src/formats/opaque.rs 'if bytes.starts_with(&[0x1f, 0x8b, 8])' 'if false'
try src/formats/opaque.rs '|| matches!(super::inflate(bytes), super::Inflated::Bytes(_))' ''
try src/formats/opaque.rs 'if let Ok(text) = std::str::from_utf8(bytes)' 'if let Ok(text) = Err::<&str, ()>(())'
try src/formats/opaque.rs 'if value.len().is_multiple_of(2) && value.bytes().all(|byte| byte.is_ascii_hexdigit()) {' 'if false {'
try src/formats/express.rs '&& !opaque::holds_something_readable(inner)' '&& true'
try src/formats/mod.rs '!found.iter().any(|candidate| candidate.format == "express")' 'true'
try src/analyze.rs '} else if !empty && !softened && only_an_id(item, &candidates) {' '} else if !softened && only_an_id(item, &candidates) {'
try src/analyze.rs '&& !formats::opaque::holds_something_readable(value)' ''
try src/analyze.rs 'top.format == "unknown"\n        && formats::opaque::is_framework_id(value)' 'top.format == "unknown"\n        && true'
exit $survived
