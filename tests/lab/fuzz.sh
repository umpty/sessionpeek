#!/usr/bin/env bash
# Runs the two fuzz targets for a while in a container with a limit on memory and time. Needs Docker. Removes what it made.
set -euo pipefail

here=$(cd "$(dirname "$0")/../.." && pwd)
name=sessionpeek-fuzz
seconds=${1:-300}
trap 'docker rm -f "$name" > /dev/null 2>&1 || true' EXIT
docker rm -f "$name" > /dev/null 2>&1 || true
docker run -d --name "$name" --cpus 3 --memory 2g --pids-limit 1024 rust:1.100-trixie sleep 7200 > /dev/null
docker exec "$name" mkdir -p /w
for path in Cargo.toml Cargo.lock rust-toolchain.toml src benches fuzz tests/fixtures; do
  docker exec "$name" mkdir -p "/w/$(dirname "$path")"
  docker cp "$here/$path" "$name:/w/$path"
done
docker exec "$name" bash -c 'rustup toolchain install nightly --profile minimal > /dev/null 2>&1 && cargo install cargo-fuzz --locked --quiet'
docker exec -w /w/fuzz "$name" bash -c 'mkdir -p corpus/any_bytes corpus/wrapped && python3 - <<PY
import glob, json
for index, path in enumerate(sorted(glob.glob("/w/tests/fixtures/*.jsonl"))):
    for count, line in enumerate(open(path)):
        if count < 20:
            open(f"corpus/any_bytes/{index}-{count}", "w").write(json.loads(line)["value"])
PY'
for target in any_bytes wrapped; do
  docker exec -w /w "$name" cargo +nightly fuzz run "$target" -- -max_total_time="$seconds" -rss_limit_mb=1024 -timeout=10 -max_len=262144 2>&1 | tail -4
done
