#!/usr/bin/env bash
# Builds the program in a Linux container, cuts the container off from the network, and runs the two checks that
# need a debugger or a system call tracer: network.sh and wipe.sh. Needs Docker. Removes what it made.
set -euo pipefail

here=${LAB_SOURCE:-$(cd "$(dirname "$0")/../.." && pwd)}
name=sessionpeek-lab
image=${LAB_IMAGE:-rust:1.100-trixie}
trap '[ -n "${LAB_KEEP:-}" ] || docker rm -f "$name" > /dev/null 2>&1 || true' EXIT
docker rm -f "$name" > /dev/null 2>&1 || true

docker run -d --name "$name" --cpus 3 --memory 2g --pids-limit 1024 --cap-add SYS_PTRACE "$image" sleep 3600 > /dev/null
docker exec "$name" mkdir -p /w /lab
for path in Cargo.toml Cargo.lock rust-toolchain.toml src benches tests/fixtures; do
  docker exec "$name" mkdir -p "/w/$(dirname "$path")"
  docker cp "$here/$path" "$name:/w/$path"
done
docker cp "$here/tests/lab/." "$name:/lab/"

docker exec "$name" bash -c 'apt-get update -qq > /dev/null && apt-get install -y -qq strace gdb python3 > /dev/null 2>&1'
docker exec -w /w -e CARGO_BUILD_JOBS=3 "$name" cargo build --release --locked --quiet
docker exec "$name" cp /w/target/release/sessionpeek /lab/sessionpeek

docker exec "$name" bash -c 'cp -r /w /wc && cd /wc && cat > src/nowipe.rs <<RS
use std::ops::{Deref, DerefMut};

#[derive(Clone, Debug, Default)]
pub struct Zeroizing<T>(T);

impl<T> Zeroizing<T> {
    pub fn new(value: T) -> Self {
        Self(value)
    }
}

impl<T> Deref for Zeroizing<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.0
    }
}

impl<T> DerefMut for Zeroizing<T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.0
    }
}
RS
sed -i "s/^pub mod model;/pub mod model;\npub mod nowipe;/" src/lib.rs
grep -rl "use zeroize::Zeroizing" src | xargs -r sed -i "s/use zeroize::Zeroizing;/use crate::nowipe::Zeroizing;/"
grep -rl "zeroize::Zeroizing" src | xargs -r sed -i "s/zeroize::Zeroizing/crate::nowipe::Zeroizing/"'
docker exec -w /wc -e CARGO_BUILD_JOBS=3 "$name" cargo build --release --quiet
docker exec "$name" cp /wc/target/release/sessionpeek /lab/sessionpeek-nowipe

docker network disconnect bridge "$name"
if docker exec "$name" bash -c 'exec 3<>/dev/tcp/1.1.1.1/53' 2> /dev/null; then
  echo "the container still has a network" >&2
  exit 1
fi

docker exec -w /lab "$name" bash network.sh
docker exec -w /lab "$name" bash wipe.sh
