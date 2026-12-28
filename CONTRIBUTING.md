# Contributing

This project follows the [umpty handbook](https://github.com/umpty/handbook). Read `process.md` there before the first change.

```sh
make check
```

runs the lint, tests and audit of CI. `make fmt` formats. A change is ready when `make check` passes.

## Requirements

- Rust through [rustup](https://rustup.rs); the toolchain is pinned in `rust-toolchain.toml`
- make
- `make setup` installs the remaining tools

## Deviations

- There is no Windows build. The question without echo and the core dump limit use the terminal and process interfaces of Linux and macOS, and the program does not compile on other platforms. `.github/platforms` lists Linux and macOS only.

- `tests/fixtures` is left out of the spelling check (`_typos.toml`) and of the secret scan (`.gitleaks.toml`). It holds values that the real frameworks made with fake keys, and they have to look like the real thing: a scan that recognises them as secrets is right about their shape, not about their keys. Nothing else is excluded, so a real secret anywhere else is still found.

## Checks that `make check` does not run

Three checks need a debugger, a system call tracer, a mutated copy of the program or a long run, and run in a Linux container (`tests/lab`). Run them before a release and after a change to what reads, holds or prints the value:

- `tests/lab/run.sh` builds the program in a container, cuts it off from the network, runs it on every value of the test corpus under `strace` and fails on any network call (`network.sh`), and holds the program at its last system call to search its memory for the value, with a control build in which the overwriting is taken out (`wipe.sh`).
- `tests/lab/mutate.sh` takes each safety check out in turn and fails when the test suite does not.
- `tests/lab/fuzz.sh [SECONDS]` runs the fuzz targets of `fuzz/`.
- `cargo bench` measures the budgets of `docs/brief.md`. The start time is only meaningful on a quiet machine.

## Test values

`tests/fixtures` holds values made by the real frameworks with fake keys, and `tests/generate` the scripts that made them (`tests/generate/run.sh OUTPUT_DIRECTORY` makes them again, in containers). The values differ on every run, so the fixtures are replaced by hand after reading what changed. Never put a real cookie or token in the repository, not even to find a fault: make one with the framework instead.
- Code scanning reads the scripts of `tests/generate`, which make test values with fake keys. Its three alerts about them (a secret written to a file, a cookie without a flag, a cookie set by a script) are dismissed as used in tests. A new alert in other code is not.
