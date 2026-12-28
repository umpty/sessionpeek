<img src=".github/logo.svg" width="72" height="72" alt="">

# sessionpeek

Tells a developer what a session cookie or token of their own application is, what others can read in it and what is weak, without sending it anywhere.

Not released yet.

## Install and update

Linux and macOS:

```sh
curl -fsSL https://raw.githubusercontent.com/umpty/install/main/install.sh | sh -s -- sessionpeek
```

Windows:

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/umpty/install/main/install.ps1))) -Name sessionpeek
```

Run the same command again to update. With Homebrew: `brew install umpty/tap/sessionpeek` and `brew upgrade`.

## Usage

```sh
sessionpeek
```

## Development

```sh
make check
```

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE)
