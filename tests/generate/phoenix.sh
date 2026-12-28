set -e
apt-get update -qq >/dev/null && apt-get install -y -qq ca-certificates git >/dev/null 2>&1
mix local.hex --force >/dev/null && mix local.rebar --force >/dev/null
elixir /gen/phoenix.exs /out
