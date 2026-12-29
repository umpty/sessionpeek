#!/usr/bin/env bash
# Makes the values of tests/fixtures again with the real frameworks, one container each, with limits on processors,
# memory and processes, and with a network only to fetch the packages. Needs Docker. The keys are fake and fixed in the
# scripts (Bottle and Gorilla are the two that the program was not built for), except that of Laravel, which is made at random for each run. The values change with every run, so the
# fixtures are not remade by a test: copy a new set over tests/fixtures after reading what changed.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
out=${1:?usage: run.sh OUTPUT_DIRECTORY}
mkdir -p "$out"

run() {
  local image=$1 script=$2 memory=${3:-1g}
  docker run --rm --cpus 2 --memory "$memory" --pids-limit 1024 -v "$here:/gen:ro" -v "$(cd "$out" && pwd):/out" "$image" bash "/gen/$script"
}

run python:3.13-slim python.sh
run node:24-bookworm node.sh
run ruby:3.4 rails.sh 1536m
run composer:2 laravel.sh 1536m
run elixir:1.19-slim phoenix.sh
run mcr.microsoft.com/dotnet/sdk:10.0 aspnet.sh 1536m
run eclipse-temurin:25-jdk java.sh
run composer:2 symfony.sh 1536m
run eclipse-temurin:25-jdk spring.sh 1536m
run python:3.13-slim tornado.sh
run python:3.13-slim bottle.sh
run golang:1.27-trixie gorilla.sh
