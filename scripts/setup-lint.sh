#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
brew bundle --file=Brewfile
rustup component add clippy rustfmt
cargo install --locked cargo-machete
lefthook install
