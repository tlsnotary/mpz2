#!/bin/sh

# This script is used to run checks before committing changes to the repository.
# It is a good approximation of what CI will do.

# Fail if any command fails
set -e

# Check formatting
cargo +stable fmt --check --all

# Check clippy on stable. matrix-transpose is excluded here because its
# simd-transpose feature needs nightly; it is linted separately below.
cargo +stable clippy --workspace --exclude mpz-wasm-bench --exclude matrix-transpose --all-targets --all-features -- -D warnings
cargo +stable clippy -p matrix-transpose --all-targets -- -D warnings

# No-default-features lane. mpz-wasm-bench needs nightly, so it is skipped here
# and covered by its own nightly invocation below.
CLIPPY_TOOLCHAIN=stable ./scripts/ci/clippy-no-default.sh --exclude mpz-wasm-bench

# Nightly-only: matrix-transpose's portable_simd feature.
cargo +nightly clippy -p matrix-transpose --all-targets --all-features -- -D warnings

# Check clippy on wasm-bench (needs wasm32 target + rust-src; declared in rust-toolchain.toml)
# Both feature configurations: `{}` compiles the ST benches and `rayon` the MT
# ones, so neither invocation covers the other.
(cd crates/wasm-bench && cargo +nightly clippy --benches -- -D warnings)
(cd crates/wasm-bench && cargo +nightly clippy --benches --all-features -- -D warnings)
