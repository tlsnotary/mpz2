#!/usr/bin/env bash
# Clippy every workspace crate that declares features, with its default
# features turned off.
#
# The workspace-wide clippy run uses --all-features, which compiles every
# positive `cfg(feature = "...")` branch but never the
# `cfg(not(feature = "..."))` ones. This lane covers the latter.
#
# One cargo invocation per crate is required: cargo unifies features across
# every package selected in a single invocation, so a multi-package
# --no-default-features build is not minimal for any of them.
#
# Usage:
#   clippy-no-default.sh                        # discover every feature-bearing crate
#   clippy-no-default.sh -p a -p b              # (or positional names) limit the run
#   clippy-no-default.sh --exclude mpz-wasm-bench
#
# mpz-wasm-bench is wasm-target-only, so it is linted with `--benches` from
# inside the member: its `.cargo/config.toml` selects the wasm target and
# `-Zbuild-std`, and cargo only reads it from there. It therefore always uses
# nightly, regardless of CLIPPY_TOOLCHAIN.
#
# CLIPPY_TOOLCHAIN selects the toolchain for the other crates, so CI can run
# this lane on stable and still build mpz-wasm-bench on nightly.
set -euo pipefail

root=$(git rev-parse --show-toplevel)
cd "$root"

toolchain_args=()
if [[ -n ${CLIPPY_TOOLCHAIN:-} ]]; then
    toolchain_args=("+${CLIPPY_TOOLCHAIN}")
fi

packages=()
exclude=()
while (($#)); do
    case $1 in
        --exclude)
            if (($# < 2)); then
                echo "clippy-no-default: --exclude needs a package name" >&2
                exit 2
            fi
            exclude+=("$2")
            shift 2
            ;;
        -p)
            if (($# < 2)); then
                echo "clippy-no-default: -p needs a package name" >&2
                exit 2
            fi
            packages+=("$2")
            shift 2
            ;;
        -*)
            echo "clippy-no-default: unknown option: $1" >&2
            exit 2
            ;;
        *)
            packages+=("$1")
            shift
            ;;
    esac
done

if ((${#packages[@]} == 0)); then
    mapfile -t packages < <(
        cargo "${toolchain_args[@]}" metadata --no-deps --format-version 1 |
            python3 -c '
import json
import sys

for pkg in json.load(sys.stdin)["packages"]:
    if pkg["features"]:
        print(pkg["name"])
'
    )
fi

if ((${#exclude[@]})); then
    filtered=()
    for pkg in "${packages[@]}"; do
        skip=0
        for ex in "${exclude[@]}"; do
            if [[ $pkg == "$ex" ]]; then
                skip=1
                break
            fi
        done
        ((skip)) || filtered+=("$pkg")
    done
    packages=("${filtered[@]}")
fi

if ((${#packages[@]} == 0)); then
    echo "clippy-no-default: no feature-bearing crates found" >&2
    exit 1
fi

failed=()
for pkg in "${packages[@]}"; do
    if [[ -n ${GITHUB_ACTIONS:-} ]]; then
        echo "::group::clippy -p $pkg --no-default-features"
    else
        echo "== clippy -p $pkg --no-default-features"
    fi
    if [[ $pkg == mpz-wasm-bench ]]; then
        # Benches only (no lib target), and from inside the member so its
        # `.cargo/config.toml` (wasm target + build-std) applies.
        if ! (cd crates/wasm-bench &&
            cargo +nightly clippy --benches --no-default-features -- -D warnings); then
            failed+=("$pkg")
        fi
    elif ! cargo "${toolchain_args[@]}" clippy -p "$pkg" --no-default-features --lib -- -D warnings; then
        failed+=("$pkg")
    fi
    if [[ -n ${GITHUB_ACTIONS:-} ]]; then
        echo "::endgroup::"
    fi
done

if ((${#failed[@]})); then
    echo >&2
    echo "clippy-no-default: failed for ${failed[*]}" >&2
    exit 1
fi

echo "clippy-no-default: ${#packages[@]} crate(s) clean"
