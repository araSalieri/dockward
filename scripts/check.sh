#!/bin/sh
# Every check CI runs; run it before committing.
set -e
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
