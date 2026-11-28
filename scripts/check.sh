#!/bin/sh
# Every check CI runs; run it before committing.
set -e
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
# Integration tests expect busybox cached; most deny pulls through the proxy.
docker pull -q busybox
cargo test --locked
