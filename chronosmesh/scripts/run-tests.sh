#!/usr/bin/env bash
# Copyright © 2026 Devin B. Royal. All Rights Reserved.
# Run every test suite whose toolchain is present; report what was skipped.
set -u
cd "$(dirname "$0")/.." || exit 1
fail=0

echo "== Python SDK + generator tests =="
python3 -m unittest discover -s tests -v || fail=1

echo "== Offline demo =="
python3 examples/demo.py || fail=1

if command -v go >/dev/null 2>&1; then
  echo "== Go verifier =="
  (cd verifier && go vet ./... && go test ./...) || fail=1
  echo "== Go billing consumer =="
  (cd billing-consumer && go vet ./... && go build -o /tmp/chronos-billing-consumer .) || fail=1
else
  echo "SKIP: go not installed (verifier/billing tests not run)"
fi

if command -v cargo >/dev/null 2>&1; then
  echo "== Rust sidecar =="
  (cd chronos-sidecar && cargo test) || fail=1
else
  echo "SKIP: cargo not installed (sidecar tests not run)"
fi

exit "$fail"
# Copyright © 2026 Devin B. Royal. All Rights Reserved.
