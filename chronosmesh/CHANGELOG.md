<!-- Copyright © 2026 Devin B. Royal. All Rights Reserved. -->
# Changelog

## 1.0.0 — 2026-12-24 (TECHNICAL_BETA)

Complete engineering of the ChronosMesh blueprint into a functional,
tested repository, with hardening beyond the original design:

- Self-verifying receipts: payload + metadata commitments inside the receipt
  (blueprint receipts could not be recomputed by any third party).
- Canonical domain-separated, length-prefixed hashing binding tenant,
  workflow, receipt id, signer key id, and sequence — cross-tenant replay
  and field-boundary ambiguity eliminated.
- Sidecar: persistent chain state (atomic + fsync, corrupt-state refusal),
  seed-file key loading with loud ephemeral warning, idempotent sealing,
  stale-head/fork rejection, stream validation with rejected counts,
  gRPC health, socket `0660`, graceful shutdown.
- Verifier: runnable service (`cmd/verifier`) with bearer auth, strict
  bounded JSON, replay/fork/gap guards, bounded proof store, per-tenant
  metering events with idempotency keys, publish-failure-safe anchoring.
- Billing consumer: idempotency-key deduplication, dry-run default,
  clean exit without a broker.
- Python SDK (stdlib only): offline seal/verify, Merkle proofs, HTTP client,
  RFC 8032-validated Ed25519.
- Cross-language spec vectors (`spec/test-vectors.json`) pinning Rust, Go,
  and Python to identical bytes.
- Hardened compose/Dockerfiles (non-root, read-only, cap-drop, localhost
  ports); fixed blueprint compose `KAFKA GROUP ID` typo.
- Single-file stdlib generator `build_chronosmesh.py` with atomic writes,
  `--force`, `--check`, and a SHA-256 manifest.
<!-- Copyright © 2026 Devin B. Royal. All Rights Reserved. -->
