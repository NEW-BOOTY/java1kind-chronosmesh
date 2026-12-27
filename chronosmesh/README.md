<!-- Copyright © 2026 Devin B. Royal. All Rights Reserved. -->
# ChronosMesh™ — Sovereign Proof-of-Execution Mesh

**Cryptographic execution receipts, Merkle anchoring, and metered billing
for autonomous AI agents and B2B microservices.**

ChronosMesh is a cryptographic notary and metering layer that sits between
microservices and AI agents. Every completed task is sealed into an
Ed25519-signed, hash-chained receipt; receipts are verified, batched into
domain-separated Merkle trees, and metered per tenant — so both caller and
provider can prove *what executed, in what order, without tampering*, and
settle the cost from the same evidence. Raw payloads never leave the
customer perimeter: only salted SHA-256 commitments travel.

> **Status: TECHNICAL_BETA (v1.0.0).** Implemented and tested end-to-end in
> this repository (Rust sidecar, Go verifier, Python SDK, cross-language
> test vectors). Not yet production-qualified: no independent security
> review, signing keys must move to KMS/HSM, and verifier state is
> in-memory until the PostgreSQL/S3-WORM adapters land. See
> [docs/SECURITY.md](docs/SECURITY.md) for the honest limits.

## Quick start (no Docker, no broker)

```bash
python3 examples/demo.py          # seal → verify → anchor → proof → tamper-reject
python3 -m unittest discover -s tests -v
cd verifier && go test ./...      # Go 1.23+
```

## Quick start (containers)

```bash
podman compose up --build         # or: docker compose up --build
curl -s http://127.0.0.1:8080/healthz
```

Core services run with **no Kafka/Redpanda**. Metering publish and the
billing consumer are optional profiles:

```bash
BILLING_BROKER_ENABLED=true KAFKA_BROKERS=redpanda:9092 \
  podman compose --profile billing up --build
```

## Architecture

```
Workload (API / AI agent)
   │  UDS gRPC SealExecution          ┌──────────────────────────────┐
   ▼                                  │ Go verifier                  │
Rust sidecar ── signed receipts ────▶ │ verify · replay/fork guard   │
(hash chain, Ed25519, idempotency)    │ Merkle anchor · proof export │
                                      │ per-tenant metering events   │
Counterparty ── offline proof check ──└──────────┬───────────────────┘
                                                 │ optional
                                      Kafka/Redpanda ──▶ billing consumer
```

- **Data plane** — `chronos-sidecar/` (Rust, tonic/tokio): UDS gRPC,
  per-tenant/workflow hash chains, Ed25519 sealing, idempotent retries,
  fork/stale-head rejection, persisted chain state, key from seed file.
- **Verification plane** — `verifier/` (Go): signature + chain validation,
  replay guard, Merkle batch anchoring, inclusion-proof HTTP API,
  optional Kafka metering publish behind an interface.
- **Billing** — `billing-consumer/` (Go): optional, dry-run by default,
  idempotency-key deduplication so redelivery never double-bills.
- **Contract** — `proto/chronos_mesh.proto` (`chronos.mesh.v1`).
- **SDK** — `sdk/python/` (stdlib only): seal/verify offline, verify
  Merkle proofs without trusting any server, verifier HTTP client.
- **Spec vectors** — `spec/test-vectors.json`: Rust, Go, and Python must
  reproduce every hash/signature/root byte-for-byte.

## What was hardened beyond the original blueprint

1. **Receipts are actually verifiable.** The blueprint receipt omitted the
   input/output commitments, so `current_hash` could never be recomputed
   by a third party. Receipts now carry `input_payload_hash`,
   `output_payload_hash`, and `metadata_hash`.
2. **Identity is bound into the hash.** Tenant, workflow, receipt id,
   signer key id, and sequence are length-prefixed into the canonical
   hash (domain-separated). A receipt cannot be replayed cross-tenant or
   relabelled; field-boundary ambiguity (`"ab"+"c"` vs `"a"+"bc"`) is
   impossible.
3. **No ephemeral-by-default keys, no fork-on-restart.** The sidecar loads
   a seed from file/env (ephemeral mode warns loudly), persists chain
   heads + idempotency cache atomically with fsync, and refuses to start
   on corrupt state rather than silently forking every chain.
4. **Replay, fork, and gap guards.** The verifier deduplicates receipt
   ids, enforces strict sequence + prev-hash chaining, and rejected
   receipts advance no state.
5. **Idempotency end-to-end.** Seal retries return the original receipt;
   billing events carry `batch_id:tenant_id` idempotency keys and the
   consumer deduplicates them.
6. **The verifier is runnable.** `verifier/cmd/verifier` is a real
   service (auth token, timeouts, graceful shutdown, healthcheck) — the
   blueprint shipped only a library behind a Dockerfile.
7. **Hardened deployment.** Non-root, read-only, `cap_drop: ALL`,
   localhost-bound ports, socket permissions `0660`, strict bounded JSON,
   constant-time token comparison.

## Regenerating this repository

This tree is materialized by a single stdlib-only generator:

```bash
python3 build_chronosmesh.py --out-dir ./chronosmesh          # fresh tree
python3 build_chronosmesh.py --out-dir ./chronosmesh --force  # overwrite
python3 build_chronosmesh.py --out-dir ./chronosmesh --check  # verify vs manifest
```

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — canonical hashing, data flow, design decisions
- [docs/API.md](docs/API.md) — gRPC + HTTP reference
- [docs/SECURITY.md](docs/SECURITY.md) — threat model, key management, honest limits
- [docs/OPERATIONS.md](docs/OPERATIONS.md) — runbooks, env vars, scaling, retention

## License

Proprietary. Copyright © 2026 Devin B. Royal. All Rights Reserved.
See [LICENSE](LICENSE). Licensing / OEM / acquisition inquiries:
java1kind@programmer.net · https://java1kind.xyz
<!-- Copyright © 2026 Devin B. Royal. All Rights Reserved. -->
