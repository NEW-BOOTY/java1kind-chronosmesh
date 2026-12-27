<!-- Copyright © 2026 Devin B. Royal. All Rights Reserved. -->
# ChronosMesh Architecture

## Planes

| Plane | Component | Responsibility |
|---|---|---|
| Data | Rust sidecar (`chronos-sidecar/`) | Seal executions next to the workload over UDS gRPC; own the hash chain and signing key |
| Verification | Go verifier (`verifier/`) | Validate signatures/chains, guard replay/forks, anchor Merkle batches, export proofs, emit metering |
| Metering | Billing consumer (`billing-consumer/`) | Optional Kafka/Redpanda aggregation per tenant, dry-run by default |
| Counterparty | Python SDK (`sdk/python/`) | Offline receipt + proof verification with zero trust in any server |

The host service never blocks on persistence or billing: sealing is a local
UDS call; verification, anchoring, and metering happen asynchronously.

## Canonical receipt hashing (v1)

All three implementations (Rust, Go, Python) compute identically;
`spec/test-vectors.json` pins the bytes.

```
metadata_hash = SHA-256("chronosmesh.metadata.v1\0"
                        || lp(k1) || lp(v1) || lp(k2) || lp(v2) ...)   # sorted keys
current_hash  = SHA-256("chronosmesh.receipt.v1\0"
                        || lp(tenant_id) || lp(workflow_id)
                        || lp(receipt_id) || lp(signer_key_id)
                        || u64be(sequence_num)
                        || prev_receipt_hash || input_payload_hash
                        || output_payload_hash || metadata_hash
                        || i64be(attested_at_seconds) || i32be(attested_at_nanos))
signature     = Ed25519("chronosmesh.signature.v1\0" || current_hash)
lp(x)         = u32be(len(x)) || x
```

Design notes:

- **Domain separation** (`receipt` / `signature` / `metadata` / payload
  commitments) prevents cross-protocol hash reuse.
- **Length-prefixing** removes field-boundary ambiguity that a separator
  byte (the blueprint's `|`) cannot: a tenant id containing the separator
  could otherwise shift field boundaries.
- **Identity binding**: tenant/workflow/receipt/key/sequence inside the
  hash means relabelling a receipt invalidates it — cross-tenant replay
  fails recomputation, not just policy.
- **Self-verifying receipts**: payload commitments and the metadata
  commitment ride inside the receipt, so any holder can recompute
  `current_hash` and check the signature offline.
- **Genesis**: sequence starts at 1 with an all-zero `prev_receipt_hash`.
  Sequences are strictly monotonic per tenant+workflow; gaps and forks are
  rejected by the verifier and stale-head seals are rejected by the sidecar.

## Merkle anchoring

```
leaf = SHA-256(0x00 || current_hash)
node = SHA-256(0x01 || left || right)     # odd trailing leaf duplicates
```

Batches anchor on demand (`POST /v1/batches/anchor`) up to 10,000 staged
receipts. Inclusion proofs are `{leaf_hash, merkle_root, siblings[],
directions[]}` and verify offline in any language. Anchoring emits one
metering event per tenant with idempotency key `batch_id:tenant_id`.

## Idempotency and exactly-once metering

- Seal: `tenant + idempotency_key` returns the original receipt on retry
  (bounded cache, persisted with chain state).
- Verify: duplicate `receipt_id` is rejected (`ErrDuplicateReceipt`).
- Anchor: duplicate `batch_id` is rejected; a metering publish failure
  returns the anchor with `billing_publish_error` instead of losing it,
  and idempotency keys make republish safe.
- Consume: the billing consumer deduplicates by idempotency key, so
  at-least-once broker delivery cannot double-count usage.

## State and persistence (current vs production)

| State | This build | Production target |
|---|---|---|
| Sidecar chain heads + idempotency | Atomic JSON file + fsync (`CHRONOS_STATE_PATH`) | Same, or embedded KV; one sidecar per socket |
| Signing key | Seed file/env; ephemeral only with loud warning | KMS/HSM or enclave-sealed seed |
| Verifier keys/tracker/proofs | In-memory, bounded, concurrency-safe | PostgreSQL + Redis replay window |
| Anchored batches | In-memory proof store (bounded eviction) | S3 Object Lock WORM, 3–7 yr retention |
| Metering | Optional Kafka/Redpanda, dry-run consumer | Stripe metered billing / ERP webhook |

Interfaces (`KeyRegistry`, `WorkflowTracker`, `BillingPublisher`,
`ProofStore`) are the seams where those adapters plug in without touching
verification logic.

## Scaling shape

Sidecars scale with workloads (one per host/pod). Verifiers shard by
tenant; the chain tracker is per tenant+workflow, so shards never contend
across tenants. Anchoring is O(batch) hashing with O(log n) proofs.
<!-- Copyright © 2026 Devin B. Royal. All Rights Reserved. -->
