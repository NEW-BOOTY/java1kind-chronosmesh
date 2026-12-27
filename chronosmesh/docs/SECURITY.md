<!-- Copyright © 2026 Devin B. Royal. All Rights Reserved. -->
# ChronosMesh Security

## What ChronosMesh proves — and what it does not

A verified receipt proves: *this sidecar key sealed this input/output
commitment pair, at this sequence position in this workflow chain, at the
attested time.* A Merkle proof additionally proves the receipt was in a
specific anchored batch. It does **not** prove the underlying computation
was correct, that the payload behind a commitment is truthful, or that the
sidecar host was uncompromised. Payload confidentiality comes from salted
commitments: keep salts inside the customer perimeter and reveal
payload+salt only to parties entitled to audit.

This is tamper-evidence, not "zero-knowledge proof" in the cryptographic
sense and not a compliance certification. SOC 2 / HIPAA / financial-audit
value comes from the evidence trail ChronosMesh produces, evaluated by
your auditors — never claim otherwise to a customer or regulator.

## Threat model highlights

| Threat | Mitigation in this build |
|---|---|
| Receipt tampering | Hash recomputation + Ed25519 signature; any field change fails |
| Cross-tenant / relabel replay | Tenant/workflow/receipt/key bound into the hash |
| Exact replay | Verifier receipt-id dedupe; seal idempotency keys |
| Chain fork / reordering / gaps | Strict sequence + prev-hash enforcement; sidecar stale-head rejection |
| Restart fork | Persisted chain heads (atomic + fsync); corrupt state refuses startup |
| Double billing | Billing idempotency keys + consumer dedupe; dry-run default |
| Payload disclosure | Salted SHA-256 commitments only; metadata is non-sensitive tags, committed by hash |
| API abuse | Bearer token (constant-time), 1 MiB bounded strict JSON, timeouts, localhost bind, non-root read-only containers |
| Key compromise | Key-id rotation: register the new key, old receipts still verify under the old id |

## Key management

- Generate the seed with a CSPRNG; store it in a secret manager and mount
  it as `CHRONOS_SIGNING_KEY_SEED_FILE` (preferred) — never commit it,
  never bake it into an image.
- Ephemeral mode (no seed configured) exists for local evaluation only and
  logs a warning: receipts will not verify after restart.
- Production target: KMS/HSM signing or an enclave-sealed seed, with the
  sidecar holding only a signing oracle handle.
- Register public keys in the verifier as
  `{"tenant:key-id": "<hex>"}` via `CHRONOS_PUBLIC_KEYS_FILE`. Rotate by
  adding the new key id, switching the sidecar, and retiring the old id
  only after its retention window closes.
- The Python SDK's pure-Python Ed25519 is correct (RFC 8032 vectors) but
  not constant-time: use it for verification and evaluation, not
  production signing.

## Honest limits (TECHNICAL_BETA)

- No independent security review or penetration test yet.
- Verifier state (keys, tracker, proofs) is in-memory: a verifier restart
  loses staged receipts and proof history until PostgreSQL/S3-WORM
  adapters land. Anchored roots already exported remain verifiable offline.
- UDS trust boundary: any local process that can write the socket
  (`0660`, group `chronos`) can seal receipts. Run one sidecar per trust
  domain; `CHRONOS_TCP_ADDR` plaintext mode is development-only.
- Timestamps are sidecar wall-clock. For non-repudiable time, anchor roots
  to an external timestamping service or transparency log.
- One sidecar per socket path: a second process unlinking the socket can
  hijack local sealing. Supervise it like any signing service.
<!-- Copyright © 2026 Devin B. Royal. All Rights Reserved. -->
