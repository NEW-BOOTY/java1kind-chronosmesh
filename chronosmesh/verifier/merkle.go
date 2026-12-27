/* * Copyright © 2026 Devin B. Royal. * All Rights Reserved. */
// Package verifier is the ChronosMesh verification and anchoring engine:
// it validates Ed25519-signed, hash-chained execution receipts, guards
// against replay and chain forks, and anchors batches into a
// domain-separated SHA-256 Merkle tree with inclusion proofs.
//
// Canonical hashing (must match the Rust sidecar and the Python SDK byte
// for byte; see docs/ARCHITECTURE.md and spec/test-vectors.json):
//
//	current_hash = SHA-256(
//	    "chronosmesh.receipt.v1\x00"
//	    || lp(tenant_id) || lp(workflow_id) || lp(receipt_id) || lp(signer_key_id)
//	    || u64be(sequence_num)
//	    || prev_receipt_hash || input_payload_hash || output_payload_hash
//	    || metadata_hash || i64be(attested_at_seconds) || i32be(attested_at_nanos))
//
// where lp(x) is u32be(len(x)) || x. Every identity field is bound into the
// hash, so a receipt cannot be replayed under another tenant, workflow,
// receipt id, or signer key. The Ed25519 signature covers
// "chronosmesh.signature.v1\x00" || current_hash.
package verifier

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	receiptDomain   = "chronosmesh.receipt.v1\x00"
	signatureDomain = "chronosmesh.signature.v1\x00"
	metadataDomain  = "chronosmesh.metadata.v1\x00"

	// MaxIDLength bounds tenant/workflow/receipt/key identifiers.
	MaxIDLength = 128
	// MaxMetadataEntries bounds receipt metadata.
	MaxMetadataEntries = 32
	// MaxMetadataValueLength bounds one metadata key or value.
	MaxMetadataValueLength = 256
)

// Sentinel errors; callers should match with errors.Is.
var (
	ErrInvalidReceipt   = errors.New("invalid receipt")
	ErrUnknownSigner    = errors.New("unknown signer key")
	ErrBadSignature     = errors.New("bad ed25519 signature")
	ErrHashMismatch     = errors.New("current_hash does not recompute")
	ErrDuplicateReceipt = errors.New("duplicate receipt_id (replay)")
	ErrChainFork        = errors.New("hash chain fork or sequence gap")
	ErrEmptyBatch       = errors.New("no staged receipts to anchor")
	ErrBatchTooLarge    = errors.New("staged batch exceeds configured maximum")
)

// Receipt is one sealed execution. Hash fields are raw 32-byte values.
type Receipt struct {
	ReceiptID         string
	TenantID          string
	WorkflowID        string
	SequenceNum       uint64
	PrevReceiptHash   []byte
	CurrentHash       []byte
	AttestedAtUnixSec int64
	AttestedAtNanos   int32
	SignerKeyID       string
	Ed25519Signature  []byte
	InputPayloadHash  []byte
	OutputPayloadHash []byte
	MetadataHash      []byte
	IdempotencyKey    string
}

// InclusionProof proves one leaf is in a batch Merkle tree.
type InclusionProof struct {
	LeafHash   []byte
	Root       []byte
	Siblings   [][]byte
	Directions []bool // true = sibling is on the right, false = on the left
}

// BatchAnchor is the signed-off result of anchoring one batch.
type BatchAnchor struct {
	BatchID      string
	MerkleRoot   []byte
	LeafCount    int
	AnchoredAt   time.Time
	TenantCounts map[string]uint64 // verified receipts per tenant (metering)
}

// KeyRegistry resolves a tenant's sidecar public key by key id, so keys can
// rotate without invalidating receipts sealed under older key ids.
type KeyRegistry interface {
	PublicKey(tenantID, signerKeyID string) (ed25519.PublicKey, bool)
}

// WorkflowTracker enforces per tenant+workflow sequence and chain rules.
type WorkflowTracker interface {
	CheckAndAdvance(tenantID, workflowID string, seq uint64, prevHash, currentHash []byte) error
}

// --- canonical hashing -------------------------------------------------------

func writeLP(h interface{ Write([]byte) (int, error) }, s string) {
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(s)))
	_, _ = h.Write(n[:])
	_, _ = h.Write([]byte(s))
}

// MetadataHash commits to receipt metadata deterministically (sorted keys,
// length-prefixed), independent of map iteration order.
func MetadataHash(metadata map[string]string) []byte {
	h := sha256.New()
	_, _ = h.Write([]byte(metadataDomain))
	keys := make([]string, 0, len(metadata))
	for k := range metadata {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		writeLP(h, k)
		writeLP(h, metadata[k])
	}
	return h.Sum(nil)
}

// ComputeReceiptHash is the canonical current_hash. Exported so SDKs,
// auditors, and tests recompute exactly what the sidecar sealed.
func ComputeReceiptHash(r Receipt) []byte {
	h := sha256.New()
	_, _ = h.Write([]byte(receiptDomain))
	writeLP(h, r.TenantID)
	writeLP(h, r.WorkflowID)
	writeLP(h, r.ReceiptID)
	writeLP(h, r.SignerKeyID)
	var u64 [8]byte
	binary.BigEndian.PutUint64(u64[:], r.SequenceNum)
	_, _ = h.Write(u64[:])
	_, _ = h.Write(r.PrevReceiptHash)
	_, _ = h.Write(r.InputPayloadHash)
	_, _ = h.Write(r.OutputPayloadHash)
	_, _ = h.Write(r.MetadataHash)
	var i64 [8]byte
	binary.BigEndian.PutUint64(i64[:], uint64(r.AttestedAtUnixSec))
	_, _ = h.Write(i64[:])
	var i32 [4]byte
	binary.BigEndian.PutUint32(i32[:], uint32(r.AttestedAtNanos))
	_, _ = h.Write(i32[:])
	return h.Sum(nil)
}

// SignatureMessage is the exact byte string the Ed25519 signature covers.
func SignatureMessage(currentHash []byte) []byte {
	msg := make([]byte, 0, len(signatureDomain)+len(currentHash))
	msg = append(msg, signatureDomain...)
	msg = append(msg, currentHash...)
	return msg
}

// recomputeHash keeps the blueprint's helper name for tests and callers that
// only have the hash-chain fields; new code should use ComputeReceiptHash.
func recomputeHash(r Receipt) []byte { return ComputeReceiptHash(r) }

// ValidateReceiptShape checks field presence and sizes before any crypto.
func ValidateReceiptShape(r Receipt) error {
	for name, v := range map[string]string{
		"receipt_id": r.ReceiptID, "tenant_id": r.TenantID,
		"workflow_id": r.WorkflowID, "signer_key_id": r.SignerKeyID,
	} {
		if strings.TrimSpace(v) == "" || len(v) > MaxIDLength {
			return fmt.Errorf("%w: %s must be 1..%d chars", ErrInvalidReceipt, name, MaxIDLength)
		}
	}
	if r.SequenceNum == 0 {
		return fmt.Errorf("%w: sequence_num must start at 1", ErrInvalidReceipt)
	}
	for name, b := range map[string][]byte{
		"prev_receipt_hash": r.PrevReceiptHash, "current_hash": r.CurrentHash,
		"input_payload_hash": r.InputPayloadHash, "output_payload_hash": r.OutputPayloadHash,
		"metadata_hash": r.MetadataHash,
	} {
		if len(b) != sha256.Size {
			return fmt.Errorf("%w: %s must be %d bytes, got %d", ErrInvalidReceipt, name, sha256.Size, len(b))
		}
	}
	if len(r.Ed25519Signature) != ed25519.SignatureSize {
		return fmt.Errorf("%w: ed25519_signature must be %d bytes", ErrInvalidReceipt, ed25519.SignatureSize)
	}
	if r.AttestedAtNanos < 0 || r.AttestedAtNanos > 999_999_999 {
		return fmt.Errorf("%w: attested_at nanos out of range", ErrInvalidReceipt)
	}
	if r.SequenceNum == 1 && !bytes.Equal(r.PrevReceiptHash, make([]byte, sha256.Size)) {
		return fmt.Errorf("%w: genesis receipt prev_receipt_hash must be all zero", ErrInvalidReceipt)
	}
	return nil
}

// --- in-memory registries (swap for Redis/PostgreSQL in production) ---------

// MemoryKeyRegistry is a concurrency-safe KeyRegistry.
type MemoryKeyRegistry struct {
	mu   sync.RWMutex
	keys map[string]ed25519.PublicKey
}

func NewMemoryKeyRegistry() *MemoryKeyRegistry {
	return &MemoryKeyRegistry{keys: make(map[string]ed25519.PublicKey)}
}

func (r *MemoryKeyRegistry) Register(tenantID, signerKeyID string, pub ed25519.PublicKey) error {
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: public key must be %d bytes", ErrInvalidReceipt, ed25519.PublicKeySize)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.keys[tenantID+"\x00"+signerKeyID] = append(ed25519.PublicKey(nil), pub...)
	return nil
}

// RegisterHex registers a hex-encoded public key (the sidecar logs its key
// in this form; see CHRONOS_PUBLIC_KEYS_JSON in cmd/verifier).
func (r *MemoryKeyRegistry) RegisterHex(tenantID, signerKeyID, pubHex string) error {
	pub, err := hex.DecodeString(strings.TrimSpace(pubHex))
	if err != nil {
		return fmt.Errorf("decode public key hex: %w", err)
	}
	return r.Register(tenantID, signerKeyID, ed25519.PublicKey(pub))
}

func (r *MemoryKeyRegistry) PublicKey(tenantID, signerKeyID string) (ed25519.PublicKey, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	pub, ok := r.keys[tenantID+"\x00"+signerKeyID]
	return pub, ok
}

// MemoryWorkflowTracker enforces strictly monotonic sequences and an
// unbroken hash chain per tenant+workflow. By default a workflow must be
// observed from genesis (sequence 1); AllowMidStreamJoin relaxes that for
// onboarding a workflow whose early receipts were anchored elsewhere — the
// chain is still enforced from the first observed receipt onward.
type MemoryWorkflowTracker struct {
	mu                 sync.Mutex
	AllowMidStreamJoin bool
	state              map[string]workflowHead
}

type workflowHead struct {
	seq      uint64
	lastHash []byte
}

func NewMemoryWorkflowTracker() *MemoryWorkflowTracker {
	return &MemoryWorkflowTracker{state: make(map[string]workflowHead)}
}

func (t *MemoryWorkflowTracker) CheckAndAdvance(tenantID, workflowID string, seq uint64, prevHash, currentHash []byte) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	key := tenantID + "\x00" + workflowID
	head, seen := t.state[key]
	if !seen {
		if seq != 1 && !t.AllowMidStreamJoin {
			return fmt.Errorf("%w: first observed sequence for %s/%s is %d, want 1 (or enable mid-stream join)", ErrChainFork, tenantID, workflowID, seq)
		}
	} else {
		if seq != head.seq+1 {
			return fmt.Errorf("%w: sequence %d, want %d", ErrChainFork, seq, head.seq+1)
		}
		if !bytes.Equal(prevHash, head.lastHash) {
			return fmt.Errorf("%w: prev_receipt_hash does not match chain head", ErrChainFork)
		}
	}
	t.state[key] = workflowHead{seq: seq, lastHash: append([]byte(nil), currentHash...)}
	return nil
}

// --- Merkle tree --------------------------------------------------------------

func domainLeafHash(currentHash []byte) []byte {
	h := sha256.New()
	_, _ = h.Write([]byte{0x00})
	_, _ = h.Write(currentHash)
	return h.Sum(nil)
}

func domainNodeHash(left, right []byte) []byte {
	h := sha256.New()
	_, _ = h.Write([]byte{0x01})
	_, _ = h.Write(left)
	_, _ = h.Write(right)
	return h.Sum(nil)
}

// merkleRoot folds leaves pairwise, duplicating an odd trailing leaf.
func merkleRoot(leaves [][]byte) []byte {
	if len(leaves) == 0 {
		return nil
	}
	level := leaves
	for len(level) > 1 {
		next := make([][]byte, 0, (len(level)+1)/2)
		for i := 0; i < len(level); i += 2 {
			right := level[i]
			if i+1 < len(level) {
				right = level[i+1]
			}
			next = append(next, domainNodeHash(level[i], right))
		}
		level = next
	}
	return level[0]
}

// GenerateProof builds an inclusion proof for leaves[index].
func GenerateProof(leaves [][]byte, index int) (InclusionProof, error) {
	if index < 0 || index >= len(leaves) {
		return InclusionProof{}, fmt.Errorf("%w: leaf index %d out of range", ErrInvalidReceipt, index)
	}
	proof := InclusionProof{LeafHash: append([]byte(nil), leaves[index]...)}
	level := leaves
	idx := index
	for len(level) > 1 {
		var sibling []byte
		siblingOnRight := idx%2 == 0
		switch {
		case siblingOnRight && idx+1 < len(level):
			sibling = level[idx+1]
		case siblingOnRight: // odd trailing leaf duplicates itself
			sibling = level[idx]
		default:
			sibling = level[idx-1]
		}
		proof.Siblings = append(proof.Siblings, append([]byte(nil), sibling...))
		proof.Directions = append(proof.Directions, siblingOnRight)
		next := make([][]byte, 0, (len(level)+1)/2)
		for i := 0; i < len(level); i += 2 {
			right := level[i]
			if i+1 < len(level) {
				right = level[i+1]
			}
			next = append(next, domainNodeHash(level[i], right))
		}
		level = next
		idx /= 2
	}
	proof.Root = append([]byte(nil), level[0]...)
	return proof, nil
}

// VerifyProof checks an inclusion proof against its claimed root. It needs
// no keys and no server: any counterparty can run it offline.
func VerifyProof(p InclusionProof) bool {
	if len(p.LeafHash) != sha256.Size || len(p.Root) != sha256.Size ||
		len(p.Siblings) != len(p.Directions) {
		return false
	}
	cur := p.LeafHash
	for i, sibling := range p.Siblings {
		if len(sibling) != sha256.Size {
			return false
		}
		if p.Directions[i] {
			cur = domainNodeHash(cur, sibling)
		} else {
			cur = domainNodeHash(sibling, cur)
		}
	}
	return bytes.Equal(cur, p.Root)
}

// --- verifier -----------------------------------------------------------------

// MerkleVerifier validates receipts and stages them for batch anchoring.
// Safe for concurrent use.
type MerkleVerifier struct {
	keys    KeyRegistry
	tracker WorkflowTracker

	// MaxStaged bounds one batch (backpressure); 0 means the default.
	MaxStaged int
	// Now is injectable for deterministic tests.
	Now func() time.Time

	mu           sync.Mutex
	pending      [][]byte // leaf hashes, in staging order
	pendingIDs   []string
	pendingCount map[string]uint64
	index        map[string]int // receiptID -> leaf index in current batch
	seen         map[string]struct{}
}

const DefaultMaxStaged = 10_000

func NewMerkleVerifier(keys KeyRegistry, tracker WorkflowTracker) *MerkleVerifier {
	return &MerkleVerifier{
		keys:         keys,
		tracker:      tracker,
		Now:          time.Now,
		pendingCount: make(map[string]uint64),
		index:        make(map[string]int),
		seen:         make(map[string]struct{}),
	}
}

// VerifyReceipt checks shape, hash recomputation, and signature only — no
// chain state, no staging. This is the counterparty/offline check.
func (v *MerkleVerifier) VerifyReceipt(r Receipt) error {
	if err := ValidateReceiptShape(r); err != nil {
		return err
	}
	if !bytes.Equal(ComputeReceiptHash(r), r.CurrentHash) {
		return ErrHashMismatch
	}
	pub, ok := v.keys.PublicKey(r.TenantID, r.SignerKeyID)
	if !ok {
		return fmt.Errorf("%w: tenant=%s key=%s", ErrUnknownSigner, r.TenantID, r.SignerKeyID)
	}
	if !ed25519.Verify(pub, SignatureMessage(r.CurrentHash), r.Ed25519Signature) {
		return ErrBadSignature
	}
	return nil
}

// VerifyAndStage validates a receipt (shape, recomputation, signature,
// replay, chain order) and stages its leaf for the next AnchorBatch.
// A rejected receipt advances no state.
func (v *MerkleVerifier) VerifyAndStage(r Receipt) error {
	if err := v.VerifyReceipt(r); err != nil {
		return err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	max := v.MaxStaged
	if max <= 0 {
		max = DefaultMaxStaged
	}
	if len(v.pending) >= max {
		return ErrBatchTooLarge
	}
	if _, dup := v.seen[r.ReceiptID]; dup {
		return fmt.Errorf("%w: %s", ErrDuplicateReceipt, r.ReceiptID)
	}
	if v.tracker != nil {
		if err := v.tracker.CheckAndAdvance(r.TenantID, r.WorkflowID, r.SequenceNum, r.PrevReceiptHash, r.CurrentHash); err != nil {
			return err
		}
	}
	v.seen[r.ReceiptID] = struct{}{}
	v.index[r.ReceiptID] = len(v.pending)
	v.pending = append(v.pending, domainLeafHash(r.CurrentHash))
	v.pendingIDs = append(v.pendingIDs, r.ReceiptID)
	v.pendingCount[r.TenantID]++
	return nil
}

// StagedCount reports how many receipts wait for anchoring.
func (v *MerkleVerifier) StagedCount() int {
	v.mu.Lock()
	defer v.mu.Unlock()
	return len(v.pending)
}

// AnchorBatch seals every staged receipt into one Merkle batch and clears
// the staging area. It returns the anchor plus the leaves and receipt ids
// (in leaf order) so the caller can persist them in a ProofStore.
func (v *MerkleVerifier) AnchorBatch(batchID string) (BatchAnchor, [][]byte, []string, error) {
	if strings.TrimSpace(batchID) == "" || len(batchID) > MaxIDLength {
		return BatchAnchor{}, nil, nil, fmt.Errorf("%w: batch_id must be 1..%d chars", ErrInvalidReceipt, MaxIDLength)
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if len(v.pending) == 0 {
		return BatchAnchor{}, nil, nil, ErrEmptyBatch
	}
	leaves := v.pending
	ids := v.pendingIDs
	counts := v.pendingCount
	anchor := BatchAnchor{
		BatchID:      batchID,
		MerkleRoot:   merkleRoot(leaves),
		LeafCount:    len(leaves),
		AnchoredAt:   v.Now().UTC(),
		TenantCounts: counts,
	}
	v.pending = nil
	v.pendingIDs = nil
	v.pendingCount = make(map[string]uint64)
	v.index = make(map[string]int)
	return anchor, leaves, ids, nil
}
/* * Copyright © 2026 Devin B. Royal. * All Rights Reserved. */
