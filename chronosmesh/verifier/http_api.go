/* * Copyright © 2026 Devin B. Royal. * All Rights Reserved. */
package verifier

import (
	"context"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

// ReceiptJSON is the HTTP wire form of a Receipt (hashes/signature in hex).
type ReceiptJSON struct {
	ReceiptID         string `json:"receipt_id"`
	TenantID          string `json:"tenant_id"`
	WorkflowID        string `json:"workflow_id"`
	SequenceNum       uint64 `json:"sequence_num"`
	PrevReceiptHash   string `json:"prev_receipt_hash"`
	CurrentHash       string `json:"current_hash"`
	AttestedAtUnixSec int64  `json:"attested_at_unix_sec"`
	AttestedAtNanos   int32  `json:"attested_at_nanos"`
	SignerKeyID       string `json:"signer_key_id"`
	Ed25519Signature  string `json:"ed25519_signature"`
	InputPayloadHash  string `json:"input_payload_hash"`
	OutputPayloadHash string `json:"output_payload_hash"`
	MetadataHash      string `json:"metadata_hash"`
	IdempotencyKey    string `json:"idempotency_key,omitempty"`
}

func (j ReceiptJSON) ToReceipt() (Receipt, error) {
	decode := func(name, s string) ([]byte, error) {
		b, err := hex.DecodeString(strings.TrimSpace(s))
		if err != nil {
			return nil, fmt.Errorf("%w: %s is not hex", ErrInvalidReceipt, name)
		}
		return b, nil
	}
	var err error
	r := Receipt{
		ReceiptID: j.ReceiptID, TenantID: j.TenantID, WorkflowID: j.WorkflowID,
		SequenceNum: j.SequenceNum, AttestedAtUnixSec: j.AttestedAtUnixSec,
		AttestedAtNanos: j.AttestedAtNanos, SignerKeyID: j.SignerKeyID,
		IdempotencyKey: j.IdempotencyKey,
	}
	if r.PrevReceiptHash, err = decode("prev_receipt_hash", j.PrevReceiptHash); err != nil {
		return r, err
	}
	if r.CurrentHash, err = decode("current_hash", j.CurrentHash); err != nil {
		return r, err
	}
	if r.Ed25519Signature, err = decode("ed25519_signature", j.Ed25519Signature); err != nil {
		return r, err
	}
	if r.InputPayloadHash, err = decode("input_payload_hash", j.InputPayloadHash); err != nil {
		return r, err
	}
	if r.OutputPayloadHash, err = decode("output_payload_hash", j.OutputPayloadHash); err != nil {
		return r, err
	}
	if r.MetadataHash, err = decode("metadata_hash", j.MetadataHash); err != nil {
		return r, err
	}
	return r, nil
}

// ReceiptToJSON converts a Receipt to its wire form.
func ReceiptToJSON(r Receipt) ReceiptJSON {
	return ReceiptJSON{
		ReceiptID: r.ReceiptID, TenantID: r.TenantID, WorkflowID: r.WorkflowID,
		SequenceNum: r.SequenceNum, PrevReceiptHash: hex.EncodeToString(r.PrevReceiptHash),
		CurrentHash: hex.EncodeToString(r.CurrentHash), AttestedAtUnixSec: r.AttestedAtUnixSec,
		AttestedAtNanos: r.AttestedAtNanos, SignerKeyID: r.SignerKeyID,
		Ed25519Signature:  hex.EncodeToString(r.Ed25519Signature),
		InputPayloadHash:  hex.EncodeToString(r.InputPayloadHash),
		OutputPayloadHash: hex.EncodeToString(r.OutputPayloadHash),
		MetadataHash:      hex.EncodeToString(r.MetadataHash),
		IdempotencyKey:    r.IdempotencyKey,
	}
}

// --- proof store ---------------------------------------------------------------

type storedBatch struct {
	Anchor BatchAnchor
	Leaves [][]byte
	Index  map[string]int
}

// ProofStore retains anchored batches so inclusion proofs can be exported
// later. In-memory by default; swap for PostgreSQL + S3 Object Lock (WORM)
// for compliance retention. Bounded: oldest batches evict past MaxBatches.
type ProofStore struct {
	mu         sync.RWMutex
	batches    map[string]storedBatch
	order      []string
	MaxBatches int // 0 = default
}

const DefaultMaxBatches = 10_000

func NewProofStore() *ProofStore {
	return &ProofStore{batches: make(map[string]storedBatch)}
}

var ErrDuplicateBatch = errors.New("batch_id already anchored")

func (s *ProofStore) Save(anchor BatchAnchor, leaves [][]byte, receiptIDs []string) error {
	if len(leaves) != len(receiptIDs) {
		return errors.New("leaves and receiptIDs length mismatch")
	}
	idx := make(map[string]int, len(receiptIDs))
	for i, id := range receiptIDs {
		if _, dup := idx[id]; dup {
			return fmt.Errorf("%w: %s", ErrDuplicateReceipt, id)
		}
		idx[id] = i
	}
	copied := make([][]byte, len(leaves))
	for i := range leaves {
		copied[i] = append([]byte(nil), leaves[i]...)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.batches[anchor.BatchID]; exists {
		return fmt.Errorf("%w: %s", ErrDuplicateBatch, anchor.BatchID)
	}
	s.batches[anchor.BatchID] = storedBatch{Anchor: anchor, Leaves: copied, Index: idx}
	s.order = append(s.order, anchor.BatchID)
	max := s.MaxBatches
	if max <= 0 {
		max = DefaultMaxBatches
	}
	for len(s.order) > max {
		delete(s.batches, s.order[0])
		s.order = s.order[1:]
	}
	return nil
}

func (s *ProofStore) Get(batchID string) (storedBatch, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	b, ok := s.batches[batchID]
	return b, ok
}

// ProofFor returns the inclusion proof for one receipt in one batch.
func (s *ProofStore) ProofFor(batchID, receiptID string) (InclusionProof, BatchAnchor, bool) {
	b, ok := s.Get(batchID)
	if !ok {
		return InclusionProof{}, BatchAnchor{}, false
	}
	i, ok := b.Index[receiptID]
	if !ok {
		return InclusionProof{}, BatchAnchor{}, false
	}
	proof, err := GenerateProof(b.Leaves, i)
	if err != nil {
		return InclusionProof{}, BatchAnchor{}, false
	}
	return proof, b.Anchor, true
}

func (s *ProofStore) LatestAnchor() (BatchAnchor, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.order) == 0 {
		return BatchAnchor{}, false
	}
	return s.batches[s.order[len(s.order)-1]].Anchor, true
}

func (s *ProofStore) BatchCount() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.batches)
}

// --- HTTP API ------------------------------------------------------------------

// API exposes the verifier over HTTP:
//
//	GET  /healthz                              liveness (unauthenticated)
//	GET  /readyz                               readiness + staged/batch counts
//	POST /v1/receipts                          verify + stage one receipt
//	POST /v1/receipts/verify                   verify only (counterparty check)
//	POST /v1/batches/anchor  {batch_id}        anchor staged receipts, publish metering
//	GET  /v1/proofs/{batch_id}/{receipt_id}    export an inclusion proof
//
// When AuthToken is set, every /v1/* route requires
// "Authorization: Bearer <token>" (constant-time compared).
type API struct {
	verifier  *MerkleVerifier
	store     *ProofStore
	publisher BillingPublisher
	authToken string

	mu        sync.Mutex
	stagedIDs []string
}

type APIOption func(*API)

func WithPublisher(p BillingPublisher) APIOption {
	return func(a *API) {
		if p != nil {
			a.publisher = p
		}
	}
}

func WithAuthToken(token string) APIOption {
	return func(a *API) { a.authToken = token }
}

func NewAPI(v *MerkleVerifier, store *ProofStore, opts ...APIOption) *API {
	a := &API{verifier: v, store: store, publisher: NoopPublisher{}}
	for _, opt := range opts {
		opt(a)
	}
	return a
}

// RecordStagedID notes a receipt staged through this API (operational
// bookkeeping; the verifier remains the authority on batch contents).
func (a *API) RecordStagedID(receiptID string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.stagedIDs = append(a.stagedIDs, receiptID)
}

func (a *API) Routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", a.healthz)
	mux.HandleFunc("GET /readyz", a.readyz)
	mux.Handle("POST /v1/receipts", a.auth(http.HandlerFunc(a.stageReceipt)))
	mux.Handle("POST /v1/receipts/verify", a.auth(http.HandlerFunc(a.verifyReceipt)))
	mux.Handle("POST /v1/batches/anchor", a.auth(http.HandlerFunc(a.anchorBatch)))
	mux.Handle("GET /v1/proofs/{batch_id}/{receipt_id}", a.auth(http.HandlerFunc(a.getProof)))
	return securityHeaders(mux)
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

func (a *API) auth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if a.authToken != "" {
			got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			if subtle.ConstantTimeCompare([]byte(got), []byte(a.authToken)) != 1 {
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// decodeJSON reads one strict, size-bounded JSON object.
func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body: " + err.Error()})
		return false
	}
	return true
}

func statusFor(err error) int {
	switch {
	case errors.Is(err, ErrDuplicateReceipt), errors.Is(err, ErrDuplicateBatch), errors.Is(err, ErrChainFork):
		return http.StatusConflict
	case errors.Is(err, ErrEmptyBatch):
		return http.StatusUnprocessableEntity
	case errors.Is(err, ErrBatchTooLarge):
		return http.StatusTooManyRequests
	default:
		return http.StatusBadRequest
	}
}

func (a *API) healthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "service": "chronosmesh-verifier"})
}

func (a *API) readyz(w http.ResponseWriter, _ *http.Request) {
	resp := map[string]any{
		"status": "ready", "staged": a.verifier.StagedCount(), "batches": a.store.BatchCount(),
	}
	if latest, ok := a.store.LatestAnchor(); ok {
		resp["latest_batch_id"] = latest.BatchID
		resp["latest_merkle_root"] = hex.EncodeToString(latest.MerkleRoot)
	}
	writeJSON(w, http.StatusOK, resp)
}

func (a *API) stageReceipt(w http.ResponseWriter, r *http.Request) {
	var body ReceiptJSON
	if !decodeJSON(w, r, &body) {
		return
	}
	receipt, err := body.ToReceipt()
	if err != nil {
		writeJSON(w, statusFor(err), map[string]string{"error": err.Error()})
		return
	}
	if err := a.verifier.VerifyAndStage(receipt); err != nil {
		writeJSON(w, statusFor(err), map[string]string{"error": err.Error()})
		return
	}
	a.RecordStagedID(receipt.ReceiptID)
	writeJSON(w, http.StatusAccepted, map[string]any{
		"staged": true, "receipt_id": receipt.ReceiptID, "staged_count": a.verifier.StagedCount(),
	})
}

func (a *API) verifyReceipt(w http.ResponseWriter, r *http.Request) {
	var body ReceiptJSON
	if !decodeJSON(w, r, &body) {
		return
	}
	receipt, err := body.ToReceipt()
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"is_valid": false, "failure_reason": err.Error()})
		return
	}
	if err := a.verifier.VerifyReceipt(receipt); err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"is_valid": false, "failure_reason": err.Error(), "receipt_id": receipt.ReceiptID,
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"is_valid": true, "receipt_id": receipt.ReceiptID, "sequence_num": receipt.SequenceNum,
	})
}

type anchorRequest struct {
	BatchID string `json:"batch_id"`
}

func (a *API) anchorBatch(w http.ResponseWriter, r *http.Request) {
	var body anchorRequest
	if !decodeJSON(w, r, &body) {
		return
	}
	if _, exists := a.store.Get(body.BatchID); exists {
		writeJSON(w, http.StatusConflict, map[string]string{"error": ErrDuplicateBatch.Error() + ": " + body.BatchID})
		return
	}
	anchor, leaves, ids, err := a.verifier.AnchorBatch(body.BatchID)
	if err != nil {
		writeJSON(w, statusFor(err), map[string]string{"error": err.Error()})
		return
	}
	if err := a.store.Save(anchor, leaves, ids); err != nil {
		writeJSON(w, statusFor(err), map[string]string{"error": err.Error()})
		return
	}
	a.mu.Lock()
	a.stagedIDs = nil
	a.mu.Unlock()

	resp := map[string]any{
		"batch_id":      anchor.BatchID,
		"merkle_root":   hex.EncodeToString(anchor.MerkleRoot),
		"leaf_count":    anchor.LeafCount,
		"anchored_at":   anchor.AnchoredAt.Format(time.RFC3339Nano),
		"tenant_counts": anchor.TenantCounts,
		"receipt_ids":   ids,
	}
	// Metering publish failure must not lose the anchor: report it, and the
	// idempotency keys make a later republish safe.
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	if err := a.publisher.Publish(ctx, BillingEventsForAnchor(anchor)); err != nil {
		resp["billing_publish_error"] = err.Error()
		writeJSON(w, http.StatusBadGateway, resp)
		return
	}
	writeJSON(w, http.StatusCreated, resp)
}

func (a *API) getProof(w http.ResponseWriter, r *http.Request) {
	batchID := r.PathValue("batch_id")
	receiptID := r.PathValue("receipt_id")
	proof, anchor, ok := a.store.ProofFor(batchID, receiptID)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "receipt not found in batch"})
		return
	}
	siblings := make([]string, len(proof.Siblings))
	for i, s := range proof.Siblings {
		siblings[i] = hex.EncodeToString(s)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"batch_id":       anchor.BatchID,
		"receipt_id":     receiptID,
		"leaf_hash":      hex.EncodeToString(proof.LeafHash),
		"merkle_root":    hex.EncodeToString(proof.Root),
		"siblings":       siblings,
		"directions":     proof.Directions, // true = sibling on the right
		"leaf_count":     anchor.LeafCount,
		"anchored_at":    anchor.AnchoredAt.Format(time.RFC3339Nano),
		"proof_verified": VerifyProof(proof),
	})
}
/* * Copyright © 2026 Devin B. Royal. * All Rights Reserved. */
