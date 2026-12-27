/* * Copyright © 2026 Devin B. Royal. * All Rights Reserved. */
package verifier

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

// seal builds a correctly signed receipt the way the sidecar does.
func seal(t *testing.T, priv ed25519.PrivateKey, tenant, workflow, keyID string, seq uint64, prevHash []byte) Receipt {
	t.Helper()
	inHash := sha256.Sum256([]byte(fmt.Sprintf("input-%s-%d", workflow, seq)))
	outHash := sha256.Sum256([]byte(fmt.Sprintf("output-%s-%d", workflow, seq)))
	r := Receipt{
		ReceiptID:         fmt.Sprintf("0190-test-%04d", seq),
		TenantID:          tenant,
		WorkflowID:        workflow,
		SequenceNum:       seq,
		PrevReceiptHash:   append([]byte(nil), prevHash...),
		AttestedAtUnixSec: 1766544000 + int64(seq),
		AttestedAtNanos:   int32(1000 * seq),
		SignerKeyID:       keyID,
		InputPayloadHash:  inHash[:],
		OutputPayloadHash: outHash[:],
		MetadataHash:      MetadataHash(map[string]string{"tool_name": "demo"}),
	}
	r.CurrentHash = ComputeReceiptHash(r)
	r.Ed25519Signature = ed25519.Sign(priv, SignatureMessage(r.CurrentHash))
	return r
}

func TestVerifyAndStageAnchorAndHTTPProofExport(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	const (
		tenantID   = "tenant-acme"
		workflowID = "wf-agent-01"
		keyID      = "sidecar-ed25519-v1"
		batchID    = "batch-001"
	)
	keys := NewMemoryKeyRegistry()
	if err := keys.Register(tenantID, keyID, pub); err != nil {
		t.Fatal(err)
	}
	mv := NewMerkleVerifier(keys, NewMemoryWorkflowTracker())
	store := NewProofStore()
	api := NewAPI(mv, store)
	handler := api.Routes()

	prevHash := make([]byte, sha256.Size)
	receipts := make([]Receipt, 0, 3)
	for i := 1; i <= 3; i++ {
		r := seal(t, priv, tenantID, workflowID, keyID, uint64(i), prevHash)
		if err := mv.VerifyAndStage(r); err != nil {
			t.Fatalf("VerifyAndStage seq %d: %v", i, err)
		}
		api.RecordStagedID(r.ReceiptID)
		receipts = append(receipts, r)
		prevHash = r.CurrentHash
	}

	// Health.
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("healthz = %d", rec.Code)
	}

	// Anchor over HTTP.
	body, _ := json.Marshal(map[string]string{"batch_id": batchID})
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/batches/anchor", bytes.NewReader(body)))
	if rec.Code != http.StatusCreated {
		t.Fatalf("anchor = %d body=%s", rec.Code, rec.Body.String())
	}
	var anchorResp struct {
		BatchID      string            `json:"batch_id"`
		MerkleRoot   string            `json:"merkle_root"`
		LeafCount    int               `json:"leaf_count"`
		TenantCounts map[string]uint64 `json:"tenant_counts"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &anchorResp); err != nil {
		t.Fatal(err)
	}
	if anchorResp.LeafCount != 3 || anchorResp.TenantCounts[tenantID] != 3 || len(anchorResp.MerkleRoot) != 64 {
		t.Fatalf("bad anchor response: %+v", anchorResp)
	}

	// Export and independently verify a proof for every receipt.
	for _, r := range receipts {
		rec = httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/proofs/"+batchID+"/"+r.ReceiptID, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("proof %s = %d body=%s", r.ReceiptID, rec.Code, rec.Body.String())
		}
		var pr struct {
			LeafHash   string   `json:"leaf_hash"`
			MerkleRoot string   `json:"merkle_root"`
			Siblings   []string `json:"siblings"`
			Directions []bool   `json:"directions"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &pr); err != nil {
			t.Fatal(err)
		}
		proof := InclusionProof{Directions: pr.Directions}
		proof.LeafHash, _ = hex.DecodeString(pr.LeafHash)
		proof.Root, _ = hex.DecodeString(pr.MerkleRoot)
		for _, s := range pr.Siblings {
			b, _ := hex.DecodeString(s)
			proof.Siblings = append(proof.Siblings, b)
		}
		if !VerifyProof(proof) {
			t.Fatalf("proof for %s does not verify", r.ReceiptID)
		}
		if pr.MerkleRoot != anchorResp.MerkleRoot {
			t.Fatalf("proof root != anchor root")
		}
	}

	// Missing receipt -> 404.
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/proofs/"+batchID+"/nope", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing proof = %d, want 404", rec.Code)
	}

	// Tampered receipt is rejected and stages nothing.
	tampered := seal(t, priv, tenantID, workflowID, keyID, 4, prevHash)
	tampered.CurrentHash[0] ^= 0xff
	if err := mv.VerifyAndStage(tampered); !errors.Is(err, ErrHashMismatch) {
		t.Fatalf("tampered hash err = %v, want ErrHashMismatch", err)
	}
	if mv.StagedCount() != 0 {
		t.Fatalf("tampered receipt staged something")
	}
}

func TestReplayForkAndSequenceGapRejected(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	keys := NewMemoryKeyRegistry()
	_ = keys.Register("t1", "k1", pub)
	mv := NewMerkleVerifier(keys, NewMemoryWorkflowTracker())

	genesis := seal(t, priv, "t1", "wf", "k1", 1, make([]byte, 32))
	if err := mv.VerifyAndStage(genesis); err != nil {
		t.Fatal(err)
	}
	// Exact replay.
	if err := mv.VerifyAndStage(genesis); !errors.Is(err, ErrDuplicateReceipt) {
		t.Fatalf("replay err = %v", err)
	}
	// Fork: seq 2 but prev hash is not the chain head.
	fork := seal(t, priv, "t1", "wf", "k1", 2, make([]byte, 32))
	fork.ReceiptID = "fork-2"
	fork.CurrentHash = ComputeReceiptHash(fork)
	fork.Ed25519Signature = ed25519.Sign(priv, SignatureMessage(fork.CurrentHash))
	if err := mv.VerifyAndStage(fork); !errors.Is(err, ErrChainFork) {
		t.Fatalf("fork err = %v", err)
	}
	// Gap: seq 3 directly after seq 1.
	gap := seal(t, priv, "t1", "wf", "k1", 3, genesis.CurrentHash)
	if err := mv.VerifyAndStage(gap); !errors.Is(err, ErrChainFork) {
		t.Fatalf("gap err = %v", err)
	}
	// Cross-tenant replay: same receipt relabelled to another tenant must
	// fail hash recomputation (tenant is bound into the hash).
	relabeled := genesis
	relabeled.TenantID = "t2"
	relabeled.ReceiptID = "relabeled"
	if err := mv.VerifyReceipt(relabeled); !errors.Is(err, ErrHashMismatch) {
		t.Fatalf("cross-tenant err = %v", err)
	}
	// Unknown signer.
	unknown := seal(t, priv, "t1", "wf2", "k-unknown", 1, make([]byte, 32))
	if err := mv.VerifyReceipt(unknown); !errors.Is(err, ErrUnknownSigner) {
		t.Fatalf("unknown signer err = %v", err)
	}
	// The honest seq 2 still stages after all those rejections (rejected
	// receipts advanced no state).
	second := seal(t, priv, "t1", "wf", "k1", 2, genesis.CurrentHash)
	if err := mv.VerifyAndStage(second); err != nil {
		t.Fatalf("honest seq2 after rejections: %v", err)
	}
}

func TestHTTPStageVerifyAndAuth(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	keys := NewMemoryKeyRegistry()
	_ = keys.Register("t1", "k1", pub)
	mv := NewMerkleVerifier(keys, NewMemoryWorkflowTracker())
	api := NewAPI(mv, NewProofStore(), WithAuthToken("secret-token"))
	handler := api.Routes()

	r := seal(t, priv, "t1", "wf", "k1", 1, make([]byte, 32))
	body, _ := json.Marshal(ReceiptToJSON(r))

	// No token -> 401.
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/receipts", bytes.NewReader(body)))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated stage = %d, want 401", rec.Code)
	}
	// With token -> 202.
	req := httptest.NewRequest(http.MethodPost, "/v1/receipts", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer secret-token")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("stage = %d body=%s", rec.Code, rec.Body.String())
	}
	// Verify-only endpoint reports validity without staging.
	req = httptest.NewRequest(http.MethodPost, "/v1/receipts/verify", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer secret-token")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	var vr struct {
		IsValid bool `json:"is_valid"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &vr)
	if rec.Code != http.StatusOK || !vr.IsValid {
		t.Fatalf("verify = %d %+v", rec.Code, vr)
	}
	if mv.StagedCount() != 1 {
		t.Fatalf("verify-only staged a receipt")
	}
	// Anchoring an empty batch after draining -> 422; duplicate batch -> 409.
	anchor := func(id string) int {
		b, _ := json.Marshal(map[string]string{"batch_id": id})
		req := httptest.NewRequest(http.MethodPost, "/v1/batches/anchor", bytes.NewReader(b))
		req.Header.Set("Authorization", "Bearer secret-token")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Code
	}
	if code := anchor("b1"); code != http.StatusCreated {
		t.Fatalf("anchor b1 = %d", code)
	}
	if code := anchor("b1"); code != http.StatusConflict {
		t.Fatalf("duplicate anchor = %d, want 409", code)
	}
	if code := anchor("b2"); code != http.StatusUnprocessableEntity {
		t.Fatalf("empty anchor = %d, want 422", code)
	}
}

func TestMerkleProofAllSizes(t *testing.T) {
	for n := 1; n <= 17; n++ {
		leaves := make([][]byte, n)
		for i := range leaves {
			h := sha256.Sum256([]byte(fmt.Sprintf("leaf-%d", i)))
			leaves[i] = domainLeafHash(h[:])
		}
		root := merkleRoot(leaves)
		for i := range leaves {
			proof, err := GenerateProof(leaves, i)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(proof.Root, root) || !VerifyProof(proof) {
				t.Fatalf("n=%d i=%d proof failed", n, i)
			}
			// A flipped sibling must not verify.
			if len(proof.Siblings) > 0 {
				proof.Siblings[0][0] ^= 0xff
				if VerifyProof(proof) {
					t.Fatalf("n=%d i=%d tampered proof verified", n, i)
				}
			}
		}
	}
}

func TestMetadataHashOrderIndependent(t *testing.T) {
	a := MetadataHash(map[string]string{"b": "2", "a": "1"})
	b := MetadataHash(map[string]string{"a": "1", "b": "2"})
	if !bytes.Equal(a, b) {
		t.Fatal("metadata hash depends on map order")
	}
	if bytes.Equal(a, MetadataHash(map[string]string{"a": "1", "b": "3"})) {
		t.Fatal("metadata hash ignores values")
	}
	// Length-prefixing: {"ab":"c"} must differ from {"a":"bc"}.
	if bytes.Equal(MetadataHash(map[string]string{"ab": "c"}), MetadataHash(map[string]string{"a": "bc"})) {
		t.Fatal("metadata hash is ambiguous across field boundaries")
	}
}
/* * Copyright © 2026 Devin B. Royal. * All Rights Reserved. */
