/* * Copyright © 2026 Devin B. Royal. * All Rights Reserved. */
package verifier

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

// TestCrossLanguageVectors pins Go hashing/signatures/Merkle to the shared
// spec vectors the Rust sidecar and Python SDK also reproduce.
func TestCrossLanguageVectors(t *testing.T) {
	body, err := os.ReadFile("../spec/test-vectors.json")
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var doc struct {
		PublicKeyHex    string            `json:"public_key_hex"`
		Metadata        map[string]string `json:"metadata"`
		MetadataHashHex string            `json:"metadata_hash_hex"`
		Receipts        []ReceiptJSON     `json:"receipts"`
		LeafHashesHex   []string          `json:"leaf_hashes_hex"`
		MerkleRootHex   string            `json:"merkle_root_hex"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(MetadataHash(doc.Metadata)); got != doc.MetadataHashHex {
		t.Fatalf("metadata hash = %s, want %s", got, doc.MetadataHashHex)
	}
	keys := NewMemoryKeyRegistry()
	if err := keys.RegisterHex("tenant-acme", "sidecar-ed25519-v1", doc.PublicKeyHex); err != nil {
		t.Fatal(err)
	}
	mv := NewMerkleVerifier(keys, NewMemoryWorkflowTracker())
	var leaves [][]byte
	for i, rj := range doc.Receipts {
		r, err := rj.ToReceipt()
		if err != nil {
			t.Fatal(err)
		}
		if err := mv.VerifyAndStage(r); err != nil {
			t.Fatalf("vector receipt %d rejected: %v", i, err)
		}
		leaf := domainLeafHash(r.CurrentHash)
		if hex.EncodeToString(leaf) != doc.LeafHashesHex[i] {
			t.Fatalf("leaf %d mismatch", i)
		}
		leaves = append(leaves, leaf)
	}
	if got := hex.EncodeToString(merkleRoot(leaves)); got != doc.MerkleRootHex {
		t.Fatalf("merkle root = %s, want %s", got, doc.MerkleRootHex)
	}
	anchor, _, _, err := mv.AnchorBatch("vector-batch")
	if err != nil {
		t.Fatal(err)
	}
	wantRoot, _ := hex.DecodeString(doc.MerkleRootHex)
	if !bytes.Equal(anchor.MerkleRoot, wantRoot) || anchor.TenantCounts["tenant-acme"] != 3 {
		t.Fatalf("anchor mismatch: %+v", anchor)
	}
}
/* * Copyright © 2026 Devin B. Royal. * All Rights Reserved. */
