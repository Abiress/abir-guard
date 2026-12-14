package abirguard

import (
	"bytes"
	"crypto/rand"
	"testing"
)

func TestShamirSplitReconstructRandomAESKeys(t *testing.T) {
	// Include high bytes >= 251 (edge case that broke naive GF(251)) plus 50 random 32-byte keys
	edge := []byte{0, 250, 251, 252, 253, 254, 255, 42}
	shares, err := ShamirSplit(edge, 3, 5)
	if err != nil {
		t.Fatalf("ShamirSplit edge failed: %v", err)
	}
	encoded := EncodeShamirShares([]ShamirShare{shares[0], shares[2], shares[4]})
	decoded, err := DecodeShamirShares(encoded)
	if err != nil {
		t.Fatalf("DecodeShamirShares failed: %v", err)
	}
	recovered, err := ShamirReconstruct(decoded)
	if err != nil {
		t.Fatalf("ShamirReconstruct edge failed: %v", err)
	}
	if !bytes.Equal(recovered, edge) {
		t.Fatalf("mismatch: got %v want %v", recovered, edge)
	}

	for i := 0; i < 50; i++ {
		key := make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			t.Fatal(err)
		}
		s, err := ShamirSplit(key, 3, 5)
		if err != nil {
			t.Fatalf("round %d split failed: %v", i, err)
		}
		rec, err := ShamirReconstruct([]ShamirShare{s[1], s[3], s[4]})
		if err != nil {
			t.Fatalf("round %d reconstruct failed: %v", i, err)
		}
		if !bytes.Equal(rec, key) {
			t.Fatalf("round %d recovered wrong key", i)
		}
	}
}

func TestShamirValidationErrors(t *testing.T) {
	if _, err := ShamirSplit([]byte("abc"), 1, 3); err == nil {
		t.Fatal("expected threshold < 2 error")
	}
	if _, err := ShamirSplit([]byte("abc"), 4, 3); err == nil {
		t.Fatal("expected numShares < threshold error")
	}
	dup := []ShamirShare{{Index: 1, Data: []byte{1, 2}}, {Index: 1, Data: []byte{3, 4}}}
	if _, err := ShamirReconstruct(dup); err == nil {
		t.Fatal("expected duplicate share index error")
	}
}
