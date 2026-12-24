package merkle

import (
	"encoding/hex"
	"fmt"
	"testing"
)

func TestBuildLeafCounts(t *testing.T) {
	for _, count := range []int{1, 2, 3, 10} {
		leaves := make([]string, count)
		for i := range leaves {
			leaves[i] = LeafHash([]byte(fmt.Sprintf("leaf-%d", i)))
		}
		root, _, err := Build(leaves)
		if err != nil {
			t.Fatalf("count %d: %v", count, err)
		}
		if len(root) != 64 {
			t.Fatalf("count %d: bad root %q", count, root)
		}
		again, _, err := Build(leaves)
		if err != nil || again != root {
			t.Fatalf("count %d: nondeterministic root", count)
		}
	}
	if _, _, err := Build(nil); err == nil {
		t.Fatal("expected empty tree error")
	}
}

func TestDomainSeparation(t *testing.T) {
	leaf := LeafHash([]byte("x"))
	decoded, _ := hex.DecodeString(leaf)
	if len(decoded) != 32 || decoded[0] == 0x01 {
		t.Fatal("unexpected leaf encoding")
	}
}
