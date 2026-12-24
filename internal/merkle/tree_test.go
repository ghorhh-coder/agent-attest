package merkle

import (
	"fmt"
	"testing"
)

func TestBuildLeafCounts(t *testing.T) {
	for _, count := range []int{1, 2, 3, 10} {
		leaves := make([]string, count)
		for i := range leaves {
			leaves[i] = fmt.Sprintf("%064x", i+1)
		}
		root, err := Build(leaves)
		if err != nil {
			t.Fatalf("count %d: %v", count, err)
		}
		if len(root) != 64 {
			t.Fatalf("count %d: bad root %q", count, root)
		}
		again, err := Build(leaves)
		if err != nil || again != root {
			t.Fatalf("count %d: nondeterministic root", count)
		}
	}
	if _, err := Build(nil); err == nil {
		t.Fatal("expected empty tree error")
	}
}

func TestNodeHashRejectsInvalidHex(t *testing.T) {
	if _, err := NodeHash("not-hex", "also-not-hex"); err == nil {
		t.Fatal("expected invalid node hash error")
	}
}
