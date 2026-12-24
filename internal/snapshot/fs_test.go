package snapshot

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDeterministicWorkspaceHash(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "a.txt"), []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "dir"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "dir", "b.txt"), []byte("world"), 0o644); err != nil {
		t.Fatal(err)
	}
	first, err := HashWorkspace(root)
	if err != nil {
		t.Fatal(err)
	}
	second, err := HashWorkspace(root)
	if err != nil {
		t.Fatal(err)
	}
	if first != second {
		t.Fatal("hash is not deterministic")
	}
	if err := os.WriteFile(filepath.Join(root, "a.txt"), []byte("changed"), 0o644); err != nil {
		t.Fatal(err)
	}
	third, err := HashWorkspace(root)
	if err != nil {
		t.Fatal(err)
	}
	if third == first {
		t.Fatal("hash did not change")
	}
}

func TestExcludesAgentState(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, ".agent-attest"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".agent-attest", "session.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	before, err := HashWorkspace(root)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".agent-attest", "session.json"), []byte(`{"changed":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	after, err := HashWorkspace(root)
	if err != nil {
		t.Fatal(err)
	}
	if before != after {
		t.Fatal("session state affected workspace hash")
	}
}
