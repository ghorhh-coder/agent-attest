package snapshot

import (
	"os"
	"os/exec"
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

func TestGitignoredFileExcluded(t *testing.T) {
	root := t.TempDir()
	if err := exec.Command("git", "init", root).Run(); err != nil {
		t.Skipf("git unavailable: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, ".gitignore"), []byte("node_modules/\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "a.txt"), []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	before, err := HashWorkspace(root)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "node_modules"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "node_modules", "x.js"), []byte("ignored"), 0o644); err != nil {
		t.Fatal(err)
	}
	after, err := HashWorkspace(root)
	if err != nil {
		t.Fatal(err)
	}
	if before != after {
		t.Fatal("gitignored file affected workspace hash")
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
