package snapshot

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
)

type Options struct {
	Root      string
	IgnoreGit bool
}

func HashWorkspace(root string) (string, error) {
	// TODO: hashing the whole worktree on every exec is O(repo); incremental
	// hashing is future work.
	return Hash(Options{Root: root, IgnoreGit: true})
}

func Hash(opts Options) (string, error) {
	root := opts.Root
	if root == "" {
		var err error
		root, err = os.Getwd()
		if err != nil {
			return "", err
		}
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	var entries []string
	if opts.IgnoreGit {
		entries, ok, err := collectGit(abs)
		if err != nil {
			return "", err
		}
		if ok {
			return hashEntries(entries), nil
		}
	}
	entries, err = collect(abs, abs)
	if err != nil {
		return "", err
	}
	return hashEntries(entries), nil
}

func hashEntries(entries []string) string {
	h := sha256.New()
	h.Write([]byte("agent-attest-workspace-v1\x00"))
	for _, e := range entries {
		h.Write([]byte(e))
	}
	return hex.EncodeToString(h.Sum(nil))
}

func collectGit(root string) ([]string, bool, error) {
	cmd := exec.Command("git", "-C", root, "ls-files", "-co", "--exclude-standard", "-z")
	out, err := cmd.Output()
	if err != nil {
		return nil, false, nil
	}
	var entries []string
	for _, raw := range bytesSplitNUL(out) {
		rel := filepath.ToSlash(filepath.Clean(raw))
		if rel == "." || rel == ".git" || rel == ".agent-attest" || strings.HasPrefix(rel, ".agent-attest/") {
			continue
		}
		path := filepath.Join(root, filepath.FromSlash(rel))
		info, err := os.Stat(path)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return nil, true, err
		}
		if !info.Mode().IsRegular() {
			continue
		}
		sum, err := hashFile(path)
		if err != nil {
			return nil, true, err
		}
		entries = append(entries, rel+"\x00"+info.Mode().String()+"\x00"+itoa64(info.Size())+"\x00"+sum+"\n")
	}
	sort.Strings(entries)
	return entries, true, nil
}

func bytesSplitNUL(data []byte) []string {
	var out []string
	start := 0
	for i, b := range data {
		if b == 0 {
			if i > start {
				out = append(out, string(data[start:i]))
			}
			start = i + 1
		}
	}
	if start < len(data) {
		out = append(out, string(data[start:]))
	}
	return out
}

func collect(root, dir string) ([]string, error) {
	items, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, item := range items {
		name := item.Name()
		if name == ".git" || name == ".agent-attest" || name == "session.json" {
			continue
		}
		path := filepath.Join(dir, name)
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return nil, err
		}
		rel = filepath.ToSlash(rel)
		if item.IsDir() {
			children, err := collect(root, path)
			if err != nil {
				return nil, err
			}
			out = append(out, children...)
			continue
		}
		info, err := item.Info()
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		sum, err := hashFile(path)
		if err != nil {
			return nil, err
		}
		out = append(out, rel+"\x00"+info.Mode().String()+"\x00"+itoa64(info.Size())+"\x00"+sum+"\n")
	}
	sort.Strings(out)
	return out, nil
}

func hashFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func itoa64(n int64) string {
	if n == 0 {
		return "0"
	}
	var buf [32]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}
