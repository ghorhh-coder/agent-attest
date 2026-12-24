package snapshot

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

type Options struct {
	Root      string
	IgnoreGit bool
}

func HashWorkspace(root string) (string, error) {
	return Hash(Options{Root: root})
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
	entries, err := collect(abs, abs, opts)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	h.Write([]byte("agent-attest-workspace-v1\x00"))
	for _, e := range entries {
		h.Write([]byte(e))
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func collect(root, dir string, opts Options) ([]string, error) {
	items, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, item := range items {
		name := item.Name()
		if dir == root && name == ".git" {
			continue
		}
		if dir == root && name == ".agent-attest" {
			continue
		}
		if name == ".agent-attest" || name == "session.json" {
			continue
		}
		path := filepath.Join(dir, name)
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return nil, err
		}
		rel = filepath.ToSlash(rel)
		if ignored(root, rel, opts.IgnoreGit) {
			continue
		}
		if item.IsDir() {
			children, err := collect(root, path, opts)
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

func ignored(root, rel string, useGitignore bool) bool {
	if !useGitignore {
		return false
	}
	gitignore := filepath.Join(root, ".gitignore")
	f, err := os.Open(gitignore)
	if err != nil {
		return false
	}
	defer f.Close()
	patterns := []string{}
	s := bufio.NewScanner(f)
	for s.Scan() {
		line := strings.TrimSpace(s.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		patterns = append(patterns, line)
	}
	for _, pattern := range patterns {
		neg := strings.HasPrefix(pattern, "!")
		if neg {
			pattern = strings.TrimPrefix(pattern, "!")
		}
		pattern = strings.TrimPrefix(pattern, "/")
		if matchGitignore(pattern, rel) == !neg {
			return true
		}
	}
	return false
}

func matchGitignore(pattern, path string) bool {
	if strings.Contains(pattern, "/") {
		return path == pattern || strings.HasPrefix(path, strings.TrimSuffix(pattern, "/")+"/")
	}
	parts := strings.Split(path, "/")
	for _, part := range parts {
		if part == pattern {
			return true
		}
	}
	return false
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

var _ fs.FS
