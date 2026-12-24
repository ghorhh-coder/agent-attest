package merkle

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sort"
)

var ErrNoLeaves = errors.New("merkle tree requires at least one leaf")

func LeafHash(data []byte) string {
	h := sha256.New()
	h.Write([]byte{0x00})
	h.Write(data)
	return hex.EncodeToString(h.Sum(nil))
}

func NodeHash(left, right string) (string, error) {
	l, err := hex.DecodeString(left)
	if err != nil {
		return "", err
	}
	r, err := hex.DecodeString(right)
	if err != nil {
		return "", err
	}
	if len(l) != sha256.Size || len(r) != sha256.Size {
		return "", errors.New("invalid node hash")
	}
	h := sha256.New()
	h.Write([]byte{0x01})
	h.Write(l)
	h.Write(r)
	return hex.EncodeToString(h.Sum(nil)), nil
}

func Build(leaves []string) (string, []string, error) {
	if len(leaves) == 0 {
		return "", nil, ErrNoLeaves
	}
	level := append([]string(nil), leaves...)
	levels := [][]string{append([]string(nil), level...)}
	for len(level) > 1 {
		next := make([]string, 0, (len(level)+1)/2)
		for i := 0; i < len(level); i += 2 {
			if i+1 == len(level) {
				next = append(next, level[i])
			} else {
				node, err := NodeHash(level[i], level[i+1])
				if err != nil {
					return "", nil, err
				}
				next = append(next, node)
			}
		}
		level = next
		levels = append(levels, append([]string(nil), level...))
	}
	return level[0], flatten(levels), nil
}

func flatten(levels [][]string) []string {
	var out []string
	for _, level := range levels {
		out = append(out, level...)
	}
	return out
}

func SortLeaves(leaves []string) []string {
	out := append([]string(nil), leaves...)
	sort.Strings(out)
	return out
}
