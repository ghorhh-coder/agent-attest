package merkle

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
)

var ErrNoLeaves = errors.New("merkle tree requires at least one leaf")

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

func Build(leaves []string) (string, error) {
	if len(leaves) == 0 {
		return "", ErrNoLeaves
	}
	level := append([]string(nil), leaves...)
	for len(level) > 1 {
		next := make([]string, 0, (len(level)+1)/2)
		for i := 0; i < len(level); i += 2 {
			if i+1 == len(level) {
				next = append(next, level[i])
			} else {
				node, err := NodeHash(level[i], level[i+1])
				if err != nil {
					return "", err
				}
				next = append(next, node)
			}
		}
		level = next
	}
	return level[0], nil
}
