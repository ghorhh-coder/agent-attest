package receipt

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

const (
	SpecVersion = "0.1"
	StepCommand = "command"
	StepMCP     = "mcp_tool_call"
)

var ErrInvalidReceipt = errors.New("invalid receipt")

type Session struct {
	SpecVersion    string          `json:"spec_version"`
	SessionID      string          `json:"session_id"`
	StartedAt      time.Time       `json:"started_at"`
	BaseGitCommit  string          `json:"base_git_commit"`
	InitialFSHash  string          `json:"initial_fs_hash"`
	PrivateKeyPath string          `json:"private_key_path"`
	Steps          []ExecutionStep `json:"steps"`
}

type ExecutionStep struct {
	SpecVersion  string          `json:"spec_version"`
	StepID       string          `json:"step_id"`
	Sequence     int             `json:"sequence"`
	Kind         string          `json:"kind"`
	StartedAt    time.Time       `json:"started_at"`
	EndedAt      time.Time       `json:"ended_at"`
	DurationMS   int64           `json:"duration_ms"`
	PreFSHash    string          `json:"pre_fs_hash,omitempty"`
	PostFSHash   string          `json:"post_fs_hash,omitempty"`
	ExitCode     *int            `json:"exit_code,omitempty"`
	StdoutSHA256 string          `json:"stdout_sha256,omitempty"`
	StderrSHA256 string          `json:"stderr_sha256,omitempty"`
	Details      json.RawMessage `json:"details,omitempty"`
	LeafHash     string          `json:"leaf_hash,omitempty"`
}

type Receipt struct {
	SpecVersion    string          `json:"spec_version"`
	SessionID      string          `json:"session_id"`
	BaseGitCommit  string          `json:"base_git_commit"`
	FinalGitCommit string          `json:"final_git_commit"`
	InitialFSHash  string          `json:"initial_fs_hash"`
	FinalFSHash    string          `json:"final_fs_hash"`
	StepCount      int             `json:"step_count"`
	MerkleRoot     string          `json:"merkle_root"`
	Steps          []ExecutionStep `json:"steps"`
	PublicKey      string          `json:"public_key"`
	Signature      string          `json:"signature"`
}

func CanonicalJSON(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var value any
	if err := json.Unmarshal(raw, &value); err != nil {
		return nil, err
	}
	return marshalCanonical(value)
}

func marshalCanonical(v any) ([]byte, error) {
	switch value := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(value))
		for k := range value {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var b strings.Builder
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			kb, _ := json.Marshal(k)
			b.Write(kb)
			b.WriteByte(':')
			vb, err := marshalCanonical(value[k])
			if err != nil {
				return nil, err
			}
			b.Write(vb)
		}
		b.WriteByte('}')
		return []byte(b.String()), nil
	case []any:
		var b strings.Builder
		b.WriteByte('[')
		for i, item := range value {
			if i > 0 {
				b.WriteByte(',')
			}
			ib, err := marshalCanonical(item)
			if err != nil {
				return nil, err
			}
			b.Write(ib)
		}
		b.WriteByte(']')
		return []byte(b.String()), nil
	default:
		return json.Marshal(v)
	}
}

func StepLeafHash(step ExecutionStep) (string, error) {
	step.LeafHash = ""
	canonical, err := CanonicalJSON(step)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(append([]byte{0x00}, canonical...))
	return hex.EncodeToString(sum[:]), nil
}

func (r Receipt) Payload() ([]byte, error) {
	r.Signature = ""
	return CanonicalJSON(r)
}

func ValidateStep(step ExecutionStep) error {
	if step.SpecVersion != SpecVersion || step.StepID == "" || step.Sequence < 1 || step.Kind == "" || step.StartedAt.IsZero() || step.EndedAt.Before(step.StartedAt) {
		return fmt.Errorf("%w: invalid execution step", ErrInvalidReceipt)
	}
	if step.Kind == StepCommand {
		if step.ExitCode == nil || step.PreFSHash == "" || step.PostFSHash == "" {
			return fmt.Errorf("%w: incomplete command step", ErrInvalidReceipt)
		}
	} else if step.Kind == StepMCP {
		if len(step.Details) == 0 {
			return fmt.Errorf("%w: MCP step requires details", ErrInvalidReceipt)
		}
	}
	return nil
}
