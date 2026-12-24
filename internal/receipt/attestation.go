package receipt

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	attestcrypto "github.com/agent-attest/agent-attest/internal/crypto"
	"github.com/agent-attest/agent-attest/internal/merkle"
)

const (
	PayloadType      = "application/vnd.in-toto+json"
	StatementType    = "https://in-toto.io/Statement/v1"
	PredicateType    = "https://agent-attest.dev/execution-receipt/v0.1"
	AgentName        = "agent-attest"
	AgentVersion     = "0.1.0"
	SubjectGit       = "git-commit"
	SubjectTree      = "workspace-tree"
	DigestSHA1       = "sha1"
	DigestSHA256     = "sha256"
	SigningAlgorithm = "Ed25519"
)

var (
	ErrInvalidEnvelope  = errors.New("invalid DSSE envelope")
	ErrInvalidStatement = errors.New("invalid in-toto statement")
	ErrTamperDetected   = errors.New("tamper detected")
)

type Agent struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type Signer struct {
	Algorithm string `json:"algorithm"`
	PublicKey string `json:"public_key"`
}

type Predicate struct {
	Agent         Agent           `json:"agent"`
	SessionID     string          `json:"session_id"`
	BaseGitCommit string          `json:"base_git_commit"`
	MerkleRoot    string          `json:"merkle_root"`
	StepCount     int             `json:"step_count"`
	Steps         []ExecutionStep `json:"steps"`
	Signer        Signer          `json:"signer"`
}

type Subject struct {
	Name   string            `json:"name"`
	Digest map[string]string `json:"digest"`
}

type Statement struct {
	Type          string    `json:"_type"`
	Subject       []Subject `json:"subject"`
	PredicateType string    `json:"predicateType"`
	Predicate     Predicate `json:"predicate"`
}

type Signature struct {
	KeyID string `json:"keyid"`
	Sig   string `json:"sig"`
}

type Envelope struct {
	PayloadType string      `json:"payloadType"`
	Payload     string      `json:"payload"`
	Signatures  []Signature `json:"signatures"`
}

func NewStatement(sessionID, baseGitCommit, finalGitCommit, finalFSHash, merkleRoot string, steps []ExecutionStep, publicKey string) *Statement {
	return &Statement{
		Type: StatementType,
		Subject: []Subject{
			{Name: SubjectGit, Digest: map[string]string{DigestSHA1: finalGitCommit}},
			{Name: SubjectTree, Digest: map[string]string{DigestSHA256: finalFSHash}},
		},
		PredicateType: PredicateType,
		Predicate: Predicate{
			Agent:         Agent{Name: AgentName, Version: AgentVersion},
			SessionID:     sessionID,
			BaseGitCommit: baseGitCommit,
			MerkleRoot:    merkleRoot,
			StepCount:     len(steps),
			Steps:         steps,
			Signer:        Signer{Algorithm: SigningAlgorithm, PublicKey: publicKey},
		},
	}
}

func MerkleRootForSteps(steps []ExecutionStep) (string, error) {
	if len(steps) == 0 {
		return "", nil
	}
	leaves := make([]string, 0, len(steps))
	for _, step := range steps {
		leaf, err := StepLeafHash(step)
		if err != nil {
			return "", err
		}
		leaves = append(leaves, leaf)
	}
	root, _, err := merkle.Build(leaves)
	return root, err
}

func PAE(payloadType string, payload []byte) []byte {
	out := make([]byte, 0, len(payloadType)+len(payload)+32)
	out = append(out, "DSSEv1 "...)
	out = append(out, fmt.Sprintf("%d ", len(payloadType))...)
	out = append(out, payloadType...)
	out = append(out, ' ')
	out = append(out, fmt.Sprintf("%d ", len(payload))...)
	out = append(out, payload...)
	return out
}

func SignStatement(privateKey ed25519.PrivateKey, statement *Statement) (*Envelope, error) {
	payload, err := CanonicalJSON(statement)
	if err != nil {
		return nil, err
	}
	signature := attestcrypto.Sign(privateKey, PAE(PayloadType, payload))
	return &Envelope{
		PayloadType: PayloadType,
		Payload:     base64.StdEncoding.EncodeToString(payload),
		Signatures: []Signature{{
			KeyID: "",
			Sig:   base64.StdEncoding.EncodeToString(signature),
		}},
	}, nil
}

func MarshalEnvelope(envelope *Envelope) ([]byte, error) {
	return CanonicalJSON(envelope)
}

func DecodeEnvelope(data []byte) (*Envelope, []byte, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, nil, ErrInvalidEnvelope
	}
	lines := bytes.Split(trimmed, []byte("\n"))
	count := 0
	var line []byte
	for _, candidate := range lines {
		candidate = bytes.TrimSpace(candidate)
		if len(candidate) == 0 {
			continue
		}
		count++
		line = candidate
	}
	if count != 1 {
		return nil, nil, fmt.Errorf("%w: expected exactly one envelope", ErrInvalidEnvelope)
	}
	var envelope Envelope
	if err := json.Unmarshal(line, &envelope); err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrInvalidEnvelope, err)
	}
	if envelope.PayloadType != PayloadType || envelope.Payload == "" || len(envelope.Signatures) != 1 {
		return nil, nil, ErrInvalidEnvelope
	}
	payload, err := base64.StdEncoding.DecodeString(envelope.Payload)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: invalid payload encoding", ErrInvalidEnvelope)
	}
	return &envelope, payload, nil
}

func ParseStatement(payload []byte) (*Statement, error) {
	var statement Statement
	if err := json.Unmarshal(payload, &statement); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidStatement, err)
	}
	return &statement, nil
}

func ParseEnvelope(data []byte) (*Statement, error) {
	_, payload, err := DecodeEnvelope(data)
	if err != nil {
		return nil, err
	}
	return ParseStatement(payload)
}

func VerifyEnvelope(data []byte) (*Statement, error) {
	envelope, payload, err := DecodeEnvelope(data)
	if err != nil {
		return nil, err
	}
	statement, err := ParseStatement(payload)
	if err != nil {
		return nil, err
	}
	if err := VerifyStatementSignature(envelope, payload, statement); err != nil {
		return nil, err
	}
	if err := ValidateStatement(statement); err != nil {
		return nil, err
	}
	return statement, nil
}

func VerifyStatementSignature(envelope *Envelope, payload []byte, statement *Statement) error {
	if statement.Predicate.Signer.Algorithm != SigningAlgorithm || statement.Predicate.Signer.PublicKey == "" {
		return fmt.Errorf("%w: missing Ed25519 signer", ErrInvalidStatement)
	}
	signature, err := base64.StdEncoding.DecodeString(envelope.Signatures[0].Sig)
	if err != nil || len(signature) != ed25519.SignatureSize {
		return fmt.Errorf("%w: invalid signature encoding", ErrTamperDetected)
	}
	if err := attestcrypto.Verify(statement.Predicate.Signer.PublicKey, PAE(envelope.PayloadType, payload), signature); err != nil {
		return fmt.Errorf("%w: %v", ErrTamperDetected, err)
	}
	return nil
}

func ValidateStatement(statement *Statement) error {
	if statement.Type != StatementType || statement.PredicateType != PredicateType {
		return fmt.Errorf("%w: unexpected statement type", ErrInvalidStatement)
	}
	if statement.Predicate.Agent.Name != AgentName || statement.Predicate.Agent.Version == "" || statement.Predicate.SessionID == "" {
		return fmt.Errorf("%w: invalid predicate metadata", ErrInvalidStatement)
	}
	if statement.Predicate.StepCount != len(statement.Predicate.Steps) {
		return fmt.Errorf("%w: step count mismatch", ErrTamperDetected)
	}
	if err := validateSubjects(statement.Subject); err != nil {
		return err
	}
	for i, step := range statement.Predicate.Steps {
		if err := ValidateStep(step); err != nil {
			return fmt.Errorf("%w: step %d: %v", ErrTamperDetected, i+1, err)
		}
	}
	root, err := MerkleRootForSteps(statement.Predicate.Steps)
	if err != nil {
		return err
	}
	if root != statement.Predicate.MerkleRoot {
		return fmt.Errorf("%w: merkle root mismatch", ErrTamperDetected)
	}
	return nil
}

func validateSubjects(subjects []Subject) error {
	seen := map[string]Subject{}
	for _, subject := range subjects {
		seen[subject.Name] = subject
	}
	git, ok := seen[SubjectGit]
	if !ok || !isHexDigest(git.Digest[DigestSHA1], 40) {
		return fmt.Errorf("%w: invalid git-commit subject", ErrInvalidStatement)
	}
	tree, ok := seen[SubjectTree]
	if !ok || !isHexDigest(tree.Digest[DigestSHA256], 64) {
		return fmt.Errorf("%w: invalid workspace-tree subject", ErrInvalidStatement)
	}
	return nil
}

func isHexDigest(value string, length int) bool {
	if len(value) != length {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func SubjectDigest(statement *Statement, name, algorithm string) (string, bool) {
	for _, subject := range statement.Subject {
		if subject.Name == name {
			value, ok := subject.Digest[algorithm]
			return value, ok
		}
	}
	return "", false
}
