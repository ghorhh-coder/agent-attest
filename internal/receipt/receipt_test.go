package receipt

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	attestcrypto "github.com/agent-attest/agent-attest/internal/crypto"
)

func TestCanonicalJSONSortsKeys(t *testing.T) {
	got, err := CanonicalJSON(map[string]any{"b": 2, "a": 1})
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != `{"a":1,"b":2}` {
		t.Fatalf("unexpected canonical JSON: %s", got)
	}
}

func TestStepLeafTamperDetection(t *testing.T) {
	code := 0
	step := ExecutionStep{SpecVersion: SpecVersion, StepID: "step-1", Sequence: 1, Kind: StepCommand, StartedAt: time.Now().UTC(), EndedAt: time.Now().UTC(), ExitCode: &code, Details: json.RawMessage(`{"argv":["go","test"]}`)}
	leaf, err := StepLeafHash(step)
	if err != nil {
		t.Fatal(err)
	}
	step.StdoutSHA256 = "tampered"
	changed, err := StepLeafHash(step)
	if err != nil {
		t.Fatal(err)
	}
	if leaf == changed {
		t.Fatal("tampering did not change leaf hash")
	}
}

func TestValidateStep(t *testing.T) {
	if err := ValidateStep(ExecutionStep{}); err == nil {
		t.Fatal("expected invalid step")
	}
}

func TestPAEEncoding(t *testing.T) {
	got := string(PAE(PayloadType, []byte("hello")))
	want := "DSSEv1 28 application/vnd.in-toto+json 5 hello"
	if got != want {
		t.Fatalf("unexpected PAE: %q", got)
	}
}

func testStatement(t *testing.T, publicKey string) *Statement {
	t.Helper()
	return NewStatement(
		"session-test",
		strings.Repeat("1", 40),
		strings.Repeat("2", 40),
		strings.Repeat("3", 64),
		"",
		nil,
		AgentMetadata{Name: "Test Agent", Version: "1.0", Model: "test-model", MCPServers: []string{"filesystem", "bash"}},
		publicKey,
	)
}

func TestDSSEEnvelopeRoundTrip(t *testing.T) {
	kp, err := attestcrypto.Generate()
	if err != nil {
		t.Fatal(err)
	}
	statement := testStatement(t, kp.PublicKeyString())
	envelope, err := SignStatement(kp.Private, statement)
	if err != nil {
		t.Fatal(err)
	}
	data, err := MarshalEnvelope(envelope)
	if err != nil {
		t.Fatal(err)
	}
	data = append(data, '\n')
	verified, err := VerifyEnvelope(data)
	if err != nil {
		t.Fatal(err)
	}
	if verified.Predicate.SessionID != "session-test" || verified.Predicate.MerkleRoot != "" {
		t.Fatalf("unexpected verified statement: %+v", verified.Predicate)
	}
	if verified.Predicate.Agent.ObservedAgent.Name != "Test Agent" || verified.Predicate.Agent.Model != "test-model" || len(verified.Predicate.Agent.MCPServers) != 2 {
		t.Fatalf("unexpected agent identity: %+v", verified.Predicate.Agent)
	}
}

func TestDSSEEnvelopeStructure(t *testing.T) {
	kp, err := attestcrypto.Generate()
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := SignStatement(kp.Private, testStatement(t, kp.PublicKeyString()))
	if err != nil {
		t.Fatal(err)
	}
	if envelope.PayloadType != PayloadType || len(envelope.Signatures) != 1 {
		t.Fatalf("unexpected envelope: %+v", envelope)
	}
	payload, err := base64.StdEncoding.DecodeString(envelope.Payload)
	if err != nil {
		t.Fatal(err)
	}
	var statement map[string]any
	if err := json.Unmarshal(payload, &statement); err != nil {
		t.Fatal(err)
	}
	if statement["_type"] != StatementType || statement["predicateType"] != PredicateType {
		t.Fatalf("unexpected statement metadata: %+v", statement)
	}
	signature, err := base64.StdEncoding.DecodeString(envelope.Signatures[0].Sig)
	if err != nil || len(signature) != 64 {
		t.Fatalf("unexpected signature encoding: %v", err)
	}
}

func TestDSSEPayloadTamperDetection(t *testing.T) {
	kp, err := attestcrypto.Generate()
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := SignStatement(kp.Private, testStatement(t, kp.PublicKeyString()))
	if err != nil {
		t.Fatal(err)
	}
	payload, err := base64.StdEncoding.DecodeString(envelope.Payload)
	if err != nil {
		t.Fatal(err)
	}
	var statement map[string]any
	if err := json.Unmarshal(payload, &statement); err != nil {
		t.Fatal(err)
	}
	predicate := statement["predicate"].(map[string]any)
	predicate["session_id"] = "session-tampered"
	tamperedPayload, err := json.Marshal(statement)
	if err != nil {
		t.Fatal(err)
	}
	envelope.Payload = base64.StdEncoding.EncodeToString(tamperedPayload)
	data, err := MarshalEnvelope(envelope)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyEnvelope(data); err == nil {
		t.Fatal("expected payload tampering to fail verification")
	}
}

func TestVerifyEnvelopeWithKey(t *testing.T) {
	kp, err := attestcrypto.Generate()
	if err != nil {
		t.Fatal(err)
	}
	other, err := attestcrypto.Generate()
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := SignStatement(kp.Private, testStatement(t, kp.PublicKeyString()))
	if err != nil {
		t.Fatal(err)
	}
	data, err := MarshalEnvelope(envelope)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyEnvelopeWithKey(data, kp.PublicKeyString()); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyEnvelopeWithKey(data, other.PublicKeyString()); err == nil {
		t.Fatal("expected wrong verification key to fail")
	}
}
