package receipt

import (
	"encoding/json"
	"testing"
	"time"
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
