package receipt

import (
	"encoding/json"
	"fmt"
	"sync"
	"testing"
	"time"
)

func TestAppendStepConcurrent(t *testing.T) {
	root := t.TempDir()
	s := &Session{SpecVersion: SpecVersion, SessionID: "session-test", StartedAt: time.Now().UTC(), PrivateKeyPath: "unused", Steps: []ExecutionStep{}}
	if err := SaveSession(root, s); err != nil {
		t.Fatal(err)
	}
	const workers = 20
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			now := time.Now().UTC()
			step := ExecutionStep{
				SpecVersion: SpecVersion,
				Kind:        StepMCP,
				StartedAt:   now,
				EndedAt:     now,
				Details:     json.RawMessage(fmt.Sprintf(`{"worker":%d}`, i)),
			}
			errs <- AppendStep(root, step)
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	loaded, err := LoadSession(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded.Steps) != workers {
		t.Fatalf("expected %d steps, got %d", workers, len(loaded.Steps))
	}
	seen := map[int]bool{}
	for i, step := range loaded.Steps {
		if step.Sequence != i+1 || step.StepID == "" || step.LeafHash == "" {
			t.Fatalf("bad step metadata at %d: %+v", i, step)
		}
		seen[step.Sequence] = true
	}
	if len(seen) != workers {
		t.Fatal("duplicate step sequences")
	}
}
