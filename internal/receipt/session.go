package receipt

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

var sessions sync.Map

const sessionLockStaleAfter = 60 * time.Second

func SessionPath(root string) string { return filepath.Join(root, ".agent-attest", "session.json") }

func SessionLockPath(root string) string { return filepath.Join(root, ".agent-attest", "session.lock") }

func LoadSession(root string) (*Session, error) {
	data, err := os.ReadFile(SessionPath(root))
	if err != nil {
		return nil, err
	}
	var s Session
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, err
	}
	if s.SessionID == "" || s.PrivateKeyPath == "" {
		return nil, errors.New("invalid session file")
	}
	return &s, nil
}

func SaveSession(root string, s *Session) error {
	path := SessionPath(root)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmp, err := os.CreateTemp(filepath.Dir(path), ".session-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func AppendStep(root string, step ExecutionStep) error {
	lock := sessionLock(root)
	lock.Lock()
	defer lock.Unlock()
	release, err := acquireSessionLock(root)
	if err != nil {
		return err
	}
	defer release()
	s, err := LoadSession(root)
	if err != nil {
		return err
	}
	step.Sequence = len(s.Steps) + 1
	step.StepID = fmt.Sprintf("step-%d", step.Sequence)
	step.LeafHash = ""
	leaf, err := StepLeafHash(step)
	if err != nil {
		return err
	}
	step.LeafHash = leaf
	if err := ValidateStep(step); err != nil {
		return err
	}
	s.Steps = append(s.Steps, step)
	return SaveSession(root, s)
}

func sessionLock(root string) *sync.Mutex {
	actual, _ := filepath.Abs(root)
	value, _ := sessions.LoadOrStore(actual, &sync.Mutex{})
	return value.(*sync.Mutex)
}

// acquireSessionLock uses an O_EXCL lockfile so separate agent-attest processes
// serialize session.json updates. The lock is advisory: it is removed on normal
// process exit, and a lock older than sessionLockStaleAfter is treated as stale
// after a crash. This is the simplest portable approach without OS-specific
// file-locking dependencies.
func acquireSessionLock(root string) (func(), error) {
	path := SessionLockPath(root)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	deadline := time.Now().Add(30 * time.Second)
	for {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			_, _ = fmt.Fprintf(f, "%d\n", os.Getpid())
			_ = f.Close()
			return func() { _ = os.Remove(path) }, nil
		}
		if !os.IsExist(err) {
			return nil, err
		}
		if info, statErr := os.Stat(path); statErr == nil && time.Since(info.ModTime()) > sessionLockStaleAfter {
			_ = os.Remove(path)
			continue
		}
		if time.Now().After(deadline) {
			return nil, errors.New("timed out waiting for session lock")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
