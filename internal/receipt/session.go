package receipt

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

var sessions sync.Map

func SessionPath(root string) string { return filepath.Join(root, ".agent-attest", "session.json") }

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
	if err := ValidateStep(step); err != nil {
		return err
	}
	lock := sessionLock(root)
	lock.Lock()
	defer lock.Unlock()
	s, err := LoadSession(root)
	if err != nil {
		return err
	}
	if step.Sequence != len(s.Steps)+1 {
		return fmt.Errorf("step sequence must be %d", len(s.Steps)+1)
	}
	s.Steps = append(s.Steps, step)
	return SaveSession(root, s)
}

func sessionLock(root string) *sync.Mutex {
	actual, _ := filepath.Abs(root)
	value, _ := sessions.LoadOrStore(actual, &sync.Mutex{})
	return value.(*sync.Mutex)
}
