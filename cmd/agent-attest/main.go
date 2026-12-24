package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/agent-attest/agent-attest/internal/crypto"
	"github.com/agent-attest/agent-attest/internal/merkle"
	"github.com/agent-attest/agent-attest/internal/receipt"
	"github.com/agent-attest/agent-attest/internal/snapshot"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	root, err := findRoot()
	if err != nil {
		fatal(err)
	}
	switch os.Args[1] {
	case "init":
		cmdInit(root)
	case "exec":
		cmdExec(root, os.Args[2:])
	case "seal":
		cmdSeal(root, os.Args[2:])
	case "verify":
		cmdVerify(root, os.Args[2:])
	case "inspect":
		cmdInspect(root, os.Args[2:])
	case "record":
		cmdRecord(root, os.Args[2:])
	default:
		usage()
		os.Exit(2)
	}
}

func findRoot() (string, error) {
	out, err := exec.Command("git", "rev-parse", "--show-toplevel").Output()
	if err == nil {
		return filepath.Clean(string(out[:len(out)-1])), nil
	}
	cwd, err := os.Getwd()
	return cwd, err
}

func fatal(err error) { fmt.Fprintln(os.Stderr, "agent-attest:", err); os.Exit(1) }
func usage() {
	fmt.Fprintln(os.Stderr, "usage: agent-attest <init|exec|seal|verify|inspect|record> ...")
}

func cmdInit(root string) {
	dir := filepath.Join(root, ".agent-attest")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		fatal(err)
	}
	appendGitignore(root)
	keyPath := filepath.Join(dir, "private.key")
	if _, err := os.Stat(keyPath); err == nil {
		fatal(fmt.Errorf("session already initialized"))
	}
	kp, err := crypto.Generate()
	if err != nil {
		fatal(err)
	}
	if err := crypto.SavePrivateKey(keyPath, kp.Private); err != nil {
		fatal(err)
	}
	hash, err := snapshot.HashWorkspace(root)
	if err != nil {
		fatal(err)
	}
	s := &receipt.Session{SpecVersion: receipt.SpecVersion, SessionID: fmt.Sprintf("session-%d", time.Now().UnixNano()), StartedAt: time.Now().UTC(), BaseGitCommit: gitCommit(root), InitialFSHash: hash, PrivateKeyPath: keyPath, Steps: []receipt.ExecutionStep{}}
	if err := receipt.SaveSession(root, s); err != nil {
		fatal(err)
	}
	fmt.Printf("initialized session %s\npublic_key=%s\n", s.SessionID, kp.PublicKeyString())
}

func appendGitignore(root string) {
	path := filepath.Join(root, ".gitignore")
	data, _ := os.ReadFile(path)
	text := string(data)
	for _, line := range []string{".agent-attest/session.json", ".agent-attest/private.key"} {
		if !containsLine(text, line) {
			text += line + "\n"
		}
	}
	_ = os.WriteFile(path, []byte(text), 0o644)
}
func containsLine(text, line string) bool {
	for _, l := range splitLines(text) {
		if l == line {
			return true
		}
	}
	return false
}
func splitLines(s string) []string {
	var out []string
	start := 0
	for i, c := range s {
		if c == '\n' {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	return append(out, s[start:])
}

func cmdExec(root string, args []string) {
	if len(args) == 0 || args[0] != "--" {
		fatal(fmt.Errorf("usage: exec -- command [args...]"))
	}
	s, err := receipt.LoadSession(root)
	if err != nil {
		fatal(err)
	}
	pre, err := snapshot.HashWorkspace(root)
	if err != nil {
		fatal(err)
	}
	start := time.Now().UTC()
	cmd := exec.Command(args[1], args[2:]...)
	cmd.Dir = root
	stdoutDigest, stderrDigest := runCapture(cmd)
	end := time.Now().UTC()
	post, err := snapshot.HashWorkspace(root)
	if err != nil {
		fatal(err)
	}
	code := cmd.ProcessState.ExitCode()
	step := receipt.ExecutionStep{SpecVersion: receipt.SpecVersion, StepID: fmt.Sprintf("step-%d", len(s.Steps)+1), Sequence: len(s.Steps) + 1, Kind: receipt.StepCommand, StartedAt: start, EndedAt: end, DurationMS: end.Sub(start).Milliseconds(), PreFSHash: pre, PostFSHash: post, ExitCode: &code, StdoutSHA256: stdoutDigest, StderrSHA256: stderrDigest, Details: json.RawMessage(`{"argv":[]}`)}
	step.Details, _ = json.Marshal(map[string]any{"argv": args[1:]})
	leaf, err := receipt.StepLeafHash(step)
	if err != nil {
		fatal(err)
	}
	step.LeafHash = leaf
	if err := receipt.AppendStep(root, step); err != nil {
		fatal(err)
	}
	os.Exit(code)
}

func runCapture(cmd *exec.Cmd) (string, string) {
	stdoutR, stdoutW, err := os.Pipe()
	if err != nil {
		fatal(err)
	}
	stderrR, stderrW, err := os.Pipe()
	if err != nil {
		fatal(err)
	}
	cmd.Stdout = stdoutW
	cmd.Stderr = stderrW
	sh := sha256.New()
	eh := sha256.New()
	done := make(chan struct{}, 2)
	go func() { copyStream(stdoutR, os.Stdout, sh); done <- struct{}{} }()
	go func() { copyStream(stderrR, os.Stderr, eh); done <- struct{}{} }()
	runErr := cmd.Run()
	stdoutW.Close()
	stderrW.Close()
	<-done
	<-done
	stdoutR.Close()
	stderrR.Close()
	if runErr != nil && cmd.ProcessState == nil {
		fatal(runErr)
	}
	return hex.EncodeToString(sh.Sum(nil)), hex.EncodeToString(eh.Sum(nil))
}

func copyStream(r io.Reader, out io.Writer, h hash.Hash) {
	buf := make([]byte, 32*1024)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			_, _ = out.Write(buf[:n])
			_, _ = h.Write(buf[:n])
		}
		if err != nil {
			return
		}
	}
}

func cmdSeal(root string, args []string) {
	out := filepath.Join(root, ".agent-attest", "receipt.json")
	for i := 0; i < len(args); i++ {
		if args[i] == "--out" && i+1 < len(args) {
			out = args[i+1]
		}
	}
	s, err := receipt.LoadSession(root)
	if err != nil {
		fatal(err)
	}
	priv, err := crypto.LoadPrivateKey(s.PrivateKeyPath)
	if err != nil {
		fatal(err)
	}
	pub := crypto.PublicKeyFromPrivate(priv)
	leaves := make([]string, 0, len(s.Steps))
	for i := range s.Steps {
		leaf, err := receipt.StepLeafHash(s.Steps[i])
		if err != nil {
			fatal(err)
		}
		leaves = append(leaves, leaf)
		s.Steps[i].LeafHash = leaf
	}
	rootHash, _, err := merkleBuild(leaves)
	if err != nil {
		fatal(err)
	}
	finalHash, err := snapshot.HashWorkspace(root)
	if err != nil {
		fatal(err)
	}
	r := receipt.Receipt{SpecVersion: receipt.SpecVersion, SessionID: s.SessionID, BaseGitCommit: s.BaseGitCommit, FinalGitCommit: gitCommit(root), InitialFSHash: s.InitialFSHash, FinalFSHash: finalHash, StepCount: len(s.Steps), MerkleRoot: rootHash, Steps: s.Steps, PublicKey: base64.StdEncoding.EncodeToString(pub), Signature: ""}
	payload, err := r.Payload()
	if err != nil {
		fatal(err)
	}
	sig := crypto.Sign(priv, payload)
	r.Signature = base64.StdEncoding.EncodeToString(sig)
	data, err := receipt.CanonicalJSON(r)
	if err != nil {
		fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
		fatal(err)
	}
	if err := os.WriteFile(out, data, 0o644); err != nil {
		fatal(err)
	}
	fmt.Println("sealed", out)
}

func merkleBuild(leaves []string) (string, []string, error) {
	if len(leaves) == 0 {
		return "", nil, nil
	}
	return buildMerkle(leaves)
}
func buildMerkle(leaves []string) (string, []string, error) { return merkle.Build(leaves) }

func cmdVerify(root string, args []string) {
	offline := false
	var file string
	for _, a := range args {
		if a == "--offline" {
			offline = true
		} else if file == "" {
			file = a
		}
	}
	if file == "" {
		file = filepath.Join(root, ".agent-attest", "receipt.json")
	}
	data, err := os.ReadFile(file)
	if err != nil {
		fatal(err)
	}
	var r receipt.Receipt
	if err := json.Unmarshal(data, &r); err != nil {
		fatal(err)
	}
	leaves := make([]string, 0, len(r.Steps))
	for i, step := range r.Steps {
		if err := receipt.ValidateStep(step); err != nil {
			fmt.Println("invalid step", i+1, err)
			os.Exit(1)
		}
		leaf, err := receipt.StepLeafHash(step)
		if err != nil {
			fatal(err)
		}
		leaves = append(leaves, leaf)
	}
	rootHash, _, err := merkle.Build(leaves)
	if err != nil {
		rootHash = ""
	}
	if rootHash != r.MerkleRoot {
		fmt.Println("tamper detected: merkle root mismatch")
		os.Exit(1)
	}
	payload, err := r.Payload()
	if err != nil {
		fatal(err)
	}
	sig, err := base64.StdEncoding.DecodeString(r.Signature)
	if err != nil {
		fatal(err)
	}
	if err := crypto.Verify(r.PublicKey, payload, sig); err != nil {
		fmt.Println("tamper detected: invalid signature")
		os.Exit(1)
	}
	if !offline {
		h, err := snapshot.HashWorkspace(root)
		if err != nil {
			fatal(err)
		}
		if h != r.FinalFSHash {
			fmt.Println("tamper detected: workspace hash mismatch")
			os.Exit(1)
		}
	}
	fmt.Printf("verified: %d steps, merkle_root=%s\n", r.StepCount, r.MerkleRoot)
}

func cmdInspect(root string, args []string) {
	file := filepath.Join(root, ".agent-attest", "receipt.json")
	if len(args) > 0 {
		file = args[0]
	}
	data, err := os.ReadFile(file)
	if err != nil {
		fatal(err)
	}
	var r receipt.Receipt
	if err := json.Unmarshal(data, &r); err != nil {
		fatal(err)
	}
	fmt.Printf("%-4s %-10s %-8s %-10s %s\n", "SEQ", "KIND", "EXIT", "DURATION", "DETAIL")
	for _, s := range r.Steps {
		detail := ""
		if s.Kind == receipt.StepCommand {
			var d struct {
				Argv []string `json:"argv"`
			}
			_ = json.Unmarshal(s.Details, &d)
			detail = joinArgs(d.Argv)
		} else {
			detail = "MCP tool call"
		}
		exit := "-"
		if s.ExitCode != nil {
			exit = fmt.Sprint(*s.ExitCode)
		}
		changed := "no"
		if s.PreFSHash != s.PostFSHash {
			changed = "yes"
		}
		fmt.Printf("%-4d %-10s %-8s %-10s %s files_changed=%s\n", s.Sequence, s.Kind, exit, time.Duration(s.DurationMS)*time.Millisecond, detail, changed)
	}
}

func cmdRecord(root string, args []string) {
	if len(args) < 2 {
		fatal(fmt.Errorf("usage: record --kind KIND --details JSON"))
	}
	kind, details := "", "{}"
	for i := 0; i < len(args); i++ {
		if args[i] == "--kind" && i+1 < len(args) {
			kind = args[i+1]
		}
		if args[i] == "--details" && i+1 < len(args) {
			details = args[i+1]
		}
	}
	if kind == "" {
		fatal(fmt.Errorf("kind required"))
	}
	s, err := receipt.LoadSession(root)
	if err != nil {
		fatal(err)
	}
	start := time.Now().UTC()
	end := start
	step := receipt.ExecutionStep{SpecVersion: receipt.SpecVersion, StepID: fmt.Sprintf("step-%d", len(s.Steps)+1), Sequence: len(s.Steps) + 1, Kind: kind, StartedAt: start, EndedAt: end, DurationMS: 0, Details: json.RawMessage(details)}
	leaf, err := receipt.StepLeafHash(step)
	if err != nil {
		fatal(err)
	}
	step.LeafHash = leaf
	if err := receipt.AppendStep(root, step); err != nil {
		fatal(err)
	}
}

func gitCommit(root string) string {
	out, err := exec.Command("git", "-C", root, "rev-parse", "HEAD").Output()
	if err != nil {
		return ""
	}
	return string(out[:len(out)-1])
}
func joinArgs(args []string) string {
	out := ""
	for i, a := range args {
		if i > 0 {
			out += " "
		}
		out += a
	}
	return out
}
