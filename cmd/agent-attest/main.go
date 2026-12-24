package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/ghorhh-coder/agent-attest/internal/crypto"
	"github.com/ghorhh-coder/agent-attest/internal/receipt"
	"github.com/ghorhh-coder/agent-attest/internal/snapshot"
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
		cmdInit(root, os.Args[2:])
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

func isGitRepository(root string) bool {
	out, err := exec.Command("git", "-C", root, "rev-parse", "--is-inside-work-tree").Output()
	return err == nil && strings.TrimSpace(string(out)) == "true"
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}

func splitCSV(value string) []string {
	if value == "" {
		return nil
	}
	parts := strings.Split(value, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

func cmdInit(root string, args []string) {
	keyPath := ""
	agentName := ""
	agentVersion := ""
	agentModel := ""
	mcpServers := ""
	for i := 0; i < len(args); i++ {
		value := func() string {
			if i+1 >= len(args) {
				fatal(fmt.Errorf("%s requires a value", args[i]))
			}
			i++
			return args[i]
		}
		switch args[i] {
		case "--key":
			keyPath = value()
		case "--agent-name":
			agentName = value()
		case "--agent-version":
			agentVersion = value()
		case "--model":
			agentModel = value()
		case "--mcp-servers":
			mcpServers = value()
		default:
			fatal(fmt.Errorf("usage: init [--key <path>] [--agent-name <name>] [--agent-version <version>] [--model <model>] [--mcp-servers <a,b>]"))
		}
	}
	if !isGitRepository(root) {
		fatal(fmt.Errorf("agent-attest requires a git repository"))
	}
	if keyPath == "" {
		keyPath = os.Getenv("AGENT_ATTEST_SIGNING_KEY")
	}
	agent := receipt.AgentMetadata{
		Name:       firstNonEmpty(agentName, os.Getenv("AGENT_ATTEST_AGENT_NAME"), receipt.DefaultAgentName),
		Version:    firstNonEmpty(agentVersion, os.Getenv("AGENT_ATTEST_AGENT_VERSION")),
		Model:      firstNonEmpty(agentModel, os.Getenv("AGENT_ATTEST_MODEL")),
		MCPServers: splitCSV(mcpServers),
	}
	dir := filepath.Join(root, ".agent-attest")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		fatal(err)
	}
	appendGitignore(root)
	if _, err := os.Stat(receipt.SessionPath(root)); err == nil {
		fatal(fmt.Errorf("session already initialized"))
	}
	var publicKey string
	sessionKeyPath := filepath.Join(dir, "private.key")
	if keyPath != "" {
		abs, err := filepath.Abs(keyPath)
		if err != nil {
			fatal(err)
		}
		privateKey, err := crypto.LoadPrivateKey(abs)
		if err != nil {
			fatal(err)
		}
		publicKey = base64.StdEncoding.EncodeToString(crypto.PublicKeyFromPrivate(privateKey))
		sessionKeyPath = abs
	} else {
		if _, err := os.Stat(sessionKeyPath); err == nil {
			fatal(fmt.Errorf("signing key already exists"))
		}
		kp, err := crypto.Generate()
		if err != nil {
			fatal(err)
		}
		if err := crypto.SavePrivateKey(sessionKeyPath, kp.Private); err != nil {
			fatal(err)
		}
		publicKey = kp.PublicKeyString()
	}
	hash, err := snapshot.HashWorkspace(root)
	if err != nil {
		fatal(err)
	}
	s := &receipt.Session{SpecVersion: receipt.SpecVersion, SessionID: fmt.Sprintf("session-%d", time.Now().UnixNano()), StartedAt: time.Now().UTC(), BaseGitCommit: gitCommit(root), InitialFSHash: hash, PrivateKeyPath: sessionKeyPath, Agent: agent, Steps: []receipt.ExecutionStep{}}
	if err := receipt.SaveSession(root, s); err != nil {
		fatal(err)
	}
	fmt.Printf("initialized session %s\npublic_key=%s\n", s.SessionID, publicKey)
}

func appendGitignore(root string) {
	path := filepath.Join(root, ".gitignore")
	data, _ := os.ReadFile(path)
	text := string(data)
	for _, line := range []string{".agent-attest/session.json", ".agent-attest/session.lock", ".agent-attest/private.key"} {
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
	if _, err := receipt.LoadSession(root); err != nil {
		fatal(err)
	}
	pre, err := snapshot.HashWorkspace(root)
	if err != nil {
		fatal(err)
	}
	start := time.Now().UTC()
	cmd := exec.Command(args[1], args[2:]...)
	cmd.Dir = root
	stdoutDigest, stderrDigest, runErr := runCapture(cmd)
	end := time.Now().UTC()
	post, err := snapshot.HashWorkspace(root)
	if err != nil {
		fatal(err)
	}
	details := map[string]any{"argv": args[1:]}
	var exitCode *int
	if cmd.ProcessState != nil {
		code := cmd.ProcessState.ExitCode()
		exitCode = &code
		if code == -1 {
			details["signal"] = cmd.ProcessState.String()
		}
	} else if runErr != nil {
		details["error"] = runErr.Error()
	}
	detailsJSON, _ := json.Marshal(details)
	step := receipt.ExecutionStep{SpecVersion: receipt.SpecVersion, Kind: receipt.StepCommand, StartedAt: start, EndedAt: end, DurationMS: end.Sub(start).Milliseconds(), PreFSHash: pre, PostFSHash: post, ExitCode: exitCode, StdoutSHA256: stdoutDigest, StderrSHA256: stderrDigest, Details: detailsJSON}
	if err := receipt.AppendStep(root, step); err != nil {
		fatal(err)
	}
	if cmd.ProcessState == nil {
		os.Exit(1)
	}
	code := cmd.ProcessState.ExitCode()
	if code < 0 {
		os.Exit(1)
	}
	os.Exit(code)
}

func runCapture(cmd *exec.Cmd) (string, string, error) {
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
	return hex.EncodeToString(sh.Sum(nil)), hex.EncodeToString(eh.Sum(nil)), runErr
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
	out := filepath.Join(root, ".agent-attest", "receipt.intoto.json")
	keyPath := ""
	agentName := ""
	agentVersion := ""
	agentModel := ""
	mcpServers := ""
	for i := 0; i < len(args); i++ {
		value := func() string {
			if i+1 >= len(args) {
				fatal(fmt.Errorf("%s requires a value", args[i]))
			}
			i++
			return args[i]
		}
		switch args[i] {
		case "--out":
			out = value()
		case "--key":
			keyPath = value()
		case "--agent-name":
			agentName = value()
		case "--agent-version":
			agentVersion = value()
		case "--model":
			agentModel = value()
		case "--mcp-servers":
			mcpServers = value()
		default:
			fatal(fmt.Errorf("unknown seal argument %q", args[i]))
		}
	}
	s, err := receipt.LoadSession(root)
	if err != nil {
		fatal(err)
	}
	if len(s.Steps) == 0 {
		fatal(fmt.Errorf("no steps recorded"))
	}
	if keyPath == "" {
		keyPath = os.Getenv("AGENT_ATTEST_SIGNING_KEY")
	}
	if keyPath == "" {
		keyPath = s.PrivateKeyPath
	} else if !filepath.IsAbs(keyPath) {
		abs, err := filepath.Abs(keyPath)
		if err != nil {
			fatal(err)
		}
		keyPath = abs
	}
	privateKey, err := crypto.LoadPrivateKey(keyPath)
	if err != nil {
		fatal(err)
	}
	publicKey := base64.StdEncoding.EncodeToString(crypto.PublicKeyFromPrivate(privateKey))
	agent := s.Agent
	agent.Name = firstNonEmpty(agentName, os.Getenv("AGENT_ATTEST_AGENT_NAME"), agent.Name, receipt.DefaultAgentName)
	agent.Version = firstNonEmpty(agentVersion, os.Getenv("AGENT_ATTEST_AGENT_VERSION"), agent.Version)
	agent.Model = firstNonEmpty(agentModel, os.Getenv("AGENT_ATTEST_MODEL"), agent.Model)
	if mcpServers != "" {
		agent.MCPServers = splitCSV(mcpServers)
	}
	for i := range s.Steps {
		leaf, err := receipt.StepLeafHash(s.Steps[i])
		if err != nil {
			fatal(err)
		}
		s.Steps[i].LeafHash = leaf
	}
	rootHash, err := receipt.MerkleRootForSteps(s.Steps)
	if err != nil {
		fatal(err)
	}
	finalHash, err := snapshot.HashWorkspace(root)
	if err != nil {
		fatal(err)
	}
	finalCommit := gitCommit(root)
	if finalCommit == "" {
		fatal(fmt.Errorf("cannot seal: repository has no HEAD commit"))
	}
	statement := receipt.NewStatement(s.SessionID, s.BaseGitCommit, finalCommit, finalHash, rootHash, s.Steps, agent, publicKey)
	envelope, err := receipt.SignStatement(privateKey, statement)
	if err != nil {
		fatal(err)
	}
	data, err := receipt.MarshalEnvelope(envelope)
	if err != nil {
		fatal(err)
	}
	data = append(data, '\n')
	if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
		fatal(err)
	}
	if err := os.WriteFile(out, data, 0o644); err != nil {
		fatal(err)
	}
	fmt.Println("sealed", out)
}

func cmdVerify(root string, args []string) {
	offline := false
	checkHead := false
	keyArg := ""
	var file string
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--offline":
			offline = true
		case "--check-head":
			checkHead = true
		case "--key":
			if i+1 >= len(args) {
				fatal(fmt.Errorf("--key requires a value"))
			}
			i++
			keyArg = args[i]
		default:
			if file == "" {
				file = args[i]
			}
		}
	}
	if file == "" {
		file = filepath.Join(root, ".agent-attest", "receipt.intoto.json")
	}
	data, err := os.ReadFile(file)
	if err != nil {
		fatal(err)
	}
	var statement *receipt.Statement
	if keyArg != "" {
		publicKey, keyErr := loadPublicKeyArg(keyArg)
		if keyErr != nil {
			fatal(keyErr)
		}
		statement, err = receipt.VerifyEnvelopeWithKey(data, publicKey)
	} else {
		statement, err = receipt.VerifyEnvelope(data)
	}
	if err != nil {
		if errors.Is(err, receipt.ErrTamperDetected) {
			fmt.Println(err)
		} else {
			fmt.Println("invalid attestation:", err)
		}
		os.Exit(1)
	}
	if statement == nil {
		fmt.Println("invalid attestation: nil statement")
		os.Exit(1)
	}
	if !offline {
		expected, ok := receipt.SubjectDigest(statement, receipt.SubjectTree, receipt.DigestSHA256)
		if !ok {
			fmt.Println("tamper detected: missing workspace-tree subject")
			os.Exit(1)
		}
		current, err := snapshot.HashWorkspace(root)
		if err != nil {
			fatal(err)
		}
		if current != expected {
			fmt.Println("tamper detected: workspace hash mismatch")
			os.Exit(1)
		}
	}
	if checkHead {
		expected, _ := receipt.SubjectDigest(statement, receipt.SubjectGit, receipt.DigestSHA1)
		current := gitCommit(root)
		if current != expected {
			fmt.Printf("warning: HEAD commit %s does not match attested commit %s\n", current, expected)
		}
	}
	fmt.Printf("verified: %d steps, merkle_root=%s\n", statement.Predicate.StepCount, statement.Predicate.MerkleRoot)
}

func loadPublicKeyArg(value string) (string, error) {
	trimmed := strings.TrimSpace(value)
	if data, err := os.ReadFile(trimmed); err == nil {
		return strings.TrimSpace(string(data)), nil
	}
	return trimmed, nil
}

func cmdInspect(root string, args []string) {
	file := filepath.Join(root, ".agent-attest", "receipt.intoto.json")
	if len(args) > 0 {
		file = args[0]
	}
	data, err := os.ReadFile(file)
	if err != nil {
		fatal(err)
	}
	statement, err := receipt.VerifyEnvelope(data)
	if err != nil {
		fatal(err)
	}
	fmt.Printf("%-4s %-10s %-8s %-10s %s\n", "SEQ", "KIND", "EXIT", "DURATION", "DETAIL")
	for _, s := range statement.Predicate.Steps {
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
	if !json.Valid([]byte(details)) {
		fatal(fmt.Errorf("details must be valid JSON"))
	}
	start := time.Now().UTC()
	step := receipt.ExecutionStep{SpecVersion: receipt.SpecVersion, Kind: kind, StartedAt: start, EndedAt: start, DurationMS: 0, Details: json.RawMessage(details)}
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
