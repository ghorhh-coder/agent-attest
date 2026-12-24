# agent-attest Receipt Specification v0.1

## Scope and coverage boundary

`agent-attest` emits an in-toto v1 Statement wrapped in a DSSE v1.0 envelope. The attestation covers only execution observed by `agent-attest`:

- commands run through `agent-attest exec -- <command> [args...]`
- MCP `tools/call` requests and responses routed through `packages/mcp-proxy`

Native coding-agent tools, file edits, shell calls, or MCP servers that bypass `agent-attest exec` and the MCP proxy are **not** covered in v0.1. The receipt is evidence for the recorded session, not a complete audit of everything the agent could do.

`agent-attest record` is a low-level session append command intended for the trusted MCP proxy. Because the observed agent can invoke the same CLI, `record`-produced steps are forgeable by the agent and must not be treated as trusted evidence unless the deployment ensures only the proxy can call it.

## Envelope format

The output file is a single DSSE v1.0 envelope JSON object:

```json
{"payloadType":"application/vnd.in-toto+json","payload":"<base64 in-toto Statement>","signatures":[{"keyid":"","sig":"<base64 Ed25519 signature>"}]}
```

- `payloadType` is `application/vnd.in-toto+json`.
- `payload` is the base64-encoded in-toto Statement bytes.
- `signatures` contains one Ed25519 signature over the DSSE Pre-Authentication Encoding (PAE) of the payload.

The default output path is `.agent-attest/receipt.intoto.json`.

## DSSE PAE construction

The signed bytes are not the raw payload. They are:

```text
PAE("DSSEv1", payloadType, payloadBody) =
  "DSSEv1" SP LEN(payloadType) SP payloadType SP LEN(payloadBody) SP payloadBody
```

Where `SP` is a single ASCII space and `LEN` is the decimal byte length rendered as ASCII. The Ed25519 signature is computed over those PAE bytes and base64-encoded into `signatures[0].sig`.

## in-toto Statement v1

The decoded payload is an in-toto Statement:

```json
{
  "_type": "https://in-toto.io/Statement/v1",
  "subject": [
    {"name": "git-commit", "digest": {"sha1": "<final_git_commit>"}},
    {"name": "workspace-tree", "digest": {"sha256": "<final_fs_hash>"}}
  ],
  "predicateType": "https://agent-attest.dev/execution-receipt/v0.1",
  "predicate": {
    "agent": {
      "attest_tool": "agent-attest",
      "attest_version": "0.1.0",
      "observed_agent": {"name": "unknown", "version": "<version>"},
      "model": "<model>",
      "mcp_servers": ["filesystem", "bash"]
    },
    "session_id": "<session id>",
    "base_git_commit": "<base commit or empty>",
    "merkle_root": "<hex merkle root or empty>",
    "step_count": 0,
    "steps": [],
    "signer": {"algorithm": "Ed25519", "public_key": "<base64 Ed25519 public key>"}
  }
}
```

`predicate.agent` binds which agent the receipt claims to observe:

- `attest_tool` / `attest_version` identify `agent-attest` itself.
- `observed_agent.name` defaults to `unknown`; it is not hardcoded to a specific coding agent.
- `observed_agent.version`, `model`, and `mcp_servers` are optional metadata.

Identity is supplied at `init` and may be overridden at `seal`:

```sh
agent-attest init \
  --agent-name "Claude Code" \
  --agent-version "2.x" \
  --model "claude-sonnet-4" \
  --mcp-servers "filesystem,bash"
```

`AGENT_ATTEST_AGENT_NAME`, `AGENT_ATTEST_AGENT_VERSION`, and `AGENT_ATTEST_MODEL` are fallback environment variables. `--mcp-servers` is comma-separated.

`predicate.signer.public_key` is included inside the signed payload so the receipt is self-contained for integrity verification. It is not, by itself, proof of origin.

## Execution steps

`predicate.steps` contains canonical `ExecutionStep` records from the session ledger:

- `command` steps include pre/post workspace hashes, streamed stdout/stderr SHA-256 digests, timing, and argv details. `exit_code` is omitted when the command fails to start; it is `-1` with signal details when the process is killed by a signal.
- `mcp_tool_call` steps include JSON-RPC id, tool name, arguments, response, and timing.

Each step leaf hash is `SHA-256(0x00 || canonical_step_json)`. Internal Merkle nodes are `SHA-256(0x01 || left_hash || right_hash)` with odd nodes promoted. `predicate.merkle_root` is the lowercase hex root.

`seal` requires at least one recorded step and a repository `HEAD` commit.

## Workspace hashing

Workspace hashing is deterministic. In a Git repository it hashes exactly the file set reported by `git ls-files -co --exclude-standard -z`, so `.gitignore` rules including `**`, negations, nested files, and directory patterns are handled by Git. `.git` and the entire `.agent-attest` directory are always excluded. If Git is unavailable or the root is not a repository, hashing falls back to a deterministic filesystem walker that still excludes `.git` and `.agent-attest`.

File records include relative path, mode, size, and SHA-256 content digest. This is O(worktree) per hash; incremental hashing is future work.

## Session locking

`.agent-attest/session.json` updates are serialized by an advisory `O_EXCL` lockfile at `.agent-attest/session.lock` containing the holder PID. The lock is removed on normal exit; a lock older than 60 seconds is treated as stale after a crash. The lock prevents concurrent `exec`/`record` processes from losing or corrupting appended steps, but it is not a security boundary.

## Signing keys

`agent-attest init` generates an ephemeral Ed25519 key under `.agent-attest/private.key` by default. External keys are supported:

```sh
agent-attest init --key /secure/path/to/private.key
agent-attest seal --key /secure/path/to/private.key
```

`AGENT_ATTEST_SIGNING_KEY` is used when `--key` is not provided. For `seal`, precedence is `--key`, then `AGENT_ATTEST_SIGNING_KEY`, then the session's recorded key path. External keys must be PEM-encoded Ed25519 private keys in the same format produced by `agent-attest` and must live outside the agent-writable workspace so the agent cannot trivially replace the signer.

## Verification

`agent-attest verify <receipt.intoto.json>`:

1. Decodes the DSSE envelope and base64 payload.
2. Parses the in-toto Statement and checks `_type`, `predicateType`, subjects, agent metadata, and step count.
3. Recomputes DSSE PAE and verifies the Ed25519 signature. By default it verifies against `predicate.signer.public_key`; with `--key <pubkey-file-or-base64>` it verifies against that key and rejects the receipt if it does not match the embedded signer key.
4. Recomputes every step leaf hash and the Merkle root from `predicate.steps`.
5. Checks that `subject[git-commit].digest.sha1` and `subject[workspace-tree].digest.sha256` are well-formed.
6. Unless `--offline` is passed, compares `subject[workspace-tree].digest.sha256` to the current workspace hash.
7. With `--check-head`, compares the `git-commit` subject digest to current `git rev-parse HEAD` and warns on mismatch without failing.

`agent-attest inspect` verifies the envelope signature and Merkle root, then prints the recorded steps.

Without `--key`, `verify` proves integrity only: the payload, steps, hashes, subjects, and signature are internally consistent. It does **not** prove origin, because an agent running as the same OS user can read session state and private keys and rewrite them. Receipts are tamper-evident, not tamper-proof.

## Threat model

The envelope detects modification of the payload, steps, hashes, subjects, or signature after sealing. With an external key held outside the agent-writable workspace and supplied via `verify --key`, a verifier can also check that the attestation was produced by that key.

Limitations:

- Only commands run via `agent-attest exec` and MCP `tools/call` requests routed through the proxy are attested.
- Native agent tools that bypass the CLI and proxy are outside the coverage boundary.
- `agent-attest record` is forgeable by the observed agent and exists for the trusted MCP proxy only.
- An attacker who controls both the session state and the signing key can forge a new self-consistent attestation.
- Filesystem hashing is deterministic but not a complete semantic proof that a command behaved honestly; it records workspace state around the command.
- The ephemeral default key proves internal consistency, not stable signer identity.
