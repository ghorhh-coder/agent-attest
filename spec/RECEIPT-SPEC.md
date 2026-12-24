# agent-attest Receipt Specification v0.1

## Scope and coverage boundary

`agent-attest` emits an in-toto v1 Statement wrapped in a DSSE v1.0 envelope. The attestation covers only execution observed by `agent-attest`:

- commands run through `agent-attest exec -- <command> [args...]`
- MCP `tools/call` requests and responses routed through `packages/mcp-proxy`

Native coding-agent tools, file edits, shell calls, or MCP servers that bypass `agent-attest exec` and the MCP proxy are **not** covered in v0.1. The receipt is evidence for the recorded session, not a complete audit of everything the agent could do.

## Envelope format

The output file is JSON Lines containing exactly one DSSE v1.0 envelope object:

```json
{"payloadType":"application/vnd.in-toto+json","payload":"<base64 in-toto Statement>","signatures":[{"keyid":"","sig":"<base64 Ed25519 signature>"}]}
```

- `payloadType` is `application/vnd.in-toto+json`.
- `payload` is the base64-encoded in-toto Statement bytes.
- `signatures` contains one Ed25519 signature over the DSSE Pre-Authentication Encoding (PAE) of the payload.

The default output path is `.agent-attest/receipt.intoto.jsonl`. The `.jsonl` extension keeps the artifact line-oriented for tooling; v0.1 emits exactly one envelope line per sealed session.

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
    "agent": {"name": "agent-attest", "version": "0.1.0"},
    "session_id": "<session id>",
    "base_git_commit": "<base commit or empty>",
    "merkle_root": "<hex merkle root or empty>",
    "step_count": 0,
    "steps": [],
    "signer": {"algorithm": "Ed25519", "public_key": "<base64 Ed25519 public key>"}
  }
}
```

`predicate.signer.public_key` is included inside the signed payload so the receipt is self-contained for offline verification. It identifies the key used for this session; it is not a stable organizational identity unless an external key is managed accordingly.

## Execution steps

`predicate.steps` contains the same canonical `ExecutionStep` records used by the session ledger:

- `command` steps include pre/post workspace hashes, exit code, streamed stdout/stderr SHA-256 digests, timing, and argv details.
- `mcp_tool_call` steps include JSON-RPC id, tool name, arguments, response, and timing.

Each step leaf hash is `SHA-256(0x00 || canonical_step_json)`. Internal Merkle nodes are `SHA-256(0x01 || left_hash || right_hash)` with odd nodes promoted. `predicate.merkle_root` is the lowercase hex root, or empty for zero steps.

## Signing keys

`agent-attest init` generates an ephemeral Ed25519 key under `.agent-attest/private.key` by default. External keys are supported:

```sh
agent-attest init --key /secure/path/to/private.key
agent-attest seal --key /secure/path/to/private.key
```

`AGENT_ATTEST_SIGNING_KEY` is used when `--key` is not provided. For `seal`, precedence is `--key`, then `AGENT_ATTEST_SIGNING_KEY`, then the session's recorded key path. External keys must be PEM-encoded Ed25519 private keys in the same format produced by `agent-attest` and must live outside the agent-writable workspace so the agent cannot replace the signer.

## Verification

`agent-attest verify <receipt.intoto.jsonl>`:

1. Decodes the single DSSE envelope and base64 payload.
2. Parses the in-toto Statement and checks `_type`, `predicateType`, subjects, agent metadata, and step count.
3. Recomputes DSSE PAE and verifies the Ed25519 signature against `predicate.signer.public_key`.
4. Recomputes every step leaf hash and the Merkle root from `predicate.steps`.
5. Checks that `subject[git-commit].digest.sha1` and `subject[workspace-tree].digest.sha256` are well-formed.
6. Unless `--offline` is passed, compares `subject[workspace-tree].digest.sha256` to the current workspace hash.

`agent-attest inspect` parses the same envelope without requiring signature validity and prints the recorded steps.

## Threat model

The envelope detects modification of the payload, steps, hashes, subjects, or signature after sealing. With an external key held outside the workspace, a verifier can also check that the attestation was produced by that key.

Limitations:

- Only commands run via `agent-attest exec` and MCP `tools/call` requests routed through the proxy are attested.
- Native agent tools that bypass the CLI and proxy are outside the coverage boundary.
- An attacker who controls both the session state and the signing key can forge a new self-consistent attestation.
- Filesystem hashing is deterministic but not a complete semantic proof that a command behaved honestly; it records workspace state around the command.
- The ephemeral default key proves internal consistency, not stable signer identity.
