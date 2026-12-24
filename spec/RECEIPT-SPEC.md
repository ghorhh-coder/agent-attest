# Receipt Specification v0.1

## Scope

`agent-attest` produces a tamper-evident receipt for a sequence of execution steps. v0.1 supports two step kinds: `command` for wrapped process executions and `mcp_tool_call` for MCP `tools/call` invocations recorded by the proxy.

The Ed25519 key is ephemeral to the local session. A valid signature proves that the receipt payload is internally consistent with the recorded public key; it does not authenticate a stable human or organization identity.

## Canonical JSON

All signed and hashed JSON uses UTF-8 JSON with recursively sorted object keys, no insignificant whitespace, and standard JSON escaping. The signed payload is the canonical serialization of the receipt with the `signature` field omitted/empty. The signature is base64-encoded Ed25519 over those bytes.

## Execution step

Each step contains:

- `spec_version`: currently `0.1`
- `step_id` and `sequence`
- `kind`: `command` or `mcp_tool_call`
- UTC `started_at`, `ended_at`, and `duration_ms`
- For commands: `pre_fs_hash`, `post_fs_hash`, `exit_code`, and SHA-256 digests of streamed stdout/stderr
- For MCP calls: canonical `details` containing the JSON-RPC id, tool name, arguments, and response
- `leaf_hash`: SHA-256 over domain byte `0x00` followed by canonical step JSON

## Merkle tree

Leaf hashes are SHA-256(`0x00 || canonical_step_json`). Internal nodes are SHA-256(`0x01 || left_hash || right_hash`), where child hashes are decoded from hexadecimal. Odd final nodes are promoted unchanged to the next level. The receipt stores the root as lowercase hexadecimal.

## Filesystem hash

Workspace hashing is deterministic, sorted, and excludes `.git`, `.agent-attest`, session state, and files matched by `.gitignore` when gitignore support is enabled. File records include relative path, mode, size, and SHA-256 content digest.

## Verification

Verification independently recomputes every step leaf, rebuilds the Merkle root, verifies the signature over the canonical receipt payload, and optionally compares `final_fs_hash` with the current workspace. Any mismatch is a verification failure.

## Threat model

The receipt detects post-hoc modification of recorded steps and receipt fields when the original public key is retained. It does not prove that the agent behaved honestly before recording began, prevent an attacker who controls both session state and signing key from forging a new receipt, or establish long-term signer identity.
