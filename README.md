# agent-attest

[![CI](https://github.com/ghorhh-coder/agent-attest/actions/workflows/ci.yml/badge.svg)](https://github.com/ghorhh-coder/agent-attest/actions/workflows/ci.yml)
[![Go](https://img.shields.io/badge/Go-1.24+-00ADD8?logo=go&logoColor=white)](https://go.dev)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

`agent-attest` is an open-source in-toto/DSSE provenance bridge for coding-agent execution. It records commands run through `agent-attest exec` and MCP `tools/call` requests routed through the bundled proxy, binds them into a deterministic Merkle tree, and seals the session as an in-toto v1 Statement inside a DSSE v1.0 envelope.

It complements tools such as `gh attestation` and `cosign` by producing verifiable execution provenance for agent sessions; it does not replace artifact signing, SBOM generation, or policy enforcement.

## Architecture

```text
agent / developer
    │
    ├── agent-attest exec -- <command>     Go CLI
    │       ├── git-aware filesystem snapshot
    │       ├── streamed stdout/stderr digest
    │       └── .agent-attest/session.json
    │
    └── packages/mcp-proxy                  TypeScript stdio proxy
            ├── NDJSON framing
            ├── Content-Length framing
            └── MCP tools/call recorder
                    │
                    └── agent-attest seal
                            ├── Merkle root
                            ├── in-toto Statement payload
                            ├── DSSE PAE + Ed25519 signature
                            └── .intoto.json envelope
```

## Prerequisites

- Go 1.24+
- Node.js 22+
- Git

## Quickstart

```sh
go build -o agent-attest ./cmd/agent-attest
./agent-attest init \
  --agent-name "Claude Code" \
  --agent-version "2.x" \
  --model "claude-sonnet-4" \
  --mcp-servers "filesystem,bash"
./agent-attest exec -- go test ./...
./agent-attest seal
./agent-attest verify .agent-attest/receipt.intoto.json
./agent-attest inspect .agent-attest/receipt.intoto.json
```

Use `verify --offline receipt.intoto.json` to skip the current-workspace filesystem comparison, and `verify --check-head` to warn when `HEAD` differs from the attested commit.

## Building from source

```sh
git clone https://github.com/ghorhh-coder/agent-attest.git
cd agent-attest
go build -o agent-attest ./cmd/agent-attest
```

The MCP proxy is built separately:

```sh
cd packages/mcp-proxy
npm ci
npm run build
```

## Signing keys

By default, `init` generates an ephemeral Ed25519 key under `.agent-attest/private.key`. To use an external signer, provide a PEM Ed25519 key outside the agent-writable workspace:

```sh
./agent-attest init --key /secure/path/to/private.key
./agent-attest seal --key /secure/path/to/private.key
```

`AGENT_ATTEST_SIGNING_KEY` is used when `--key` is not provided. For `seal`, precedence is `--key`, then `AGENT_ATTEST_SIGNING_KEY`, then the session's recorded key path.

To verify origin rather than only integrity, keep the public key outside the workspace and run:

```sh
./agent-attest verify --key /secure/path/to/public.key .agent-attest/receipt.intoto.json
```

`--key` accepts a file containing a base64/hex Ed25519 public key or the key string itself.

## MCP proxy

Build the proxy and configure an MCP client to launch it instead of the downstream server:

```sh
cd packages/mcp-proxy
npm install
npm run build
node dist/index.js -- <downstream-mcp-command> [args...]
```

The proxy forwards JSON-RPC transparently in either NDJSON or `Content-Length` framing. Responses to `tools/call` requests are recorded through `agent-attest record`.

`agent-attest record` is intended for the trusted proxy only; the observed agent can invoke it directly, so record-produced steps are forgeable unless the deployment restricts who can call it.

## Security guarantees and limits

Receipts are tamper-evident in-toto/DSSE attestations for the recorded session, not tamper-proof. Without `verify --key`, verification proves internal consistency only: an agent running as the same OS user can read session state and private keys and rewrite them. Coverage is limited to commands run via `agent-attest exec` and MCP `tools/call` requests routed through the proxy; native agent tools that bypass those paths are not attested in v0.1.

Keep `.agent-attest/private.key`, `session.json`, and `session.lock` private. External signing keys must live outside the agent-writable workspace. The `.intoto.json` envelope can be shared for verification.

See `spec/RECEIPT-SPEC.md` for the formal DSSE/in-toto format, agent identity fields, and threat model.
