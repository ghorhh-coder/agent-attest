# agent-attest

`agent-attest` is a v0.1 cryptographic proof-of-execution engine for coding agents. It records command and MCP tool executions, hashes workspace state before and after each command, builds a deterministic Merkle tree, and emits a signed JSON receipt.

## Architecture

```text
agent / developer
    │
    ├── agent-attest exec -- <command>     Go CLI
    │       ├── filesystem snapshot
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
                            ├── canonical JSON receipt
                            └── Ed25519 signature
```

## Prerequisites

- Go 1.24+
- Node.js 22+
- Git

## Quickstart

```sh
go build -o agent-attest ./cmd/agent-attest
./agent-attest init
./agent-attest exec -- go test ./...
./agent-attest seal
./agent-attest verify .agent-attest/receipt.json
./agent-attest inspect .agent-attest/receipt.json
```

Use `verify --offline receipt.json` to skip the current-workspace filesystem comparison.

## MCP proxy

Build the proxy and configure an MCP client to launch it instead of the downstream server:

```sh
cd packages/mcp-proxy
npm install
npm run build
node dist/index.js -- <downstream-mcp-command> [args...]
```

The proxy forwards JSON-RPC transparently in either NDJSON or `Content-Length` framing. Responses to `tools/call` requests are recorded through `agent-attest record`.

## Security guarantees and limits

Receipts are tamper-evident: modifying a step, hash, timestamp, or signature payload should make verification fail. The v0.1 signer key is ephemeral, so the receipt proves consistency but not stable signer identity. Keep `.agent-attest/private.key` and `session.json` private; `receipt.json` can be shared for verification.

See `spec/RECEIPT-SPEC.md` for the formal format.
