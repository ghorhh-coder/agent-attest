# agent-attest

`agent-attest` is an open-source in-toto/DSSE provenance bridge for coding-agent execution. It records commands run through `agent-attest exec` and MCP `tools/call` requests routed through the bundled proxy, binds them into a deterministic Merkle tree, and seals the session as an in-toto v1 Statement inside a DSSE v1.0 envelope.

It complements tools such as `gh attestation` and `cosign` by producing verifiable execution provenance for agent sessions; it does not replace artifact signing, SBOM generation, or policy enforcement.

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
                            ├── in-toto Statement payload
                            ├── DSSE PAE + Ed25519 signature
                            └── .intoto.jsonl envelope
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
./agent-attest verify .agent-attest/receipt.intoto.jsonl
./agent-attest inspect .agent-attest/receipt.intoto.jsonl
```

Use `verify --offline receipt.intoto.jsonl` to skip the current-workspace filesystem comparison.

## Signing keys

By default, `init` generates an ephemeral Ed25519 key under `.agent-attest/private.key`. To use an external signer, provide a PEM Ed25519 key outside the agent-writable workspace:

```sh
./agent-attest init --key /secure/path/to/private.key
./agent-attest seal --key /secure/path/to/private.key
```

`AGENT_ATTEST_SIGNING_KEY` is used when `--key` is not provided. For `seal`, precedence is `--key`, then `AGENT_ATTEST_SIGNING_KEY`, then the session's recorded key path.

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

Receipts are tamper-evident in-toto/DSSE attestations for the recorded session. Coverage is limited to commands run via `agent-attest exec` and MCP `tools/call` requests routed through the proxy; native agent tools that bypass those paths are not attested in v0.1.

Keep `.agent-attest/private.key` and `session.json` private. External signing keys must live outside the agent-writable workspace. The `.intoto.jsonl` envelope can be shared for verification.

See `spec/RECEIPT-SPEC.md` for the formal DSSE/in-toto format and threat model.
