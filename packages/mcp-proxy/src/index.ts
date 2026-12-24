import { spawn, type ChildProcessByStdio } from 'node:child_process';
import { StringDecoder } from 'node:string_decoder';
import type { Readable, Writable } from 'node:stream';

interface JsonRpcMessage {
  jsonrpc?: string;
  id?: string | number | null;
  method?: string;
  params?: unknown;
  result?: unknown;
  error?: unknown;
}

interface PendingRequest {
  method: string;
  params: unknown;
  started: number;
}

const args = process.argv.slice(2);
const separator = args.indexOf('--');
if (separator < 0 || separator === args.length - 1) {
  console.error('usage: node dist/index.js -- <downstream-mcp-command> [args...]');
  process.exit(2);
}

const downstreamArgs = args.slice(separator + 1);
const [command, ...commandArgs] = downstreamArgs;
const child: ChildProcessByStdio<Writable, Readable, null> = spawn(command, commandArgs, {
  stdio: ['pipe', 'pipe', 'inherit'],
  windowsHide: true,
});

const pending = new Map<string | number, PendingRequest>();
const encoder = new TextEncoder();

function encodeLsp(message: JsonRpcMessage): string {
  const body = JSON.stringify(message);
  return `Content-Length: ${encoder.encode(body).byteLength}\r\n\r\n${body}`;
}

function observeRequest(message: JsonRpcMessage): void {
  if (message.method && message.id !== undefined && message.id !== null) {
    pending.set(message.id, { method: message.method, params: message.params, started: Date.now() });
  }
}

const recorders = new Set<ReturnType<typeof spawn>>();

function recordToolCall(id: string | number, request: PendingRequest, response: JsonRpcMessage): void {
  if (request.method !== 'tools/call') return;
  const params = request.params as { name?: string; arguments?: unknown } | undefined;
  const payload = JSON.stringify({
    kind: 'mcp_tool_call',
    jsonrpc_id: id,
    tool: params?.name ?? null,
    arguments: params?.arguments ?? null,
    response: response.result ?? response.error ?? null,
  });
  const executable = process.env.AGENT_ATTEST_BIN ?? 'agent-attest';
  const agent = spawn(executable, ['record', '--kind', 'mcp_tool_call', '--details', payload], {
    stdio: 'ignore',
    windowsHide: true,
  });
  agent.on('error', (error) => {
    console.error('agent-attest recorder failed:', error);
    recorders.delete(agent);
  });
  agent.on('exit', (code) => {
    if (code !== 0) console.error(`agent-attest recorder exited with code ${code}`);
    recorders.delete(agent);
  });
  recorders.add(agent);
}

function handleResponse(message: JsonRpcMessage): void {
  if (message.id !== undefined && message.id !== null) {
    const request = pending.get(message.id);
    if (request) {
      recordToolCall(message.id, request, message);
      pending.delete(message.id);
    }
  }
}

type Frame = { format: 'lsp' | 'ndjson'; message: JsonRpcMessage; raw: string };

class StreamParser {
  private buffer = '';
  private contentLength: number | null = null;

  constructor(private readonly onFrame: (frame: Frame) => void) {}

  push(chunk: string): void {
    this.buffer += chunk;
    this.drain();
  }

  private drain(): void {
    while (true) {
      if (this.contentLength !== null) {
        if (this.buffer.length < this.contentLength) return;
        const body = this.buffer.slice(0, this.contentLength);
        this.buffer = this.buffer.slice(this.contentLength);
        this.contentLength = null;
        this.emit('lsp', body);
        continue;
      }
      const headerEnd = this.buffer.indexOf('\r\n\r\n');
      if (headerEnd >= 0) {
        const header = this.buffer.slice(0, headerEnd);
        const match = /^Content-Length:\s*(\d+)\s*$/im.exec(header);
        if (!match) {
          this.buffer = this.buffer.slice(headerEnd + 4);
          continue;
        }
        this.contentLength = Number(match[1]);
        this.buffer = this.buffer.slice(headerEnd + 4);
        continue;
      }
      const newline = this.buffer.indexOf('\n');
      if (newline < 0) return;
      const line = this.buffer.slice(0, newline).replace(/\r$/, '');
      this.buffer = this.buffer.slice(newline + 1);
      if (!line.trim()) continue;
      this.emit('ndjson', line);
    }
  }

  private emit(format: 'lsp' | 'ndjson', body: string): void {
    try {
      this.onFrame({ format, message: JSON.parse(body) as JsonRpcMessage, raw: body });
    } catch (error) {
      console.error('agent-attest proxy JSON-RPC parse error:', error);
    }
  }
}

const clientParser = new StreamParser((frame) => {
  observeRequest(frame.message);
  child.stdin.write(frame.format === 'lsp' ? encodeLsp(frame.message) : `${frame.raw}\n`);
});

const serverParser = new StreamParser((frame) => {
  handleResponse(frame.message);
  process.stdout.write(frame.format === 'lsp' ? encodeLsp(frame.message) : `${frame.raw}\n`);
});

const inputDecoder = new StringDecoder('utf8');
const outputDecoder = new StringDecoder('utf8');
process.stdin.on('data', (chunk: Buffer) => clientParser.push(inputDecoder.write(chunk)));
process.stdin.on('end', () => child.stdin.end());
child.stdout.on('data', (chunk: Buffer) => serverParser.push(outputDecoder.write(chunk)));
child.stdout.on('end', () => process.stdout.end());

child.on('exit', (code) => {
  const finish = () => process.exit(code ?? 0);
  if (recorders.size === 0) { finish(); return; }
  const timer = setTimeout(finish, 5_000);
  const check = setInterval(() => {
    if (recorders.size === 0) { clearInterval(check); clearTimeout(timer); finish(); }
  }, 25);
});
child.on('error', (error) => {
  console.error('agent-attest proxy failed to start downstream server:', error);
  process.exit(1);
});
process.on('SIGINT', () => child.kill());
process.on('SIGTERM', () => child.kill());
