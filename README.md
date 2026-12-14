# `shipmcp-cli`

> Audit MCP servers for production readiness, generate multi-client MCP configs, and scaffold MIT-licensed TypeScript starters in under a second. Zero external runtime dependencies.

[![CI](https://github.com/iiotedge/shipmcp-cli/actions/workflows/ci.yml/badge.svg)](https://github.com/iiotedge/shipmcp-cli/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](./LICENSE)
[![Node.js](https://img.shields.io/badge/node-%3E%3D24.0.0-brightgreen.svg)](https://nodejs.org)

![ShipMCP Live Demo](./assets/shipmcp-demo-x-clip.gif)

---

## Quick Start

```bash
# 1. Audit any MCP project or client config (0–100 score)
npx shipmcp-cli doctor

# Auto-apply safe, non-destructive fixes (.gitignore, .env.example, SHIPMCP_REMEDIATION.md)
npx shipmcp-cli doctor --fix

# Or probe a live remote MCP server endpoint (add --auth-token for live tools/list poisoning inspection)
npx shipmcp-cli doctor --probe https://my-mcp.fly.dev/mcp --auth-token "$MCP_TOKEN" --format html > audit-report.html

# Pin a cryptographic SHA-256 tool manifest lockfile and verify against rug-pull / schema drift
npx shipmcp-cli lock
npx shipmcp-cli doctor --verify-lock

# Run a local MCP Security Gateway Proxy in front of a remote MCP server
npx shipmcp-cli proxy --upstream https://my-mcp.fly.dev/mcp --verify-lock ./shipmcp-lock.json --client-token "$LOCAL_TOKEN"

# Scan workspace & client configs for shadow MCP servers, unpinned npx/uvx, shell wrappers & plaintext secrets
npx shipmcp-cli inventory --strict

# Run ShipMCP itself as a read-only stdio MCP server (for Claude, Cursor, VS Code & Antigravity)
npx -y shipmcp-cli mcp

# 2. Generate MCP config for Cursor, Claude Desktop, Claude Code, VS Code, or Antigravity
npx shipmcp-cli config --client cursor --transport http --name my-mcp --url https://my-mcp.fly.dev/mcp

# 3. Scaffold a minimal MIT stdio MCP server
npx shipmcp-cli init my-mcp-server

# 4. Generate a hardened MCP server from an OpenAPI 3.0/3.1 JSON or YAML spec
npx shipmcp-cli generate --openapi ./openapi.yaml --out ./generated-mcp
```

---

## Commands

### `shipmcp doctor [targetDir] [--config <path>] [--probe <url>] [--auth-token <token>] [--verify-lock [lockPath]] [--fix] [--format text|json|sarif|html] [--json]`

Scans your MCP server codebase and client configurations across OWASP MCP & CWE security controls (`CWE-20`, `CWE-22`, `CWE-78`, `CWE-89`, `CWE-200`, `CWE-284`, `CWE-287`, `CWE-306`, `CWE-345`, `CWE-400`, `CWE-693`, `CWE-770`, `CWE-798`, `CWE-918`, `CWE-1007`) and emits `Grade A+..F`, **SARIF 2.1.0** (`--format sarif`), or a standalone **HTML Compliance Certificate** (`--format html`):

1. **Transport & Healthcheck (`OWASP-MCP-01`):** Checks for `StreamableHTTPServerTransport` + `/healthz` vs `StdioServerTransport`-only.
2. **Secret Hygiene (`CWE-798` / `CWE-200`):** Scans `.ts`, `.js`, `.json`, and un-ignored `.env` files for hardcoded `sk_`, `polar_`, `ghp_`, and `Bearer` tokens, and ensures `.gitignore` covers `.env`.
3. **Auth, Monetization & OAuth RFC 8707 (`CWE-306` / `CWE-287` / `OWASP-MCP-01`):** Verifies authentication / license middleware on remote HTTP endpoints, checks RFC 8707 `audience` / `resource` indicator binding for OAuth/JWKS auth, and warns on unauthenticated open Dynamic Client Registration (`DCR`).
4. **Rate Limiting & Timeouts (`CWE-770` / `CWE-400`):** Checks for sliding-window rate limiting and `AbortSignal.timeout` / `AbortController` on outbound `fetch` or `axios` calls.
5. **SSRF, SQL, Path Traversal, Shell, Tool-Poisoning, Annotations & MCP App CSP (`CWE-918` / `CWE-89` / `CWE-22` / `CWE-78` / `CWE-20` / `CWE-284` / `CWE-693` / `CWE-1007`):** Flags unguarded dynamic `fetch(url)`, raw `.query(sql)`, uncontained filesystem path operations (`fs.*(path.join/resolve)`), shell-invoking `exec`/`eval`, hidden Unicode / `<IMPORTANT>` prompt-override tool poisoning, unvalidated tool schemas, missing outbound PII/injection response scrubbing, missing `ToolAnnotations` (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`), and permissive `ui://` MCP App `Content-Security-Policy` wildcards (`*`, `unsafe-eval`, `unsafe-inline`).
6. **Client Config Validation & Lockfile Verification (`CWE-345`):** Validates JSON syntax, warns on relative command paths (`./...`), non-TLS remote `http://` URLs, and plaintext secrets inside `env`. With `--verify-lock [lockPath]`, verifies local or live `--probe` tools against `shipmcp-lock.json` (`supply-chain-manifest-drift`).

When passed `--fix`, `shipmcp doctor --fix` applies safe, non-destructive, idempotent remediations without modifying your `.ts`/`.js` application code:
- Creates or updates `.gitignore` to exclude `.env` and `.env.*` (while preserving `!.env.example`).
- Creates `.env.example` documenting `TRANSPORT_MODE`, `PORT`, `POLAR_ORGANIZATION_ID`, `RATE_LIMIT_MAX`, `RATE_LIMIT_WINDOW_MS`, and `ALLOWED_ORIGINS`.
- Generates `SHIPMCP_REMEDIATION.md` with an actionable checklist for any remaining code-level warnings or failures.

When passed `--probe <url>`, `shipmcp doctor --probe <url> [--auth-token <token>] [--format json|sarif|html]` runs live remote security & readiness probes against the endpoint (`HTTPS` transport, `/healthz` reachability & `<800ms` latency, unauthenticated `/mcp` gate, invalid token/license rejection, `OPTIONS` CORS origin reflection, rate-limit headers, `X-Powered-By` / `nosniff` header hygiene, RFC 9728 OAuth discovery, and RFC 8707 `resource` / DCR inspection when RFC 9728 metadata exists), plus authenticated `initialize` → `tools/list` live tool-poisoning (`CWE-1007`), schema (`CWE-20`), and context-window token-bloat (`OWASP-MCP-06`, warning above `2500` estimated tokens) inspection when `--auth-token` is provided.

- **Exit code `0`**: Zero `FAIL` findings (CI-friendly with `--json`).
- **Exit code `1`**: One or more `FAIL` findings.

### `shipmcp mcp [--root <dir>] [--allow-local] [--allow-outside-root]`

Starts a zero-dependency, read-only **MCP stdio server** exposing four security and configuration tools (all annotated with `readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`):

- `audit_repo` — Audits a local MCP repository (`targetDir`, optional `configPath`, `json` or `sarif` `2.1.0` output), confined to `--root` (`CWE-22` traversal protection).
- `probe_endpoint` — Audits a remote MCP HTTPS endpoint for TLS, `401` gates, CORS hygiene, rate limits, RFC 9728 / RFC 8707 metadata, and live `tools/list` poisoning (SSRF-guarded unless `--allow-local`).
- `generate_config` — Generates read-only client configs for Claude Desktop, Claude Code, Cursor, VS Code, and Antigravity without modifying files on disk.
- `verify_lock` — Verifies SHA-256 `shipmcp-lock.json` integrity locally or against a remote `--probe` URL.

#### Connect from AI Clients

**Claude Code (CLI):**
```bash
claude mcp add shipmcp -- npx -y shipmcp-cli mcp
```

**Claude Desktop (`claude_desktop_config.json`), Cursor (`.cursor/mcp.json`), Claude Code (`.mcp.json`), & Antigravity (`~/.gemini/antigravity/mcp_config.json`):**
```json
{
  "mcpServers": {
    "shipmcp": {
      "command": "npx",
      "args": ["-y", "shipmcp-cli", "mcp"]
    }
  }
}
```

**VS Code (`.vscode/mcp.json`):**
```json
{
  "servers": {
    "shipmcp": {
      "type": "stdio",
      "command": "npx",
      "args": ["-y", "shipmcp-cli", "mcp"]
    }
  }
}
```

> Registry & marketplace manifests (`server.json` for the Official MCP Registry, `smithery.yaml`, and `glama.json`) are included at the package root.

### `shipmcp lock [targetDir] [--probe <url>] [--auth-token <token>] [--out <file>] [--json]`

Generates a deterministic canonical SHA-256 tool manifest lockfile (`shipmcp-lock.json` by default) from local `.ts`/`.js`/`.py` tool registrations or a live Streamable HTTP MCP server (`--probe`), including `estimatedTokens` and `verboseTools` (>500 tokens per tool). Pair with `shipmcp doctor --verify-lock` in CI/CD or `shipmcp proxy --verify-lock` at runtime to detect unauthorized tool additions, removals, or description/schema mutations (`CWE-345` / `OWASP-MCP-03`).

### `shipmcp proxy --upstream <https-url> [--port 8787] [--host 127.0.0.1] [--auth-token <upstream-bearer>] [--client-token <local-bearer>] [--verify-lock <lock.json>] [--max-response-chars 32768] [--max-repeats 5] [--allow-local]`

Runs a local MCP Security Gateway Proxy (`/healthz` and `/mcp`) in front of a remote Streamable HTTP MCP server:

- **SSRF Upstream Validation:** Blocks `http://`, private/RFC1918, loopback, cloud metadata (`169.254.169.254`), and internal hostnames unless `--allow-local` is explicitly passed.
- **Local Client Auth Gate:** Enforces optional `--client-token` (`401 Unauthorized` when missing or invalid) without leaking it to upstream.
- **Rug-Pull Fail-Closed Lock Verification (`-32001 TOOL_MANIFEST_RUG_PULL`):** Verifies upstream `tools/list` responses against `--verify-lock` SHA-256 manifest.
- **Inbound CWE-1007 & Prototype Pollution Filter:** Blocks `tools/call` payloads containing `<IMPORTANT>` / prompt-override directives, zero-width or bidi Unicode, or `__proto__`.
- **Agent Loop Breaker (`-32002 AGENT_LOOP_DETECTED`):** Blocks per-caller identical consecutive `tools/call` invocations exceeding `--max-repeats`.
- **Response Size Cap:** Truncates oversized `tools/call` text outputs to `--max-response-chars`.

### `shipmcp inventory [targetDir] [--config <path>] [--no-system] [--format text|json|html] [--json] [--strict]`

Scans workspace client configs (`.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, plus repeatable `--config <path>`) and OS-level client configs (`claude-desktop`, `antigravity` unless `--no-system` is set) to list every configured MCP server and flag:

- Unpinned `npx` / `uvx` packages (`@latest` or missing immutable `@version` / `==version`)
- Dangerous shell wrappers (`sh -c`, `bash -c`, `cmd /c`)
- Relative command/script paths (`./...`, `../...`)
- Non-local unencrypted `http://` URLs
- Plaintext secrets inside `env` or `headers`

Use `--strict` to exit with code `1` whenever any `FAIL` / high-risk server or malformed config is found, and `--format html` for an XSS-safe standalone HTML inventory report.

### `shipmcp config --client <target> --transport <stdio|http> [options]`

Generates clean JSON or safely merges (`--write` with `.bak` backup) for:

- `claude-desktop`
- `claude-code` (`.mcp.json` + prints `claude mcp add` CLI command)
- `cursor` (`.cursor/mcp.json`)
- `vscode` (`.vscode/mcp.json` using `"servers"` schema)
- `antigravity` (`~/.gemini/antigravity/mcp_config.json`)

Options: `--name <srv>`, `--url <url>`, `--cmd <cmd>`, `--write`, `--out <path>`.

### `shipmcp init [dir] [--name <srv>] [--force]`

Scaffolds a minimal MIT-licensed TypeScript `stdio` MCP starter (`package.json`, `tsconfig.json`, `src/index.ts` with a Zod-validated `ping` tool, `.gitignore`, `README.md`).

### `shipmcp generate --openapi <path-or-https-url> [--out <dir>] [--name <srv>] [--base-url <url>] [--force] [--json]`

Zero-dependency OpenAPI 3.0 / 3.1 (JSON or YAML) to Hardened MCP scaffold generator:

- Resolves local `$ref` pointers (`#/components/schemas/...`, `#/components/parameters/...`) and extracts `GET`, `POST`, `PUT`, `PATCH`, `DELETE` operations.
- Generates Zod-validated MCP tools in `src/generated-tools.ts` with `encodeURIComponent` path params, `URLSearchParams` query params, JSON request bodies, and `UPSTREAM_API_KEY` env-based `Bearer` auth.
- Routes every outbound HTTP call through `src/ssrf-guard.ts` (blocking loopback, RFC1918, CGNAT, link-local, `169.254.169.254`, `::1`, `fc00:`, `fe80:`, `::ffff:`, DNS rebinding, embedded credentials, enforcing `AbortSignal.timeout(10_000)` and a `2 MB` payload cap).
- Scaffolds `package.json`, `tsconfig.json`, `.gitignore`, `.env.example`, `src/index.ts`, and `README.md` that pass `shipmcp doctor` with zero `FAIL`s.

---

## Need Production Monetization & Security Out of the Box?

**ShipMCP Pro** turns a local MCP prototype into a monetized, cloud-ready SaaS or agency deliverable in 30 minutes instead of 30 hours:

- Dual transport (`StdioServerTransport` + remote `StreamableHTTPServerTransport` + `/healthz`)
- Drop-in **Polar.sh** license key validation, TTL cache, grace window, and usage metering
- Sliding-window rate limiter + structured JSON audit logger with automatic secret redaction
- Hardened SSRF proxy (DNS/IPv4/IPv6/redirect guards) + read-only SQL guard
- 3 plug-and-play tool packs + `Dockerfile`, `fly.toml`, `railway.toml` + `Agent-Rules-Pack`

Learn more at **[https://shipmcp.org/#pricing](https://shipmcp.org/#pricing)**.

---

## License

MIT — see [LICENSE](./LICENSE).
