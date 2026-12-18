# Sharable Security Scanner (`sharablework/scanner`)

A standalone security scanner for vibe-coded apps built on **Lovable, Bolt, v0, Replit, and Supabase** — built as a companion utility to [Sharable](https://sharable.work).

## What is inside

| Package / App | Role |
|---|---|
| `packages/app-ir` | Shared normalized `AppIR` schema, SSRF-hardened URL/bundle/sourcemap fetcher, GitHub & ZIP/folder ingestors, and Supabase SQL / `types.ts` / `config.toml` parsers |
| `packages/lovable` | Dedicated Lovable adapter: MCP client (`https://mcp.lovable.dev`) with strict read-only SQL guard + localhost OAuth for all Lovable plans, REST API client (`https://api.lovable.dev/v1`), live Postgres RLS introspection, and `FakeLovableServer` |
| `packages/scanner` | 3-layer rule engine (live URL/PostgREST zero-PII probes, static SQL/RLS/Edge Functions/client auth, live DB drift), A–F scoring, SARIF 2.1.0 / Markdown / JSON reporters, and HMAC-signed Sharable migration handoff tokens |
| `apps/api` | Stateless Hono API (local Node server + AWS Lambda handler in `src/lambda.ts`) |
| `apps/web` | Sharable-branded standalone web app built for **AWS Amplify** (`amplify.yml`) |
| `apps/cli` | Standalone CLI (`pnpm scan`) supporting live URLs, directories, ZIPs, GitHub repos, and `--lovable` (automatic localhost OAuth for Free & Pro accounts) |

## Run locally

```sh
pnpm install
FAKE_LOVABLE=1 pnpm dev   # API on http://localhost:4100 (with built-in demo & FakeLovableServer)
pnpm dev:web              # Web UI on http://localhost:5174
```

### CLI examples

```sh
pnpm scan https://my-app.lovable.app
pnpm scan owner/repo --format sarif --out report.sarif --fail-on high
pnpm scan --lovable                   # Free/Pro/Business/Enterprise via Lovable MCP
```

## Verify

```sh
pnpm test
pnpm typecheck
pnpm lint
pnpm build:web
```

## License

Licensed under the **Apache License 2.0** — see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE). Trademarks and brand assets are governed by [`TRADEMARKS.md`](TRADEMARKS.md). Contributions require agreeing to [`CLA.md`](CLA.md) (see [`CONTRIBUTING.md`](CONTRIBUTING.md)).
