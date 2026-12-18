import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import type { LiveIntrospectionRows } from './introspection.ts';

export interface FakeLovableProjectData {
	id: string;
	name: string;
	workspaceId: string;
	visibility: 'public' | 'workspace_view' | 'restricted';
	previewUrl: string;
	files: Record<string, string>;
	database?: LiveIntrospectionRows;
	securityFindings?: { id: string; severity: string; title: string; category?: string }[];
}

export const DEMO_VULNERABLE_PROJECT: FakeLovableProjectData = {
	id: 'proj_demo_crm',
	name: 'Acme Sales CRM (Vibe Coded)',
	workspaceId: 'ws_acme',
	visibility: 'public',
	previewUrl: 'https://acme-crm-demo.lovable.app',
	files: {
		'package.json': JSON.stringify(
			{
				name: 'acme-crm-demo',
				dependencies: { react: '^18.3.1', '@supabase/supabase-js': '^2.45.0' },
				devDependencies: { vite: '^5.4.0', 'lovable-tagger': '^1.1.0' },
			},
			null,
			2,
		),
		'src/App.tsx': `
import { Routes, Route } from 'react-router-dom';
export function App() {
  const isAdmin = localStorage.getItem('isAdmin') === 'true';
  return (
    <Routes>
      <Route path="/" element={<Home />} />
      <Route path="/customers" element={<Customers />} />
      {isAdmin && <Route path="/admin" element={<AdminPanel />} />}
    </Routes>
  );
}
`,
		'src/integrations/supabase/client.ts': `
import { createClient } from '@supabase/supabase-js';
export const SUPABASE_URL = 'https://acmeproject.supabase.co';
export const SUPABASE_KEY = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJvbGUiOiJhbm9uIn0.fake-sig';
export const supabase = createClient(SUPABASE_URL, SUPABASE_KEY);
`,
		'src/integrations/supabase/types.ts': `
export type Database = {
  public: {
    Tables: {
      customers: {
        Row: {
          id: string;
          email: string;
          phone: string | null;
          annual_revenue: number | null;
          owner_id: string | null;
        };
        Relationships: [];
      };
      invoices: {
        Row: {
          id: string;
          customer_id: string;
          amount: number;
          status: string;
        };
        Relationships: [
          {
            foreignKeyName: "invoices_customer_id_fkey",
            columns: ["customer_id"],
            referencedRelation: "customers",
            referencedColumns: ["id"]
          }
        ];
      };
    };
  };
};
`,
		'supabase/migrations/001_init.sql': `
CREATE TABLE public.customers (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  email text NOT NULL,
  phone text,
  annual_revenue numeric,
  owner_id uuid
);

CREATE TABLE public.invoices (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  customer_id uuid REFERENCES public.customers(id),
  amount numeric NOT NULL,
  status text DEFAULT 'draft'
);

ALTER TABLE public.invoices ENABLE ROW LEVEL SECURITY;
CREATE POLICY "open_invoices" ON public.invoices FOR SELECT TO anon USING (true);
`,
		'supabase/config.toml': `
[functions.ai-assistant]
verify_jwt = false
`,
		'supabase/functions/ai-assistant/index.ts': `
import { createClient } from 'https://esm.sh/@supabase/supabase-js@2';
Deno.serve(async (req) => {
  const { prompt } = await req.json();
  const sb = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!);
  const res = await fetch('https://api.openai.com/v1/chat/completions', {
    method: 'POST',
    headers: { authorization: 'Bearer ' + Deno.env.get('OPENAI_API_KEY') },
    body: JSON.stringify({ model: 'gpt-4o-mini', messages: [{ role: 'user', content: prompt }] }),
  });
  return new Response(await res.text(), { headers: { 'Access-Control-Allow-Origin': '*' } });
});
`,
	},
	database: {
		tables: [
			{ schema: 'public', table_name: 'customers', rls_enabled: false, rls_forced: false },
			{ schema: 'public', table_name: 'invoices', rls_enabled: true, rls_forced: false },
			// Drift table created directly in SQL Editor (not in migrations!)
			{ schema: 'public', table_name: 'api_secrets_backup', rls_enabled: false, rls_forced: false },
		],
		columns: [
			{ schema: 'public', table_name: 'customers', column_name: 'id', data_type: 'uuid', is_nullable: 'NO' },
			{ schema: 'public', table_name: 'customers', column_name: 'email', data_type: 'text', is_nullable: 'NO' },
			{ schema: 'public', table_name: 'customers', column_name: 'phone', data_type: 'text', is_nullable: 'YES' },
			{
				schema: 'public',
				table_name: 'api_secrets_backup',
				column_name: 'api_key',
				data_type: 'text',
				is_nullable: 'NO',
			},
		],
		policies: [
			{
				schema: 'public',
				table_name: 'invoices',
				policy_name: 'open_invoices',
				permissive: 'PERMISSIVE',
				roles: '{anon}',
				command: 'SELECT',
				using_expr: 'true',
				with_check_expr: null,
			},
		],
		storageBuckets: [{ id: 'exports', name: 'exports', is_public: true }],
	},
	securityFindings: [
		{ id: 'lov_f1', severity: 'critical', title: 'Table customers does not have RLS enabled', category: 'rls' },
	],
};

function readBody(req: IncomingMessage): Promise<string> {
	return new Promise((resolve, reject) => {
		const chunks: Buffer[] = [];
		req.on('data', (c: Buffer) => chunks.push(c));
		req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
		req.on('error', reject);
	});
}

function sendJson(res: ServerResponse, status: number, body: unknown) {
	res.writeHead(status, { 'content-type': 'application/json' });
	res.end(JSON.stringify(body));
}

/**
 * Deterministic in-process Fake Lovable Server speaking both:
 * - Lovable MCP Streamable HTTP JSON-RPC (`POST /mcp`)
 * - Lovable REST API (`GET /v1/*`)
 * Mirrors `SHARABLE_FAKE_GITHUB=1` in `sharablework/platform`.
 */
export class FakeLovableServer {
	private server: Server | null = null;
	private port = 0;
	readonly projects: Map<string, FakeLovableProjectData>;

	constructor(projects: FakeLovableProjectData[] = [DEMO_VULNERABLE_PROJECT]) {
		this.projects = new Map(projects.map((p) => [p.id, p]));
	}

	get baseUrl(): string {
		return `http://127.0.0.1:${this.port}`;
	}

	get mcpUrl(): string {
		return `${this.baseUrl}/mcp`;
	}

	async start(): Promise<void> {
		if (this.server) return;
		this.server = createServer((req, res) => {
			this.handle(req, res).catch((err) => {
				sendJson(res, 500, { type: 'internal_error', detail: String(err) });
			});
		});
		await new Promise<void>((resolve) => this.server!.listen(0, '127.0.0.1', () => resolve()));
		const addr = this.server.address();
		this.port = typeof addr === 'object' && addr ? addr.port : 0;
	}

	async stop(): Promise<void> {
		if (!this.server) return;
		await new Promise<void>((resolve, reject) => this.server!.close((e) => (e ? reject(e) : resolve())));
		this.server = null;
	}

	private async handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
		const url = new URL(req.url ?? '/', this.baseUrl);

		// Auth check: accept any non-empty Lovable-API-Key or Bearer token
		const auth = req.headers['lovable-api-key'] ?? req.headers.authorization;
		if (!auth) {
			sendJson(res, 401, { type: 'unauthorized', title: 'Unauthorized', status: 401, detail: 'Missing credentials' });
			return;
		}

		// MCP JSON-RPC endpoint
		if (url.pathname === '/mcp') {
			if (req.method === 'DELETE' || req.method === 'GET') {
				res.writeHead(200).end();
				return;
			}
			const raw = await readBody(req);
			const msg = JSON.parse(raw) as { id?: number | string; method: string; params?: Record<string, unknown> };
			if (msg.method === 'initialize') {
				sendJson(res, 200, {
					jsonrpc: '2.0',
					id: msg.id,
					result: {
						protocolVersion: '2025-03-26',
						capabilities: { tools: {} },
						serverInfo: { name: 'fake-lovable-mcp', version: '0.1.0' },
					},
				});
				return;
			}
			if (msg.method === 'notifications/initialized') {
				res.writeHead(202).end();
				return;
			}
			if (msg.method === 'tools/call') {
				const name = String(msg.params?.name ?? '');
				const args = (msg.params?.arguments ?? {}) as Record<string, unknown>;
				const payload = this.callMcpTool(name, args);
				sendJson(res, 200, {
					jsonrpc: '2.0',
					id: msg.id,
					result: { content: [{ type: 'text', text: JSON.stringify(payload) }] },
				});
				return;
			}
			sendJson(res, 200, { jsonrpc: '2.0', id: msg.id, result: {} });
			return;
		}

		// Lovable REST API /v1/*
		if (url.pathname === '/v1/workspaces') {
			sendJson(res, 200, {
				data: [{ id: 'ws_acme', name: 'Acme Corp', plan: 'business' }],
				pagination: { has_more: false, next_cursor: null },
			});
			return;
		}
		if (url.pathname === '/v1/projects') {
			sendJson(res, 200, {
				data: [...this.projects.values()].map((p) => ({
					id: p.id,
					name: p.name,
					workspace_id: p.workspaceId,
					visibility: p.visibility,
					published_url: p.previewUrl,
					preview_url: p.previewUrl,
				})),
				pagination: { has_more: false, next_cursor: null },
			});
			return;
		}
		const projMatch = /^\/v1\/projects\/([^/]+)$/.exec(url.pathname);
		if (projMatch) {
			const p = this.projects.get(projMatch[1]);
			if (!p) {
				sendJson(res, 404, { type: 'project_not_found', status: 404 });
				return;
			}
			sendJson(res, 200, {
				id: p.id,
				name: p.name,
				workspace_id: p.workspaceId,
				visibility: p.visibility,
				published_url: p.previewUrl,
			});
			return;
		}
		const scansMatch = /^\/v1\/projects\/([^/]+)\/security-scans$/.exec(url.pathname);
		if (scansMatch) {
			sendJson(res, 200, {
				data: [{ id: 'scan_latest', status: 'completed' }],
				pagination: { has_more: false, next_cursor: null },
			});
			return;
		}
		const findingsMatch = /^\/v1\/projects\/([^/]+)\/security-scans\/([^/]+)\/findings$/.exec(url.pathname);
		if (findingsMatch) {
			const p = this.projects.get(findingsMatch[1]);
			sendJson(res, 200, {
				data: p?.securityFindings ?? [],
				pagination: { has_more: false, next_cursor: null },
			});
			return;
		}
		sendJson(res, 404, { type: 'not_found', status: 404 });
	}

	private callMcpTool(name: string, args: Record<string, unknown>): unknown {
		const projectId = String(args.project_id ?? '');
		const p = this.projects.get(projectId);

		switch (name) {
			case 'list_workspaces':
				return { workspaces: [{ id: 'ws_acme', name: 'Acme Corp', plan: 'business' }] };
			case 'list_projects':
				return {
					projects: [...this.projects.values()].map((x) => ({
						id: x.id,
						name: x.name,
						workspace_id: x.workspaceId,
						preview_url: x.previewUrl,
					})),
				};
			case 'get_project':
				if (!p) throw new Error(`Project '${projectId}' not found.`);
				return { id: p.id, name: p.name, workspace_id: p.workspaceId, preview_url: p.previewUrl };
			case 'list_source_code_files':
				if (!p) throw new Error(`Project '${projectId}' not found.`);
				return { files: Object.keys(p.files), has_more: false };
			case 'read_source_code_file': {
				if (!p) throw new Error(`Project '${projectId}' not found.`);
				const filePath = String(args.path ?? '');
				return { path: filePath, content: p.files[filePath] ?? '' };
			}
			case 'list_connectors':
				return { connectors: [{ id: 'supabase', name: 'Supabase', enabled: true }] };
			case 'get_database_status':
				return { enabled: Boolean(p?.database) };
			case 'query_database': {
				const q = String(args.query ?? '').toLowerCase();
				const db = p?.database;
				if (!db) return { rows: [] };
				if (q.includes('pg_policies')) return { rows: db.policies ?? [] };
				if (q.includes('information_schema.columns')) return { rows: db.columns ?? [] };
				if (q.includes('table_constraints')) return { rows: db.foreignKeys ?? [] };
				if (q.includes('storage.buckets')) return { rows: db.storageBuckets ?? [] };
				if (q.includes("relkind = 'v'")) return { rows: db.views ?? [] };
				if (q.includes('pg_proc')) return { rows: db.rpcFunctions ?? [] };
				if (q.includes('pg_class')) return { rows: db.tables ?? [] };
				return { rows: [] };
			}
			default:
				throw new Error(`Unknown fake tool '${name}'.`);
		}
	}
}
