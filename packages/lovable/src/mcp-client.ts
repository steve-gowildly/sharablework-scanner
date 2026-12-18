import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { buildLiveDatabaseInfo, INTROSPECTION_QUERIES, type LiveIntrospectionRows } from './introspection.ts';
import { assertReadOnlySql } from './sql-guard.ts';

export const DEFAULT_LOVABLE_MCP_URL = 'https://mcp.lovable.dev';

export interface LovableMcpConfig {
	/** OAuth access token (all plans, including Free & Pro via CLI localhost OAuth) or Lovable-API-Key (Business+). */
	oauthToken?: string;
	apiKey?: string;
	url?: string;
}

export interface LovableMcpProject {
	id: string;
	name: string;
	workspaceId?: string;
	editorUrl?: string;
	previewUrl?: string;
	screenshotUrl?: string;
}

/** Extract parsed JSON or text from a standard MCP `callTool` response. */
function parseToolPayload(result: unknown): unknown {
	const r = result as {
		structuredContent?: unknown;
		content?: { type?: string; text?: string }[];
		isError?: boolean;
	};
	if (r.isError) {
		const msg =
			r.content
				?.map((c) => c.text)
				.filter(Boolean)
				.join('\n') || 'Lovable MCP tool returned an error.';
		throw new Error(msg);
	}
	if (r.structuredContent !== undefined) return r.structuredContent;
	const text = r.content
		?.filter((c) => c.type === 'text' && typeof c.text === 'string')
		.map((c) => c.text as string)
		.join('\n')
		.trim();
	if (!text) return null;
	try {
		return JSON.parse(text);
	} catch {
		return text;
	}
}

/**
 * Typed client for the official Lovable MCP server (`https://mcp.lovable.dev`).
 * Provides read-only source file inspection, project metadata, connectors, and strictly read-only SQL introspection.
 */
export class LovableMcpClient {
	private readonly client: Client;
	private readonly transport: StreamableHTTPClientTransport;
	private connectPromise: Promise<void> | null = null;

	constructor(config: LovableMcpConfig) {
		if (!config.oauthToken && !config.apiKey) {
			throw new Error('LovableMcpClient requires either oauthToken or apiKey.');
		}
		const headers: Record<string, string> = {};
		if (config.apiKey) headers['Lovable-API-Key'] = config.apiKey;
		else if (config.oauthToken) headers.authorization = `Bearer ${config.oauthToken}`;

		this.client = new Client({ name: 'sharable-security-scanner', version: '0.1.0' }, { capabilities: {} });
		this.transport = new StreamableHTTPClientTransport(new URL(config.url ?? DEFAULT_LOVABLE_MCP_URL), {
			requestInit: { headers },
		});
	}

	async connect(): Promise<void> {
		if (!this.connectPromise) {
			this.connectPromise = this.client.connect(this.transport).catch((err) => {
				this.connectPromise = null;
				throw err;
			});
		}
		await this.connectPromise;
	}

	async close(): Promise<void> {
		if (!this.connectPromise) return;
		this.connectPromise = null;
		await this.client.close();
	}

	private async call(name: string, args: Record<string, unknown> = {}): Promise<unknown> {
		await this.connect();
		const res = await this.client.callTool({ name, arguments: args });
		return parseToolPayload(res);
	}

	async listWorkspaces(): Promise<{ id: string; name: string; plan?: string }[]> {
		const raw = (await this.call('list_workspaces')) as
			| { workspaces?: { id: string; name: string; plan?: string }[] }
			| { id: string; name: string; plan?: string }[];
		return Array.isArray(raw) ? raw : (raw?.workspaces ?? []);
	}

	async listProjects(workspaceId?: string): Promise<LovableMcpProject[]> {
		const raw = (await this.call('list_projects', workspaceId ? { workspace_id: workspaceId } : {})) as
			| { projects?: Record<string, unknown>[] }
			| Record<string, unknown>[];
		const list = Array.isArray(raw) ? raw : (raw?.projects ?? []);
		return list.map((p) => ({
			id: String(p.id ?? p.project_id ?? ''),
			name: String(p.name ?? p.title ?? ''),
			workspaceId: p.workspace_id ? String(p.workspace_id) : undefined,
			editorUrl: p.editor_url ? String(p.editor_url) : undefined,
			previewUrl: p.preview_url ? String(p.preview_url) : undefined,
			screenshotUrl: p.screenshot_url ? String(p.screenshot_url) : undefined,
		}));
	}

	async getProject(projectId: string): Promise<LovableMcpProject> {
		const p = (await this.call('get_project', { project_id: projectId })) as Record<string, unknown>;
		return {
			id: String(p?.id ?? projectId),
			name: String(p?.name ?? p?.title ?? projectId),
			workspaceId: p?.workspace_id ? String(p.workspace_id) : undefined,
			editorUrl: p?.editor_url ? String(p.editor_url) : undefined,
			previewUrl: p?.preview_url ? String(p.preview_url) : undefined,
			screenshotUrl: p?.screenshot_url ? String(p.screenshot_url) : undefined,
		};
	}

	async listAllSourceFiles(projectId: string, maxPages = 10): Promise<string[]> {
		const paths: string[] = [];
		let cursor: string | undefined;
		for (let page = 0; page < maxPages; page++) {
			const res = (await this.call('list_source_code_files', {
				project_id: projectId,
				...(cursor ? { cursor } : {}),
			})) as { files?: (string | { path: string })[]; next_cursor?: string; has_more?: boolean } | string[];
			if (Array.isArray(res)) {
				paths.push(...res);
				break;
			}
			for (const entry of res?.files ?? []) {
				paths.push(typeof entry === 'string' ? entry : entry.path);
			}
			if (!res?.has_more || !res?.next_cursor) break;
			cursor = res.next_cursor;
		}
		return paths;
	}

	async readSourceFile(projectId: string, path: string): Promise<string> {
		const res = await this.call('read_source_code_file', { project_id: projectId, path });
		if (typeof res === 'string') return res;
		const obj = res as { content?: string; text?: string };
		return obj?.content ?? obj?.text ?? '';
	}

	async getDatabaseStatus(projectId: string): Promise<{ enabled: boolean }> {
		const res = (await this.call('get_database_status', { project_id: projectId })) as {
			enabled?: boolean;
			status?: string;
		};
		return { enabled: Boolean(res?.enabled || res?.status === 'enabled' || res?.status === 'active') };
	}

	/** Strictly read-only wrapper around Lovable MCP `query_database`. */
	async queryReadOnlySql(projectId: string, sql: string): Promise<Record<string, unknown>[]> {
		const safeSql = assertReadOnlySql(sql);
		const res = (await this.call('query_database', { project_id: projectId, query: safeSql })) as
			| { rows?: Record<string, unknown>[] }
			| Record<string, unknown>[];
		if (Array.isArray(res)) return res;
		return res?.rows ?? [];
	}

	async listConnectors(workspaceId?: string): Promise<string[]> {
		try {
			const res = (await this.call('list_connectors', workspaceId ? { workspace_id: workspaceId } : {})) as
				| { connectors?: { name?: string; id?: string; enabled?: boolean }[] }
				| { name?: string; id?: string; enabled?: boolean }[];
			const list = Array.isArray(res) ? res : (res?.connectors ?? []);
			return list
				.filter((c) => c.enabled !== false)
				.map((c) => String(c.name ?? c.id ?? ''))
				.filter(Boolean);
		} catch {
			return [];
		}
	}

	/** Run the full read-only Postgres introspection suite against a Lovable Cloud database. */
	async introspectDatabase(projectId: string) {
		const status = await this.getDatabaseStatus(projectId);
		if (!status.enabled) return undefined;

		const rows: LiveIntrospectionRows = {};
		const entries = Object.entries(INTROSPECTION_QUERIES) as [keyof LiveIntrospectionRows, string][];
		const results = await Promise.allSettled(
			entries.map(async ([key, sql]) => {
				const r = await this.queryReadOnlySql(projectId, sql);
				return [key, r] as const;
			}),
		);
		for (const r of results) {
			if (r.status === 'fulfilled') {
				rows[r.value[0]] = r.value[1];
			}
		}
		return buildLiveDatabaseInfo(rows);
	}
}
