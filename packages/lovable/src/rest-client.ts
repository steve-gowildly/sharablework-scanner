export const DEFAULT_LOVABLE_API_URL = 'https://api.lovable.dev';
export const DEFAULT_LOVABLE_API_VERSION = '2026-09-11';

export interface LovableRestConfig {
	/** Workspace API key (`lov_…`, Business/Enterprise) or OAuth access token. */
	apiKey?: string;
	oauthToken?: string;
	baseUrl?: string;
	apiVersion?: string;
	fetch?: typeof fetch;
	maxRetries?: number;
}

export class LovableApiError extends Error {
	constructor(
		readonly status: number,
		readonly type: string,
		message: string,
		readonly requestId?: string,
	) {
		super(message);
		this.name = 'LovableApiError';
	}
}

export interface LovableWorkspace {
	id: string;
	name: string;
	plan?: string;
}

export interface LovableProject {
	id: string;
	name: string;
	workspace_id?: string;
	visibility?: string;
	published_url?: string;
	preview_url?: string;
	editor_url?: string;
	updated_at?: string;
}

export interface LovableSecurityFinding {
	id: string;
	severity: string;
	title: string;
	description?: string;
	category?: string;
	status?: string;
}

interface PaginatedResponse<T> {
	data: T[];
	pagination?: { has_more?: boolean; next_cursor?: string | null };
}

/**
 * Typed REST client for `https://api.lovable.dev/v1` (Business & Enterprise).
 * Supports workspace fleet inventory, collaborators, publish settings, and Lovable security scan findings.
 */
export class LovableRestClient {
	private readonly baseUrl: string;
	private readonly apiVersion: string;
	private readonly f: typeof fetch;
	private readonly maxRetries: number;

	constructor(private readonly config: LovableRestConfig) {
		if (!config.apiKey && !config.oauthToken) {
			throw new Error('LovableRestClient requires either apiKey or oauthToken.');
		}
		this.baseUrl = (config.baseUrl ?? DEFAULT_LOVABLE_API_URL).replace(/\/$/, '');
		this.apiVersion = config.apiVersion ?? DEFAULT_LOVABLE_API_VERSION;
		this.f = config.fetch ?? fetch;
		this.maxRetries = config.maxRetries ?? 3;
	}

	private async request<T>(
		method: string,
		path: string,
		query?: Record<string, string | number | undefined>,
	): Promise<T> {
		const url = new URL(`${this.baseUrl}${path}`);
		if (query) {
			for (const [k, v] of Object.entries(query)) {
				if (v !== undefined) url.searchParams.set(k, String(v));
			}
		}

		const headers: Record<string, string> = {
			accept: 'application/json',
			'Lovable-Version': this.apiVersion,
			'user-agent': 'SharableSecurityScanner/0.1',
		};
		if (this.config.apiKey) headers['Lovable-API-Key'] = this.config.apiKey;
		else if (this.config.oauthToken) headers.authorization = `Bearer ${this.config.oauthToken}`;

		let attempt = 0;
		for (;;) {
			const res = await this.f(url.toString(), { method, headers });
			if ((res.status === 429 || res.status === 503) && attempt < this.maxRetries) {
				attempt++;
				const retryAfter = Number(res.headers.get('retry-after'));
				const delayMs = Number.isFinite(retryAfter) && retryAfter > 0 ? retryAfter * 1000 : 250 * 2 ** attempt;
				await new Promise((resolve) => setTimeout(resolve, Math.min(delayMs, 5_000)));
				continue;
			}
			const text = await res.text();
			const json = text ? (JSON.parse(text) as Record<string, unknown>) : undefined;
			if (!res.ok) {
				throw new LovableApiError(
					res.status,
					String(json?.type ?? 'api_error'),
					String(json?.detail ?? json?.title ?? `Lovable API answered ${res.status}`),
					typeof json?.request_id === 'string' ? json.request_id : undefined,
				);
			}
			return (json ?? {}) as T;
		}
	}

	private async paginate<T>(path: string, query: Record<string, string | number | undefined> = {}): Promise<T[]> {
		const items: T[] = [];
		let cursor: string | undefined;
		for (let page = 0; page < 50; page++) {
			const res = await this.request<PaginatedResponse<T>>('GET', path, { ...query, limit: 100, cursor });
			items.push(...(res.data ?? []));
			if (!res.pagination?.has_more || !res.pagination.next_cursor) break;
			cursor = res.pagination.next_cursor;
		}
		return items;
	}

	listWorkspaces(): Promise<LovableWorkspace[]> {
		return this.paginate<LovableWorkspace>('/v1/workspaces');
	}

	listProjects(workspaceId?: string): Promise<LovableProject[]> {
		return this.paginate<LovableProject>('/v1/projects', workspaceId ? { workspace_id: workspaceId } : {});
	}

	getProject(projectId: string): Promise<LovableProject> {
		return this.request<LovableProject>('GET', `/v1/projects/${encodeURIComponent(projectId)}`);
	}

	listProjectCollaborators(projectId: string): Promise<Record<string, unknown>[]> {
		return this.paginate<Record<string, unknown>>(`/v1/projects/${encodeURIComponent(projectId)}/collaborators`);
	}

	listSecurityScans(projectId: string): Promise<Record<string, unknown>[]> {
		return this.paginate<Record<string, unknown>>(`/v1/projects/${encodeURIComponent(projectId)}/security-scans`);
	}

	listSecurityScanFindings(projectId: string, scanId: string): Promise<LovableSecurityFinding[]> {
		return this.paginate<LovableSecurityFinding>(
			`/v1/projects/${encodeURIComponent(projectId)}/security-scans/${encodeURIComponent(scanId)}/findings`,
		);
	}

	getWorkspaceSecurityInsights(workspaceId: string): Promise<Record<string, unknown>> {
		return this.request<Record<string, unknown>>(
			'GET',
			`/v1/workspaces/${encodeURIComponent(workspaceId)}/security-insights`,
		);
	}
}
