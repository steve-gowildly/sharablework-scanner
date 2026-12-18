import {
	type AppIR,
	type DnsLookupFn,
	ingestGitHubRepo,
	ingestUrl,
	ingestZip,
	SsrfBlockedError,
} from '@sharable/app-ir';
import {
	DEFAULT_LOVABLE_MCP_URL,
	DEMO_VULNERABLE_PROJECT,
	ingestLovableProject,
	LovableMcpClient,
} from '@sharable/lovable';
import { createMigrationHandoffToken, formatMarkdown, formatSarif, scanAppIR } from '@sharable/scanner';
import { Hono } from 'hono';
import { cors } from 'hono/cors';
import { z } from 'zod';
import { SlidingWindowLimiter } from './rate-limit.ts';
import { MemoryReportStore, type ReportStore } from './store.ts';

export interface ScannerAppOptions {
	store?: ReportStore;
	/** Secret used to HMAC-sign `app.sharable.work/migrate?handoff=…` tokens. */
	handoffSecret?: string;
	/** Base URL of Sharable Studio for the "Port & Secure in Sharable" CTA. */
	sharableAppUrl?: string;
	/** Allowed CORS origin for the Amplify frontend (defaults to `*` in local dev). */
	webOrigin?: string;
	/** Optional override for Lovable MCP URL (used by FAKE_LOVABLE=1 or tests). */
	lovableMcpUrl?: string;
	/** Injectable fetch/dns for offline tests. */
	fetch?: typeof fetch;
	dnsLookup?: DnsLookupFn;
	/** Rate limit: requests per minute per IP. Default 20. */
	rateLimitPerMinute?: number;
	/** Report retention TTL in milliseconds. Default 7 days. */
	reportTtlMs?: number;
}

const UrlScanInput = z.object({
	url: z.string().trim().min(3).max(2048),
});

const GitHubScanInput = z.object({
	repo: z.string().trim().min(3).max(300),
	branch: z.string().trim().min(1).max(120).optional(),
	token: z.string().trim().min(1).max(400).optional(),
});

const LovableScanInput = z.object({
	apiKey: z.string().trim().min(1).max(400).optional(),
	oauthToken: z.string().trim().min(1).max(2000).optional(),
	projectId: z.string().trim().min(1).max(200).optional(),
	workspaceId: z.string().trim().min(1).max(200).optional(),
});

const MAX_ZIP_BYTES = 20 * 1024 * 1024;

export function createScannerApp(opts: ScannerAppOptions = {}): Hono {
	const store = opts.store ?? new MemoryReportStore();
	const handoffSecret = opts.handoffSecret ?? process.env.HANDOFF_SECRET ?? 'dev-handoff-secret-change-in-prod';
	const sharableAppUrl = (opts.sharableAppUrl ?? process.env.SHARABLE_APP_URL ?? 'https://app.sharable.work').replace(
		/\/$/,
		'',
	);
	const reportTtlMs = opts.reportTtlMs ?? 7 * 24 * 60 * 60 * 1000;
	const limiter = new SlidingWindowLimiter(opts.rateLimitPerMinute ?? 20, 60_000);

	const app = new Hono();

	app.use(
		'/api/*',
		cors({
			origin: opts.webOrigin ?? process.env.SCANNER_WEB_ORIGIN ?? '*',
			allowMethods: ['GET', 'POST', 'OPTIONS'],
			allowHeaders: ['Content-Type', 'Authorization'],
		}),
	);

	// Rate limit write/scan endpoints
	app.use('/api/scan/*', async (c, next) => {
		const ip = c.req.header('x-forwarded-for')?.split(',')[0]?.trim() ?? c.req.header('cf-connecting-ip') ?? 'local';
		const decision = limiter.check(ip);
		if (!decision.allowed) {
			c.header('Retry-After', String(decision.retryAfterSeconds));
			return c.json(
				{ error: 'rate_limited', message: `Too many scans. Try again in ${decision.retryAfterSeconds}s.` },
				429,
			);
		}
		await next();
	});

	const finalizeScan = async (ir: AppIR, enablePassiveBackendProbes = true) => {
		const report = await scanAppIR(ir, {
			enablePassiveBackendProbes,
			fetch: opts.fetch,
			dnsLookup: opts.dnsLookup,
		});
		const token = createMigrationHandoffToken(ir, report, handoffSecret);
		const handoffUrl = `${sharableAppUrl}/migrate?handoff=${encodeURIComponent(token)}`;
		const now = Date.now();
		await store.put({
			report,
			handoffUrl,
			createdAt: now,
			expiresAt: now + reportTtlMs,
		});
		return { report, sharePath: `/r/${report.id}`, handoffUrl };
	};

	app.get('/api/health', (c) => c.json({ ok: true, service: 'sharable-security-scanner', version: '0.1.0' }));

	// 1. Passive Live URL Scan
	app.post('/api/scan/url', async (c) => {
		const parsed = UrlScanInput.safeParse(await c.req.json().catch(() => null));
		if (!parsed.success) {
			return c.json({ error: 'invalid_request', message: 'Provide a valid http(s) URL to scan.' }, 400);
		}
		try {
			const ir = await ingestUrl(parsed.data.url, { fetch: opts.fetch, dnsLookup: opts.dnsLookup });
			return c.json(await finalizeScan(ir, true));
		} catch (err) {
			if (err instanceof SsrfBlockedError) {
				return c.json({ error: 'blocked_url', message: err.message }, 400);
			}
			return c.json(
				{ error: 'scan_failed', message: err instanceof Error ? err.message : 'Unable to scan that URL.' },
				502,
			);
		}
	});

	// 2. GitHub Repository Scan
	app.post('/api/scan/github', async (c) => {
		const parsed = GitHubScanInput.safeParse(await c.req.json().catch(() => null));
		if (!parsed.success) {
			return c.json({ error: 'invalid_request', message: 'Provide a GitHub repository (owner/repo or URL).' }, 400);
		}
		try {
			const ir = await ingestGitHubRepo(parsed.data.repo, {
				branch: parsed.data.branch,
				token: parsed.data.token,
				fetch: opts.fetch,
			});
			return c.json(await finalizeScan(ir, true));
		} catch (err) {
			return c.json(
				{ error: 'scan_failed', message: err instanceof Error ? err.message : 'Unable to scan GitHub repository.' },
				400,
			);
		}
	});

	// 3. ZIP Codebase Export Scan
	app.post('/api/scan/zip', async (c) => {
		const ct = c.req.header('content-type') ?? '';
		let bytes: Uint8Array;
		let filename = 'project.zip';
		try {
			if (ct.includes('multipart/form-data')) {
				const form = await c.req.formData();
				const file = form.get('file');
				if (!(file instanceof File)) {
					return c.json({ error: 'invalid_request', message: 'Attach a .zip file in field "file".' }, 400);
				}
				if (file.size > MAX_ZIP_BYTES) {
					return c.json({ error: 'too_large', message: 'ZIP archive exceeds 20 MB limit.' }, 413);
				}
				filename = file.name || filename;
				bytes = new Uint8Array(await file.arrayBuffer());
			} else {
				const buf = await c.req.arrayBuffer();
				if (buf.byteLength === 0 || buf.byteLength > MAX_ZIP_BYTES) {
					return c.json({ error: 'invalid_request', message: 'Provide a ZIP body up to 20 MB.' }, 400);
				}
				bytes = new Uint8Array(buf);
			}
			const ir = ingestZip(bytes, filename);
			return c.json(await finalizeScan(ir, false));
		} catch (err) {
			return c.json(
				{ error: 'scan_failed', message: err instanceof Error ? err.message : 'Unable to extract ZIP archive.' },
				400,
			);
		}
	});

	// 4. Lovable MCP Scan (lists projects if projectId is omitted, or runs full 3-layer scan on projectId)
	app.post('/api/scan/lovable', async (c) => {
		const parsed = LovableScanInput.safeParse(await c.req.json().catch(() => null));
		if (!parsed.success) {
			return c.json({ error: 'invalid_request', message: 'Invalid Lovable scan payload.' }, 400);
		}
		const { apiKey, oauthToken, projectId, workspaceId } = parsed.data;
		if (!apiKey && !oauthToken) {
			return c.json({ error: 'unauthorized', message: 'Provide a Lovable API key or OAuth token.' }, 401);
		}
		const mcp = new LovableMcpClient({
			apiKey,
			oauthToken,
			url: opts.lovableMcpUrl ?? process.env.LOVABLE_MCP_URL ?? DEFAULT_LOVABLE_MCP_URL,
		});
		try {
			if (!projectId) {
				const projects = await mcp.listProjects(workspaceId);
				return c.json({ projects });
			}
			const ir = await ingestLovableProject(mcp, projectId);
			return c.json(await finalizeScan(ir, false));
		} catch (err) {
			return c.json(
				{ error: 'lovable_error', message: err instanceof Error ? err.message : 'Lovable MCP scan failed.' },
				502,
			);
		} finally {
			await mcp.close().catch(() => {});
		}
	});

	// 5. Built-in Interactive Demo Scan (zero external network required — showcases a realistic Lovable CRM scan)
	app.post('/api/scan/demo', async (c) => {
		const { buildAppIRFromFiles } = await import('@sharable/app-ir');
		const { buildLiveDatabaseInfo } = await import('@sharable/lovable');
		const files = Object.entries(DEMO_VULNERABLE_PROJECT.files).map(([path, content]) => ({
			path,
			content,
			size: content.length,
		}));
		const ir = buildAppIRFromFiles(files, {
			sourceKind: 'lovable',
			target: DEMO_VULNERABLE_PROJECT.previewUrl,
			name: DEMO_VULNERABLE_PROJECT.name,
			workspaceId: DEMO_VULNERABLE_PROJECT.workspaceId,
			projectId: DEMO_VULNERABLE_PROJECT.id,
			previewUrl: DEMO_VULNERABLE_PROJECT.previewUrl,
		});
		if (DEMO_VULNERABLE_PROJECT.database) {
			ir.liveDatabase = buildLiveDatabaseInfo(DEMO_VULNERABLE_PROJECT.database);
		}
		return c.json(await finalizeScan(ir, false));
	});

	// 6. Retrieve a saved shareable report (JSON, Markdown, or SARIF 2.1.0)
	app.get('/api/reports/:id', async (c) => {
		const entry = await store.get(c.req.param('id'));
		if (!entry) return c.json({ error: 'not_found', message: 'Scan report not found or expired.' }, 404);
		const format = c.req.query('format');
		if (format === 'md' || format === 'markdown') {
			return c.text(formatMarkdown(entry.report), 200, { 'content-type': 'text/markdown; charset=utf-8' });
		}
		if (format === 'sarif') {
			return c.json(formatSarif(entry.report), 200, { 'content-type': 'application/sarif+json; charset=utf-8' });
		}
		return c.json({ report: entry.report, sharePath: `/r/${entry.report.id}`, handoffUrl: entry.handoffUrl });
	});

	return app;
}
