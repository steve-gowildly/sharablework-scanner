import {
	type AppIR,
	classifyFieldSensitivity,
	type DnsLookupFn,
	isSensitiveTableName,
	safeFetch,
} from '@sharable/app-ir';
import type { Finding } from '../types.ts';

export interface LiveProbeOptions {
	/** Enable passive PostgREST & GoTrue metadata checks when a Supabase URL + anon key are discovered. Default: true. */
	enablePassiveBackendProbes?: boolean;
	fetch?: typeof fetch;
	dnsLookup?: DnsLookupFn;
	timeoutMs?: number;
}

const SECRET_META: Record<string, { label: string; severity: Finding['severity']; impact: string }> = {
	'supabase-service-role-key': {
		label: 'Supabase service_role secret key',
		severity: 'critical',
		impact:
			'Anyone viewing your site can copy this key and bypass every Row Level Security rule to read, edit, or delete your entire Supabase database.',
	},
	'openai-api-key': {
		label: 'OpenAI API key',
		severity: 'critical',
		impact: 'Anyone can copy this key from your browser code and run unlimited OpenAI usage on your bill.',
	},
	'anthropic-api-key': {
		label: 'Anthropic API key',
		severity: 'critical',
		impact: 'Anyone can copy this key from your browser code and run unlimited Claude usage on your bill.',
	},
	'stripe-secret-key': {
		label: 'Stripe live secret key',
		severity: 'critical',
		impact: 'Anyone can refund charges, read customer payment details, or manipulate your Stripe account.',
	},
	'aws-access-key': {
		label: 'AWS access key',
		severity: 'critical',
		impact: 'Exposed AWS credentials can grant attackers direct access to your cloud account and data.',
	},
	'database-url': {
		label: 'Database connection string with password',
		severity: 'critical',
		impact: 'Direct Postgres credentials in client code give anyone full database access.',
	},
	'github-token': {
		label: 'GitHub access token',
		severity: 'high',
		impact: 'Exposed GitHub tokens can let attackers read private repositories or push malicious code.',
	},
	'resend-api-key': {
		label: 'Resend email API key',
		severity: 'high',
		impact: 'Anyone can send spoofed emails from your domain using your Resend account.',
	},
	'slack-webhook': {
		label: 'Slack webhook URL',
		severity: 'medium',
		impact: 'Anyone can post arbitrary messages or phishing links into your Slack workspace.',
	},
};

interface OpenApiSwagger {
	paths?: Record<string, Record<string, unknown>>;
	definitions?: Record<string, { properties?: Record<string, unknown> }>;
}

/** Parse total row count from PostgREST `Content-Range` header (e.g. `0-0/142` or `*\/0`). */
function parseContentRangeTotal(header: string | undefined): number | null {
	if (!header) return null;
	const slash = header.lastIndexOf('/');
	if (slash === -1) return null;
	const raw = header.slice(slash + 1).trim();
	if (raw === '*') return null;
	const n = Number(raw);
	return Number.isFinite(n) ? n : null;
}

/**
 * Layer 1 scanner: inspects discovered keys, HTTP headers, exposed source maps, DOM sinks,
 * and runs strictly passive, zero-PII-exfiltration probes against discovered Supabase endpoints.
 */
export async function runLiveRules(ir: AppIR, opts: LiveProbeOptions = {}): Promise<Finding[]> {
	const findings: Finding[] = [];
	let seq = 0;
	const nextId = (ruleId: string) => `live-${ruleId.toLowerCase()}-${++seq}`;

	// 1. Secret & privileged key leaks in client bundles or source
	for (const key of ir.backend.discoveredKeys) {
		if (key.kind === 'supabase-anon-key') continue; // anon keys are public by design (RLS must protect data)
		const meta = SECRET_META[key.kind] ?? {
			label: key.kind,
			severity: 'high' as const,
			impact: 'A sensitive credential appears in code shipped to the browser.',
		};
		findings.push({
			id: nextId(
				key.kind === 'supabase-service-role-key' ? 'SECRET_SERVICE_ROLE_EXPOSED' : 'SECRET_THIRD_PARTY_LEAKED',
			),
			ruleId: key.kind === 'supabase-service-role-key' ? 'SECRET_SERVICE_ROLE_EXPOSED' : 'SECRET_THIRD_PARTY_LEAKED',
			layer: 'live',
			category: 'secrets',
			severity: meta.severity,
			confidence: 'high',
			cwe: 'CWE-798',
			owasp: 'A07:2021',
			title: `${meta.label} exposed in client code`,
			plainEnglishImpact: meta.impact,
			evidence: {
				...(key.source.startsWith('http') ? { url: key.source } : { file: key.source }),
				...(key.line ? { line: key.line } : {}),
				snippet: `${key.kind}: ${key.preview}`,
			},
			remediation:
				'Rotate this key immediately, remove it from frontend code and VITE_/NEXT_PUBLIC_ environment variables, and move calls using it to a server-side secret.',
			sharableMitigation:
				'Sharable stores credentials encrypted in KMS and runs connector/function calls strictly server-side with declared capabilities—browser code never receives secrets.',
		});
	}

	// 2. Exposed production source maps (.js.map)
	if (ir.http) {
		for (const bundle of ir.http.bundles) {
			if (!bundle.hasSourceMap) continue;
			findings.push({
				id: nextId('SOURCEMAP_EXPOSED'),
				ruleId: 'SOURCEMAP_EXPOSED',
				layer: 'live',
				category: 'web-headers',
				severity: 'medium',
				confidence: 'high',
				cwe: 'CWE-540',
				owasp: 'A05:2021',
				title: 'Production JavaScript source map is publicly downloadable',
				plainEnglishImpact:
					'Anyone visiting your app can download the original unminified TypeScript source code, comments, and internal API routes.',
				evidence: { url: bundle.sourceMapUrl ?? `${bundle.url}.map` },
				remediation: 'Disable public source maps in your Vite/bundler production build (`build.sourcemap: false`).',
				sharableMitigation:
					'Sharable renders apps from server-governed declarative definitions through the App Runtime, with no generated client codebase to reverse-engineer.',
			});
		}

		// 3. HTTP security headers
		const h = ir.http.headers;
		const missing: string[] = [];
		if (!h['content-security-policy']) missing.push('Content-Security-Policy');
		if (!h['strict-transport-security'] && ir.http.finalUrl.startsWith('https://')) {
			missing.push('Strict-Transport-Security');
		}
		if (!h['x-frame-options'] && !(h['content-security-policy'] ?? '').includes('frame-ancestors')) {
			missing.push('X-Frame-Options / frame-ancestors');
		}
		if (!h['x-content-type-options']) missing.push('X-Content-Type-Options');

		if (missing.length >= 2) {
			findings.push({
				id: nextId('MISSING_SECURITY_HEADERS'),
				ruleId: 'MISSING_SECURITY_HEADERS',
				layer: 'live',
				category: 'web-headers',
				severity: missing.includes('Content-Security-Policy') ? 'low' : 'info',
				confidence: 'high',
				cwe: 'CWE-693',
				owasp: 'A05:2021',
				title: `Missing browser security headers (${missing.length})`,
				plainEnglishImpact:
					'Without standard browser security headers, your app has less defense against clickjacking and cross-site script injection.',
				evidence: { url: ir.http.finalUrl, details: { missingHeaders: missing } },
				remediation: `Configure your host or CDN to send: ${missing.join(', ')}.`,
				sharableMitigation:
					'Sharable serves every published app through a hardened runtime origin with consistent security headers and sandboxed custom components.',
			});
		}

		// 4. Dangerous DOM sinks in bundles
		for (const bundle of ir.http.bundles) {
			if (/\bdangerouslySetInnerHTML\b/.test(bundle.content)) {
				findings.push({
					id: nextId('DANGEROUS_DOM_SINK'),
					ruleId: 'DANGEROUS_DOM_SINK',
					layer: 'live',
					category: 'web-headers',
					severity: 'medium',
					confidence: 'medium',
					cwe: 'CWE-79',
					owasp: 'A03:2021',
					title: 'Raw HTML injection sink (`dangerouslySetInnerHTML`) found in frontend bundle',
					plainEnglishImpact:
						'If user-supplied or database text reaches this sink without sanitization, attackers can run malicious JavaScript in other users’ browsers.',
					evidence: { url: bundle.url, snippet: 'dangerouslySetInnerHTML' },
					remediation: 'Avoid `dangerouslySetInnerHTML` or sanitize strictly with DOMPurify before rendering.',
					sharableMitigation:
						'Sharable declarative Views render typed fields safely without raw HTML injection, and custom Components run in an isolated sandbox.',
				});
				break;
			}
		}
	}

	// 5. Passive Supabase PostgREST & GoTrue checks (strictly read-only, zero PII exfiltration!)
	const enableBackend = opts.enablePassiveBackendProbes !== false;
	const supabaseUrl = ir.backend.supabaseUrls[0];
	const anonKey = ir.backend.discoveredKeys.find((k) => k.kind === 'supabase-anon-key' && k.raw)?.raw;

	if (enableBackend && supabaseUrl && anonKey) {
		const fetchOpts = {
			fetch: opts.fetch,
			dnsLookup: opts.dnsLookup,
			timeoutMs: opts.timeoutMs ?? 6_000,
			maxBytes: 512 * 1024,
		};

		// 5a. Fetch PostgREST OpenAPI metadata (lists tables and RPCs exposed to `anon`)
		try {
			const specRes = await safeFetch(`${supabaseUrl}/rest/v1/`, {
				...fetchOpts,
				headers: { apikey: anonKey, accept: 'application/openapi+json, application/json' },
			});
			if (specRes.status === 200) {
				const swagger = JSON.parse(specRes.text()) as OpenApiSwagger;
				const tableNames: string[] = [];
				const rpcNames: string[] = [];

				for (const pathKey of Object.keys(swagger.paths ?? {})) {
					if (pathKey === '/') continue;
					if (pathKey.startsWith('/rpc/')) rpcNames.push(pathKey.slice(5));
					else tableNames.push(pathKey.replace(/^\//, ''));
				}

				// Probe up to 15 tables with Range: 0-0 & Prefer: count=exact (NEVER stores row data!)
				const probedTables = tableNames.slice(0, 15);
				const probeResults = await Promise.allSettled(
					probedTables.map(async (table) => {
						const defs = swagger.definitions?.[table]?.properties ?? {};
						const columns = Object.keys(defs);
						const sensitiveColumns = columns.filter((c) => classifyFieldSensitivity(c).length > 0);

						const r = await safeFetch(`${supabaseUrl}/rest/v1/${encodeURIComponent(table)}?select=*`, {
							...fetchOpts,
							maxBytes: 4096, // cap tiny response; we only inspect status + Content-Range + keys
							headers: {
								apikey: anonKey,
								authorization: `Bearer ${anonKey}`,
								range: '0-0',
								prefer: 'count=exact',
							},
						});
						if (r.status !== 200 && r.status !== 206) return null;
						const rowCount = parseContentRangeTotal(r.headers['content-range']);
						// If count is 0 and no row returned, RLS might just be filtering everything out; only flag when rows are actually readable!
						let returnedKeys: string[] = [];
						let hasReadableRow = false;
						try {
							const parsed = JSON.parse(r.text());
							if (Array.isArray(parsed) && parsed.length > 0 && parsed[0] && typeof parsed[0] === 'object') {
								hasReadableRow = true;
								returnedKeys = Object.keys(parsed[0] as Record<string, unknown>);
							}
						} catch {
							// ignore non-json
						}
						if (!hasReadableRow && (!rowCount || rowCount === 0)) return null;

						const allCols = returnedKeys.length ? returnedKeys : columns;
						const sensCols = allCols.filter((c) => classifyFieldSensitivity(c).length > 0);
						const isSensitive = sensCols.length > 0 || isSensitiveTableName(table);

						return {
							table,
							rowCount: rowCount ?? 1,
							columns: allCols,
							sensitiveColumns: sensCols.length ? sensCols : sensitiveColumns,
							isSensitive,
						};
					}),
				);

				for (const pr of probeResults) {
					if (pr.status !== 'fulfilled' || !pr.value) continue;
					const { table, rowCount, columns, sensitiveColumns, isSensitive } = pr.value;
					findings.push({
						id: nextId('SUPABASE_UNAUTH_TABLE_READ'),
						ruleId: 'SUPABASE_UNAUTH_TABLE_READ',
						layer: 'live',
						category: 'rls-database',
						severity: isSensitive ? 'critical' : 'high',
						confidence: 'high',
						cwe: 'CWE-862',
						owasp: 'A01:2021',
						title: `Database table \`${table}\` is publicly readable without signing in`,
						plainEnglishImpact: isSensitive
							? `Anyone on the internet can read ${rowCount} row${rowCount === 1 ? '' : 's'} from \`${table}\`—including sensitive columns (${sensitiveColumns.slice(0, 4).join(', ') || table})—using only the public key embedded in your website.`
							: `Anyone on the internet can query ${rowCount} row${rowCount === 1 ? '' : 's'} from \`${table}\` without logging in (the CVE-2025-48757 pattern).`,
						evidence: {
							url: `${supabaseUrl}/rest/v1/${table}`,
							table,
							details: {
								exposedRowCount: rowCount,
								columns: columns.slice(0, 20),
								sensitiveColumns,
								piiStoredByScanner: false,
							},
						},
						remediation: `Enable Row Level Security on \`public.${table}\` (\`ALTER TABLE public."${table}" ENABLE ROW LEVEL SECURITY;\`) and replace any open \`anon\` SELECT policy with an authenticated ownership check.`,
						sharableMitigation:
							'Connect your Supabase database to Sharable in place via the server-side Supabase connector, govern access with Sharable App Roles & Record Type scopes, and lock down direct `anon` PostgREST access with one generated SQL script.',
					});
				}

				if (rpcNames.length > 0) {
					findings.push({
						id: nextId('SUPABASE_EXPOSED_RPCS'),
						ruleId: 'SUPABASE_EXPOSED_RPCS',
						layer: 'live',
						category: 'rls-database',
						severity: 'info',
						confidence: 'high',
						title: `${rpcNames.length} Postgres RPC function${rpcNames.length === 1 ? '' : 's'} exposed to anonymous API callers`,
						plainEnglishImpact:
							'Database functions exposed on the public REST schema can be invoked by anyone unless each function checks caller identity internally.',
						evidence: { url: `${supabaseUrl}/rest/v1/`, details: { rpcFunctions: rpcNames.slice(0, 20) } },
						remediation:
							'Revoke `EXECUTE` from `anon` on sensitive functions (`REVOKE EXECUTE ON FUNCTION ... FROM anon;`) and verify `auth.uid()` inside `SECURITY DEFINER` RPCs.',
						sharableMitigation:
							'Sharable exposes only declared App Actions and Functions with explicit capability grants and server-side authentication.',
					});
				}
			}
		} catch {
			// Supabase OpenAPI unreachable or locked down — good!
		}

		// 5b. Passive GoTrue `/auth/v1/settings` check (public config metadata)
		try {
			const authRes = await safeFetch(`${supabaseUrl}/auth/v1/settings`, {
				...fetchOpts,
				headers: { apikey: anonKey },
			});
			if (authRes.status === 200) {
				const cfg = JSON.parse(authRes.text()) as {
					disable_signup?: boolean;
					mailer_autoconfirm?: boolean;
				};
				if (cfg.disable_signup === false && cfg.mailer_autoconfirm === true) {
					findings.push({
						id: nextId('SUPABASE_OPEN_AUTOCONFIRM_SIGNUP'),
						ruleId: 'SUPABASE_OPEN_AUTOCONFIRM_SIGNUP',
						layer: 'live',
						category: 'auth-logic',
						severity: 'medium',
						confidence: 'high',
						cwe: 'CWE-287',
						owasp: 'A07:2021',
						title: 'Open self-signup enabled with email verification turned off',
						plainEnglishImpact:
							'Anyone on the internet can instantly create an authenticated account using any email address without confirming ownership—giving them access to every `authenticated` RLS policy.',
						evidence: {
							url: `${supabaseUrl}/auth/v1/settings`,
							details: { disable_signup: cfg.disable_signup, mailer_autoconfirm: cfg.mailer_autoconfirm },
						},
						remediation:
							'Enable email confirmation in Supabase Auth settings, or disable public sign-up (`disable_signup = true`) for internal apps.',
						sharableMitigation:
							'Sharable enforces workspace membership, verified email/SSO sign-in, and explicit Audience caps (Private / Workspace / Invited / Public) on every app.',
					});
				}
			}
		} catch {
			// ignore unreachable auth settings
		}

		// 5c. Safe OPTIONS CORS probe on discovered Edge Functions
		for (const fnUrl of ir.backend.edgeFunctionUrls.slice(0, 8)) {
			try {
				const optRes = await safeFetch(fnUrl, {
					...fetchOpts,
					method: 'OPTIONS',
					headers: { origin: 'https://untrusted-origin.example' },
				});
				const acao = optRes.headers['access-control-allow-origin'];
				const acac = optRes.headers['access-control-allow-credentials'];
				if (acao === '*' && acac === 'true') {
					findings.push({
						id: nextId('EDGE_FUNCTION_WILDCARD_CORS'),
						ruleId: 'EDGE_FUNCTION_WILDCARD_CORS',
						layer: 'live',
						category: 'edge-functions',
						severity: 'medium',
						confidence: 'high',
						cwe: 'CWE-942',
						owasp: 'A05:2021',
						title: 'Edge Function allows wildcard CORS with credentials',
						plainEnglishImpact: 'Any website can call this backend endpoint with permissive cross-origin headers.',
						evidence: { url: fnUrl, details: { acao, acac } },
						remediation: 'Restrict `Access-Control-Allow-Origin` to your app’s explicit production origin.',
						sharableMitigation:
							'Sharable serves apps and Data APIs on one origin per cell, removing fragile hand-rolled CORS headers.',
					});
				}
			} catch {
				// ignore unreachable edge function
			}
		}
	}

	return findings;
}
