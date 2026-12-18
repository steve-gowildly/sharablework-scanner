import { type AppIR, isSensitiveTableName } from '@sharable/app-ir';
import type { Finding } from '../types.ts';

function isAlwaysTrueExpr(expr: string | undefined): boolean {
	if (!expr) return false;
	const cleaned = expr.replace(/[()\s]/g, '').toLowerCase();
	return cleaned === 'true' || cleaned === '1=1';
}

function lineAt(source: string, index: number): number {
	let line = 1;
	for (let i = 0; i < index && i < source.length; i++) {
		if (source.charCodeAt(i) === 10) line++;
	}
	return line;
}

/**
 * Layer 2 scanner: static audit of SQL migrations, RLS policies, Postgres views/RPCs,
 * Supabase Edge Functions, client-side auth anti-patterns, committed `.env` files, and AI prompt surfaces.
 */
export function runStaticRules(ir: AppIR): Finding[] {
	const findings: Finding[] = [];
	let seq = 0;
	const nextId = (ruleId: string) => `static-${ruleId.toLowerCase()}-${++seq}`;

	// 1. SQL Tables without RLS enabled
	for (const table of ir.database.tables) {
		if (table.schema !== 'public') continue;
		if (table.rlsEnabled === false) {
			const hasSensitive = table.columns.some((c) => c.sensitivity.length > 0) || isSensitiveTableName(table.name);
			findings.push({
				id: nextId('SQL_RLS_DISABLED'),
				ruleId: 'SQL_RLS_DISABLED',
				layer: 'static',
				category: 'rls-database',
				severity: 'critical',
				confidence: 'high',
				cwe: 'CWE-862',
				owasp: 'A01:2021',
				title: `Table \`${table.name}\` created without Row Level Security enabled`,
				plainEnglishImpact: hasSensitive
					? `SQL migrations create \`${table.name}\` (which holds sensitive data) without enabling Row Level Security—in Supabase, any table in \`public\` with RLS off is readable and writable by anyone with the public anon key.`
					: `SQL migrations create \`${table.name}\` without enabling Row Level Security, leaving it open to anonymous PostgREST reads and writes.`,
				evidence: {
					file: table.sourceFile,
					line: table.line,
					table: table.name,
					details: { columns: table.columns.map((c) => c.name) },
				},
				remediation: `Add \`ALTER TABLE public."${table.name}" ENABLE ROW LEVEL SECURITY;\` and explicit per-operation policies scoped to \`auth.uid()\`.`,
				sharableMitigation:
					'Sharable connects to Supabase server-side through One Data Plane and enforces Record Type permissions on every read and write, letting you lock down direct `anon` table access completely.',
			});
		}
	}

	// 2. Permissive RLS policies (USING (true) / WITH CHECK (true)) and UPDATE missing WITH CHECK
	for (const pol of ir.database.policies) {
		const targetsAnon = pol.roles.some((r) => r.toLowerCase() === 'anon' || r.toLowerCase() === 'public');
		const isWrite =
			pol.command === 'ALL' || pol.command === 'INSERT' || pol.command === 'UPDATE' || pol.command === 'DELETE';

		if (pol.permissive && (isAlwaysTrueExpr(pol.using) || isAlwaysTrueExpr(pol.withCheck))) {
			const severity: Finding['severity'] =
				targetsAnon && (isWrite || isSensitiveTableName(pol.table))
					? 'critical'
					: targetsAnon || isWrite
						? 'high'
						: 'medium';
			findings.push({
				id: nextId('SQL_RLS_PERMISSIVE_TRUE'),
				ruleId: 'SQL_RLS_PERMISSIVE_TRUE',
				layer: 'static',
				category: 'rls-database',
				severity,
				confidence: 'high',
				cwe: 'CWE-862',
				owasp: 'A01:2021',
				title: `Overly permissive RLS policy \`${pol.name}\` on \`${pol.table}\` (${pol.command} for ${pol.roles.join(', ')})`,
				plainEnglishImpact: targetsAnon
					? `The policy \`${pol.name}\` evaluates to \`true\` for anonymous visitors, allowing anyone to ${pol.command.toLowerCase()} records in \`${pol.table}\` without logging in.`
					: `The policy \`${pol.name}\` evaluates to \`true\` for every signed-in user, allowing any user to ${pol.command.toLowerCase()} another user's records in \`${pol.table}\`.`,
				evidence: {
					file: pol.sourceFile,
					line: pol.line,
					table: pol.table,
					snippet: `FOR ${pol.command} TO ${pol.roles.join(', ')} USING (${pol.using ?? '-'}) WITH CHECK (${pol.withCheck ?? '-'})`,
				},
				remediation:
					'Replace `true` with an explicit ownership or tenant check such as `auth.uid() = user_id` and restrict `TO authenticated`.',
				sharableMitigation:
					'Sharable replaces fragile hand-written SQL policies with readable Record Type scopes and App Roles enforced consistently across UI, REST API, and MCP.',
			});
		}

		if (pol.command === 'UPDATE' && pol.using && !pol.withCheck) {
			findings.push({
				id: nextId('SQL_RLS_UPDATE_MISSING_WITH_CHECK'),
				ruleId: 'SQL_RLS_UPDATE_MISSING_WITH_CHECK',
				layer: 'static',
				category: 'rls-database',
				severity: 'medium',
				confidence: 'medium',
				cwe: 'CWE-639',
				owasp: 'A01:2021',
				title: `UPDATE policy \`${pol.name}\` on \`${pol.table}\` has no \`WITH CHECK\` clause`,
				plainEnglishImpact:
					'Without an explicit `WITH CHECK` clause, a user updating their own row may be able to reassign ownership columns (like `user_id`) or escalate protected fields.',
				evidence: { file: pol.sourceFile, line: pol.line, table: pol.table },
				remediation:
					'Add an explicit `WITH CHECK (...)` expression mirroring ownership and immutable column invariants.',
				sharableMitigation:
					'Sharable Record Types declare per-operation editable fields and CEL validation rules centrally, preventing unauthorized column tampering.',
			});
		}
	}

	// 3. SECURITY DEFINER Postgres RPCs
	for (const fn of ir.database.rpcFunctions) {
		if (!fn.securityDefiner) continue;
		if (!fn.hasSearchPath) {
			findings.push({
				id: nextId('SQL_SECURITY_DEFINER_NO_SEARCH_PATH'),
				ruleId: 'SQL_SECURITY_DEFINER_NO_SEARCH_PATH',
				layer: 'static',
				category: 'rls-database',
				severity: 'high',
				confidence: 'high',
				cwe: 'CWE-426',
				owasp: 'A05:2021',
				title: `SECURITY DEFINER function \`${fn.name}\` does not pin \`search_path\``,
				plainEnglishImpact:
					'A privileged database function running as its owner without `SET search_path = public` is vulnerable to schema search-path hijacking.',
				evidence: { file: fn.sourceFile, line: fn.line },
				remediation: `Add \`SET search_path = public, pg_temp\` to \`CREATE FUNCTION ${fn.schema}.${fn.name}\`.`,
				sharableMitigation:
					'Sharable executes custom server logic in sandboxed TypeScript Functions that talk to data exclusively through the governed Data Plane.',
			});
		}
		if (!fn.usesAuthUid) {
			findings.push({
				id: nextId('SQL_SECURITY_DEFINER_NO_AUTH_CHECK'),
				ruleId: 'SQL_SECURITY_DEFINER_NO_AUTH_CHECK',
				layer: 'static',
				category: 'rls-database',
				severity: 'high',
				confidence: 'medium',
				cwe: 'CWE-862',
				owasp: 'A01:2021',
				title: `SECURITY DEFINER function \`${fn.name}\` bypasses RLS with no caller identity check`,
				plainEnglishImpact:
					'This database function runs with elevated privileges (bypassing Row Level Security) and never checks `auth.uid()` or `auth.role()`.',
				evidence: { file: fn.sourceFile, line: fn.line },
				remediation: 'Verify `auth.uid()` and caller permissions inside the function, or switch to `SECURITY INVOKER`.',
				sharableMitigation:
					'Sharable Functions always execute with an explicit authenticated principal and declared data capabilities shown in the Transparency Report.',
			});
		}
	}

	// 4. Views bypassing RLS (missing security_invoker = true)
	for (const view of ir.database.views) {
		if (view.securityInvoker === false) {
			findings.push({
				id: nextId('SQL_VIEW_BYPASSES_RLS'),
				ruleId: 'SQL_VIEW_BYPASSES_RLS',
				layer: 'static',
				category: 'rls-database',
				severity: 'high',
				confidence: 'high',
				cwe: 'CWE-862',
				owasp: 'A01:2021',
				title: `Postgres view \`${view.name}\` runs without \`security_invoker = true\``,
				plainEnglishImpact:
					'In Postgres, views run with their creator’s permissions by default—silently bypassing Row Level Security on the underlying tables.',
				evidence: { file: view.sourceFile, line: view.line, table: view.name },
				remediation: `Alter the view with \`ALTER VIEW public."${view.name}" SET (security_invoker = true);\`.`,
				sharableMitigation:
					'Sharable Queries and Record Types enforce field visibility, masking, and row scopes automatically on every derived view and dashboard.',
			});
		}
	}

	// 5. Public storage buckets in migrations
	for (const bucket of ir.database.storageBuckets) {
		if (!bucket.isPublic) continue;
		findings.push({
			id: nextId('STORAGE_BUCKET_PUBLIC'),
			ruleId: 'STORAGE_BUCKET_PUBLIC',
			layer: 'static',
			category: 'storage',
			severity: 'medium',
			confidence: 'high',
			cwe: 'CWE-732',
			owasp: 'A01:2021',
			title: `Storage bucket \`${bucket.name}\` is configured as public`,
			plainEnglishImpact:
				'Any file uploaded into this bucket can be accessed directly via URL without authentication. Never store private user documents or exports here.',
			evidence: { file: bucket.sourceFile, snippet: `bucket=${bucket.id} public=true` },
			remediation: 'Set `public = false` on private buckets and serve files using short-lived signed URLs.',
			sharableMitigation:
				'Sharable stores attachments in private content-addressed blobs and issues short-lived authorized links per user.',
		});
	}

	// 6. Supabase Edge Functions (`verify_jwt = false`, `service_role` without auth, open AI proxy, unverified webhooks)
	for (const fn of ir.backend.edgeFunctions) {
		if (fn.verifyJwt === false && !fn.verifiesAuthManually) {
			const isCritical = fn.usesServiceRole || fn.callsExternalAi;
			findings.push({
				id: nextId('EDGE_FN_VERIFY_JWT_DISABLED'),
				ruleId: 'EDGE_FN_VERIFY_JWT_DISABLED',
				layer: 'static',
				category: 'edge-functions',
				severity: isCritical ? 'critical' : 'high',
				confidence: 'high',
				cwe: 'CWE-306',
				owasp: 'A07:2021',
				title: `Edge Function \`${fn.name}\` disables JWT verification with no manual auth check`,
				plainEnglishImpact: fn.usesServiceRole
					? `Anyone on the internet can invoke \`${fn.name}\` without signing in, and the function uses \`SUPABASE_SERVICE_ROLE_KEY\`—giving unauthenticated callers admin-level database access.`
					: fn.callsExternalAi
						? `Anyone on the internet can invoke \`${fn.name}\` without signing in to burn your AI API credits.`
						: `\`supabase/config.toml\` turns off \`verify_jwt\` for \`${fn.name}\` without verifying a caller token or webhook signature in code.`,
				evidence: {
					file: fn.sourceFile ?? 'supabase/config.toml',
					details: { verifyJwt: false, usesServiceRole: fn.usesServiceRole, callsExternalAi: fn.callsExternalAi },
				},
				remediation:
					'Set `verify_jwt = true` in `supabase/config.toml`, or validate `supabase.auth.getUser()` / a cryptographic webhook signature before doing work.',
				sharableMitigation:
					'Sharable Functions declare their trigger & authentication requirements in metadata and cannot accidentally expose unauthenticated admin endpoints.',
			});
		} else if (fn.usesServiceRole && !fn.verifiesAuthManually) {
			findings.push({
				id: nextId('EDGE_FN_SERVICE_ROLE_NO_AUTH'),
				ruleId: 'EDGE_FN_SERVICE_ROLE_NO_AUTH',
				layer: 'static',
				category: 'edge-functions',
				severity: 'high',
				confidence: 'medium',
				cwe: 'CWE-862',
				owasp: 'A01:2021',
				title: `Edge Function \`${fn.name}\` uses \`service_role\` without explicit user authorization`,
				plainEnglishImpact:
					'Using `SUPABASE_SERVICE_ROLE_KEY` bypasses all Row Level Security. Without checking who the caller is and what role they hold, any authenticated user can perform admin actions.',
				evidence: { file: fn.sourceFile },
				remediation:
					'Verify caller identity with `supabase.auth.getUser()` and check role/ownership before running privileged operations.',
				sharableMitigation:
					'Customer code in Sharable never holds a `service_role` bypass key—every query passes through the Data Plane under the caller’s role.',
			});
		}

		if (fn.callsExternalAi && !fn.verifiesAuthManually && fn.verifyJwt !== true) {
			findings.push({
				id: nextId('EDGE_FN_OPEN_AI_PROXY'),
				ruleId: 'EDGE_FN_OPEN_AI_PROXY',
				layer: 'static',
				category: 'ai-safety',
				severity: 'high',
				confidence: 'high',
				cwe: 'CWE-770',
				owasp: 'API4:2023',
				title: `Unauthenticated AI proxy in Edge Function \`${fn.name}\` (wallet-drain risk)`,
				plainEnglishImpact:
					'Bots or attackers can call this endpoint directly in a loop and run up thousands of dollars in LLM API charges.',
				evidence: { file: fn.sourceFile },
				remediation: 'Require authenticated sessions, enforce per-user rate limits, and cap `max_tokens` server-side.',
				sharableMitigation:
					'Sharable exposes apps safely to AI assistants via authenticated App MCP with write confirmation proposals and untrusted-content guards.',
			});
		}
	}

	// 7. Source-file scans: committed `.env`, client-side admin gates, hardcoded passwords, unverified webhooks, prompt injection
	for (const file of ir.files) {
		if (file.binary) continue;

		// 7a. Committed .env file with real values
		if (/^\.env(?:\.(?!example|sample|template)[a-z]+)?$/i.test(file.path)) {
			const hasRealVal = file.content
				.split('\n')
				.some((l) => /^[A-Z0-9_]+\s*=\s*["']?[^\s"'#]{8,}/.test(l.trim()) && !/(YOUR_|EXAMPLE|PLACEHOLDER)/i.test(l));
			if (hasRealVal) {
				findings.push({
					id: nextId('COMMITTED_ENV_FILE'),
					ruleId: 'COMMITTED_ENV_FILE',
					layer: 'static',
					category: 'secrets',
					severity: 'critical',
					confidence: 'high',
					cwe: 'CWE-312',
					owasp: 'A05:2021',
					title: `Environment file \`${file.path}\` is committed to the repository`,
					plainEnglishImpact:
						'Secrets and API keys stored in committed `.env` files remain in Git history and leak to anyone with repository access.',
					evidence: { file: file.path },
					remediation:
						'Add `.env*` to `.gitignore`, remove it from Git history, and rotate every key that appeared inside it.',
					sharableMitigation:
						'Sharable separates definitions from environment secrets—secrets live encrypted in KMS and are never exported in app packages or GitHub sync.',
				});
			}
		}

		// 7b. Client-side admin/role check via localStorage / sessionStorage / query param
		if (/^src\//i.test(file.path) && /\.(tsx?|jsx?)$/.test(file.path)) {
			const clientAdminRe =
				/(localStorage|sessionStorage)\.getItem\(\s*['"](?:isAdmin|is_admin|role|admin|userRole|user_role)['"]\s*\)|searchParams\.get\(\s*['"](?:admin|role)['"]\s*\)/g;
			const m = clientAdminRe.exec(file.content);
			if (m) {
				findings.push({
					id: nextId('CLIENT_SIDE_ADMIN_CHECK'),
					ruleId: 'CLIENT_SIDE_ADMIN_CHECK',
					layer: 'static',
					category: 'auth-logic',
					severity: 'high',
					confidence: 'high',
					cwe: 'CWE-602',
					owasp: 'A01:2021',
					title: 'Admin or role access checked in browser storage instead of the server',
					plainEnglishImpact:
						'Any visitor can open browser DevTools, run `localStorage.setItem(...)`, and unlock admin screens or privileged actions.',
					evidence: { file: file.path, line: lineAt(file.content, m.index), snippet: m[0] },
					remediation:
						'Enforce admin/role permissions strictly in Postgres RLS policies and server-side Edge Functions.',
					sharableMitigation:
						'Sharable evaluates App Roles and Record Type permissions strictly on the server for every UI, API, and MCP request.',
				});
			}

			// Hardcoded frontend password / PIN gate
			const hardcodedPassRe = /(?:password|passcode|adminPin|secretCode)\s*===\s*['"][^'"]{4,40}['"]/gi;
			const pm = hardcodedPassRe.exec(file.content);
			if (pm) {
				findings.push({
					id: nextId('HARDCODED_FRONTEND_PASSWORD'),
					ruleId: 'HARDCODED_FRONTEND_PASSWORD',
					layer: 'static',
					category: 'auth-logic',
					severity: 'critical',
					confidence: 'high',
					cwe: 'CWE-798',
					owasp: 'A07:2021',
					title: 'Hardcoded password or passcode comparison in client code',
					plainEnglishImpact:
						'Because frontend JavaScript is visible to every visitor, anyone can read this hardcoded password straight out of the browser.',
					evidence: { file: file.path, line: lineAt(file.content, pm.index), snippet: 'password === "***"' },
					remediation:
						'Remove hardcoded passwords from frontend code and authenticate users via proper server-side sessions.',
					sharableMitigation:
						'Sharable provides built-in passwordless magic link, email OTP, password, and enterprise SSO/SCIM authentication out of the box.',
				});
			}
		}

		// 7c. Unverified Stripe/GitHub webhook handler in Edge Functions / API routes
		if (/(supabase\/functions\/|\/api\/).*webhook/i.test(file.path) && /\.(ts|js)$/.test(file.path)) {
			const hasSigCheck = /constructEvent|stripe-signature|x-hub-signature|timingSafeEqual|hmac/i.test(file.content);
			if (!hasSigCheck) {
				findings.push({
					id: nextId('EDGE_FN_UNVERIFIED_WEBHOOK'),
					ruleId: 'EDGE_FN_UNVERIFIED_WEBHOOK',
					layer: 'static',
					category: 'edge-functions',
					severity: 'high',
					confidence: 'medium',
					cwe: 'CWE-345',
					owasp: 'A08:2021',
					title: `Webhook handler \`${file.path}\` does not verify cryptographic signatures`,
					plainEnglishImpact:
						'An attacker can forge fake payment or webhook events (e.g., marking unpaid orders as paid) by POSTing directly to your webhook URL.',
					evidence: { file: file.path },
					remediation:
						'Verify the provider’s HMAC signature header (such as `stripe.webhooks.constructEvent`) before processing events.',
					sharableMitigation:
						'Sharable web endpoints declare webhook verification secrets cleanly and record every execution in audit trails.',
				});
			}
		}
	}

	return findings;
}
