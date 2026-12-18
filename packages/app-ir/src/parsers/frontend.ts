import type { DiscoveredKey, PlatformKind, RouteDef, VirtualFile } from '../types.ts';

/** Decode a JWT payload without verifying signature (strictly for inspecting `role` claims like `anon` vs `service_role`). */
export function decodeJwtPayload(token: string): Record<string, unknown> | null {
	const parts = token.split('.');
	if (parts.length !== 3) return null;
	try {
		const b64 = parts[1].replace(/-/g, '+').replace(/_/g, '/');
		const padded = b64 + '='.repeat((4 - (b64.length % 4)) % 4);
		const json = Buffer.from(padded, 'base64').toString('utf8');
		const parsed = JSON.parse(json);
		return parsed && typeof parsed === 'object' ? (parsed as Record<string, unknown>) : null;
	} catch {
		return null;
	}
}

export function redactSecret(secret: string): string {
	if (secret.length <= 12) return `${secret.slice(0, 3)}…${secret.slice(-2)}`;
	return `${secret.slice(0, 8)}…${secret.slice(-4)}`;
}

/** Detect which vibe-coding platform generated the codebase or deployed site. */
export function detectPlatform(files: VirtualFile[], html?: string, url?: string): PlatformKind {
	const paths = new Set(files.map((f) => f.path.toLowerCase()));
	const pkgFile = files.find((f) => f.path === 'package.json')?.content ?? '';
	const hasLovableTag =
		pkgFile.includes('lovable-tagger') ||
		paths.has('src/integrations/supabase/client.ts') ||
		paths.has('src/integrations/supabase/types.ts') ||
		Boolean(html && /(lovable\.dev|lovable\.app|gptengineer\.js|lovable-tagger)/i.test(html)) ||
		Boolean(url && /\.lovable\.(app|dev)\b/i.test(url));

	if (hasLovableTag) {
		if (pkgFile.includes('@tanstack/react-start') || pkgFile.includes('@tanstack/start')) {
			return 'lovable-tanstack-start';
		}
		return 'lovable-vite';
	}
	if (paths.has('.bolt/config.json') || pkgFile.includes('@bolt/')) return 'bolt';
	if (paths.has('.replit') || paths.has('replit.nix') || (url && /\.replit\.app\b/i.test(url))) return 'replit';
	if (
		(pkgFile.includes('"next"') || paths.has('next.config.mjs') || paths.has('next.config.ts')) &&
		(paths.has('components.json') || Boolean(url && /\.v0\.dev\b/i.test(url)))
	) {
		return 'v0-next';
	}
	if (pkgFile.includes('"vite"') || pkgFile.includes('"react"') || html) return 'generic-spa';
	return 'unknown';
}

/** Extract React Router / TanStack / Next.js routes from source files. */
export function extractRoutes(files: VirtualFile[]): RouteDef[] {
	const routes: RouteDef[] = [];
	const seen = new Set<string>();
	const add = (path: string, sourceFile: string, component?: string) => {
		if (!path.startsWith('/') || seen.has(path)) return;
		seen.add(path);
		routes.push({
			path,
			component,
			sourceFile,
			isAdminLike: /\/(admin|dashboard|settings|users|billing|staff|internal|manage)\b/i.test(path) || undefined,
		});
	};

	for (const file of files) {
		if (!/\.(tsx|ts|jsx|js)$/.test(file.path)) continue;
		// React Router: <Route path="/..." element={<Comp />} />
		const rrRe = /<Route\b[^>]*\bpath\s*=\s*["']([^"']+)["'][^>]*>/g;
		for (let m = rrRe.exec(file.content); m; m = rrRe.exec(file.content)) {
			const compM = /<([A-Z][A-Za-z0-9_]*)\b/.exec(m[0]);
			add(m[1], file.path, compM?.[1]);
		}
		// TanStack Start / Next.js App Router file-based routes
		const nextApp = /^(?:src\/)?app\/(.+)\/page\.(tsx|jsx|ts|js)$/.exec(file.path);
		if (nextApp) {
			const route = `/${nextApp[1].replace(/\([^)]+\)\//g, '')}`;
			add(route, file.path);
		}
		const tanstack = /^src\/routes\/(.+)\.(tsx|ts)$/.exec(file.path);
		if (tanstack && !tanstack[1].startsWith('__')) {
			const route = tanstack[1] === 'index' ? '/' : `/${tanstack[1].replace(/\.index$/, '').replace(/\./g, '/')}`;
			add(route, file.path);
		}
	}
	return routes;
}

/** Extract CSS custom properties (theme tokens) from index.css / globals.css. */
export function extractThemeTokens(files: VirtualFile[]): Record<string, string> {
	const tokens: Record<string, string> = {};
	for (const file of files) {
		if (!/(index|globals|app|theme)\.css$/i.test(file.path)) continue;
		const re = /(--[a-zA-Z0-9-]+)\s*:\s*([^;{}]+);/g;
		for (let m = re.exec(file.content); m; m = re.exec(file.content)) {
			const key = m[1].trim();
			const val = m[2].trim();
			if (val.length <= 120 && !(key in tokens)) tokens[key] = val;
		}
	}
	return tokens;
}

export interface ExtractedSurfaceSignals {
	supabaseUrls: string[];
	firebaseUrls: string[];
	edgeFunctionUrls: string[];
	discoveredKeys: DiscoveredKey[];
	envReferences: string[];
	secretReferences: string[];
}

function lineOf(text: string, idx: number): number {
	let line = 1;
	for (let i = 0; i < idx && i < text.length; i++) {
		if (text.charCodeAt(i) === 10) line++;
	}
	return line;
}

const SECRET_PATTERNS: { kind: string; regex: RegExp }[] = [
	{ kind: 'openai-api-key', regex: /\bsk-(?:proj-|live-|svcacct-)?[A-Za-z0-9_-]{24,}\b/g },
	{ kind: 'anthropic-api-key', regex: /\bsk-ant-(?:api03-)?[A-Za-z0-9_-]{24,}\b/g },
	{ kind: 'stripe-secret-key', regex: /\b(?:sk|rk)_live_[0-9a-zA-Z]{16,}\b/g },
	{ kind: 'aws-access-key', regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
	{ kind: 'github-token', regex: /\b(?:ghp|gho|ghs|ghr)_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{30,}\b/g },
	{ kind: 'slack-webhook', regex: /https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]+\/B[A-Z0-9]+\/[A-Za-z0-9]+/g },
	{ kind: 'resend-api-key', regex: /\bre_[A-Za-z0-9_]{20,}\b/g },
	{ kind: 'database-url', regex: /\bpostgres(?:ql)?:\/\/[^:\s'"]+:[^@\s'"]+@[^\s'"]+/gi },
];

/** Scan text blobs (source files, HTML, JS bundles) for backend URLs, JWTs, API keys, and env/secret references. */
export function extractSurfaceSignals(sources: { name: string; content: string }[]): ExtractedSurfaceSignals {
	const supabaseUrls = new Set<string>();
	const firebaseUrls = new Set<string>();
	const edgeFunctionUrls = new Set<string>();
	const envReferences = new Set<string>();
	const secretReferences = new Set<string>();
	const discoveredKeys: DiscoveredKey[] = [];
	const seenKeys = new Set<string>();

	const addKey = (key: DiscoveredKey) => {
		const dedupe = `${key.kind}:${key.preview}:${key.source}`;
		if (seenKeys.has(dedupe)) return;
		seenKeys.add(dedupe);
		discoveredKeys.push(key);
	};

	for (const src of sources) {
		const text = src.content;

		// Supabase project URLs
		for (const m of text.matchAll(/https:\/\/[a-z0-9-]{6,64}\.supabase\.co\b/gi)) {
			supabaseUrls.add(m[0].toLowerCase());
		}
		// Supabase Edge Function URLs
		for (const m of text.matchAll(/https:\/\/[a-z0-9-]{6,64}\.supabase\.co\/functions\/v1\/([a-zA-Z0-9_-]+)/gi)) {
			edgeFunctionUrls.add(m[0]);
		}
		// Relative supabase.functions.invoke('name')
		for (const m of text.matchAll(/\.functions\.invoke\(\s*['"]([a-zA-Z0-9_-]+)['"]/g)) {
			for (const base of supabaseUrls) {
				edgeFunctionUrls.add(`${base}/functions/v1/${m[1]}`);
			}
		}
		// Firebase URLs
		for (const m of text.matchAll(/https:\/\/[a-z0-9-]+\.(?:firebaseio\.com|firebasedatabase\.app)\b/gi)) {
			firebaseUrls.add(m[0].toLowerCase());
		}
		// Frontend env vars (VITE_* / NEXT_PUBLIC_*)
		for (const m of text.matchAll(/\b(?:VITE|NEXT_PUBLIC)_[A-Z0-9_]{2,}\b/g)) {
			envReferences.add(m[0]);
		}
		// Server-side secret references (Deno.env.get / process.env)
		for (const m of text.matchAll(/Deno\.env\.get\(\s*['"]([A-Z0-9_]+)['"]\s*\)/g)) {
			secretReferences.add(m[1]);
		}
		for (const m of text.matchAll(/process\.env\.([A-Z][A-Z0-9_]{2,})\b/g)) {
			if (!m[1].startsWith('NEXT_PUBLIC_') && m[1] !== 'NODE_ENV') secretReferences.add(m[1]);
		}

		// JWTs (detect Supabase anon vs service_role keys!)
		const jwtRe = /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g;
		for (let m = jwtRe.exec(text); m; m = jwtRe.exec(text)) {
			const token = m[0];
			const payload = decodeJwtPayload(token);
			if (!payload) continue;
			const iss = typeof payload.iss === 'string' ? payload.iss : '';
			const role = typeof payload.role === 'string' ? payload.role : undefined;
			if (iss === 'supabase' || role === 'anon' || role === 'service_role') {
				const kind = role === 'service_role' ? 'supabase-service-role-key' : 'supabase-anon-key';
				addKey({
					kind,
					preview: redactSecret(token),
					// Only retain raw anon key in memory so Layer 1 can perform safe passive OpenAPI probes.
					...(kind === 'supabase-anon-key' ? { raw: token } : {}),
					source: src.name,
					line: lineOf(text, m.index),
					jwtRole: role,
				});
			}
		}

		// Supabase new publishable / secret key formats (sb_publishable_ / sb_secret_)
		for (const m of text.matchAll(/\bsb_publishable_[A-Za-z0-9_-]{16,}\b/g)) {
			addKey({
				kind: 'supabase-anon-key',
				preview: redactSecret(m[0]),
				raw: m[0],
				source: src.name,
				line: lineOf(text, m.index ?? 0),
				jwtRole: 'anon',
			});
		}
		for (const m of text.matchAll(/\bsb_secret_[A-Za-z0-9_-]{16,}\b/g)) {
			addKey({
				kind: 'supabase-service-role-key',
				preview: redactSecret(m[0]),
				source: src.name,
				line: lineOf(text, m.index ?? 0),
				jwtRole: 'service_role',
			});
		}

		// Third-party secret patterns
		for (const pat of SECRET_PATTERNS) {
			pat.regex.lastIndex = 0;
			for (let m = pat.regex.exec(text); m; m = pat.regex.exec(text)) {
				const val = m[0];
				// Skip obvious placeholder strings
				if (/YOUR_|EXAMPLE|PLACEHOLDER|XXXX|1234567890|dummy/i.test(val)) continue;
				addKey({
					kind: pat.kind,
					preview: redactSecret(val),
					source: src.name,
					line: lineOf(text, m.index),
				});
			}
		}
	}

	return {
		supabaseUrls: [...supabaseUrls],
		firebaseUrls: [...firebaseUrls],
		edgeFunctionUrls: [...edgeFunctionUrls],
		discoveredKeys,
		envReferences: [...envReferences].sort(),
		secretReferences: [...secretReferences].sort(),
	};
}
