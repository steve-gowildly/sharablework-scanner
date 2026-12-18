import { detectPlatform, extractSurfaceSignals } from '../parsers/frontend.ts';
import { type DnsLookupFn, safeFetch } from '../ssrf.ts';
import { APP_IR_VERSION, type AppIR, type BundleAsset } from '../types.ts';

export interface IngestUrlOptions {
	fetch?: typeof fetch;
	dnsLookup?: DnsLookupFn;
	timeoutMs?: number;
	maxBundles?: number;
	maxBundleBytes?: number;
}

/** Extract `<script src="...">` and `<link rel="modulepreload" href="...">` URLs from HTML. */
function extractScriptUrls(html: string, baseUrl: string): { sameOrigin: string[]; thirdPartyHosts: string[] } {
	const base = new URL(baseUrl);
	const sameOrigin = new Set<string>();
	const thirdPartyHosts = new Set<string>();

	const patterns = [
		/<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["']/gi,
		/<link\b[^>]*\brel\s*=\s*["']modulepreload["'][^>]*\bhref\s*=\s*["']([^"']+)["']/gi,
	];

	for (const re of patterns) {
		for (const m of html.matchAll(re)) {
			try {
				const resolved = new URL(m[1], base);
				if (resolved.protocol !== 'http:' && resolved.protocol !== 'https:') continue;
				if (resolved.origin === base.origin) {
					sameOrigin.add(resolved.toString());
				} else {
					thirdPartyHosts.add(resolved.hostname);
				}
			} catch {
				// skip invalid URLs
			}
		}
	}

	return { sameOrigin: [...sameOrigin], thirdPartyHosts: [...thirdPartyHosts].sort() };
}

/**
 * Passively ingest a live deployed URL via SSRF-safe HTTP requests:
 * fetches the landing HTML, same-origin JS bundles (capped), checks for exposed `.js.map` source maps,
 * checks `/.well-known/trust.json`, and extracts embedded Supabase/Firebase URLs & keys.
 */
export async function ingestUrl(rawUrl: string, opts: IngestUrlOptions = {}): Promise<AppIR> {
	const normalizedUrl = /^https?:\/\//i.test(rawUrl.trim()) ? rawUrl.trim() : `https://${rawUrl.trim()}`;
	const maxBundles = opts.maxBundles ?? 10;
	const maxBundleBytes = opts.maxBundleBytes ?? 1_500_000;
	const warnings: string[] = [];

	const res = await safeFetch(normalizedUrl, {
		fetch: opts.fetch,
		dnsLookup: opts.dnsLookup,
		timeoutMs: opts.timeoutMs ?? 10_000,
		maxBytes: 1_500_000,
	});
	const html = res.text();
	const { sameOrigin, thirdPartyHosts } = extractScriptUrls(html, res.url);

	// Fetch same-origin JS bundles concurrently (bounded)
	const bundles: BundleAsset[] = [];
	const selectedUrls = sameOrigin.slice(0, maxBundles);
	if (sameOrigin.length > maxBundles) {
		warnings.push(`Inspected ${maxBundles} of ${sameOrigin.length} JavaScript bundles.`);
	}

	const bundleResults = await Promise.allSettled(
		selectedUrls.map(async (bundleUrl) => {
			const bRes = await safeFetch(bundleUrl, {
				fetch: opts.fetch,
				dnsLookup: opts.dnsLookup,
				timeoutMs: opts.timeoutMs ?? 10_000,
				maxBytes: maxBundleBytes,
			});
			if (bRes.status < 200 || bRes.status >= 300) return null;
			const content = bRes.text();

			// Check for sourceMappingURL comment or adjacent `.map` file (HEAD probe)
			let hasSourceMap = false;
			let sourceMapUrl: string | undefined;
			const smComment = /\/\/[#@]\s*sourceMappingURL\s*=\s*(\S+)/.exec(content);
			const candidateMapUrl = smComment
				? !smComment[1].startsWith('data:')
					? new URL(smComment[1], bundleUrl).toString()
					: undefined
				: `${bundleUrl}.map`;

			if (candidateMapUrl) {
				try {
					const mapRes = await safeFetch(candidateMapUrl, {
						method: 'HEAD',
						fetch: opts.fetch,
						dnsLookup: opts.dnsLookup,
						timeoutMs: 4_000,
						maxBytes: 1024,
					});
					const ct = mapRes.headers['content-type'] ?? '';
					if (mapRes.status === 200 && !ct.includes('text/html')) {
						hasSourceMap = true;
						sourceMapUrl = candidateMapUrl;
					}
				} catch {
					// ignore unreachable source map
				}
			}

			return {
				url: bundleUrl,
				content,
				size: bRes.body.byteLength,
				hasSourceMap,
				...(sourceMapUrl ? { sourceMapUrl } : {}),
			} satisfies BundleAsset;
		}),
	);

	for (const r of bundleResults) {
		if (r.status === 'fulfilled' && r.value) bundles.push(r.value);
	}

	// Check Lovable Trust Center (/.well-known/trust.json) if present
	let trustCenterJson: Record<string, unknown> | undefined;
	try {
		const trustUrl = new URL('/.well-known/trust.json', res.url).toString();
		const tRes = await safeFetch(trustUrl, {
			fetch: opts.fetch,
			dnsLookup: opts.dnsLookup,
			timeoutMs: 4_000,
			maxBytes: 256 * 1024,
		});
		if (tRes.status === 200 && (tRes.headers['content-type'] ?? '').includes('json')) {
			const parsed = JSON.parse(tRes.text());
			if (parsed && typeof parsed === 'object') trustCenterJson = parsed as Record<string, unknown>;
		}
	} catch {
		// trust.json is optional
	}

	const sources = [{ name: res.url, content: html }, ...bundles.map((b) => ({ name: b.url, content: b.content }))];
	const signals = extractSurfaceSignals(sources);
	const platform = detectPlatform([], html, res.url);

	// Try to pull <title> as app name
	const titleMatch = /<title[^>]*>([^<]+)<\/title>/i.exec(html);
	const name = titleMatch?.[1]?.trim() || new URL(res.url).hostname;

	return {
		version: APP_IR_VERSION,
		provenance: {
			platform,
			sourceKind: 'url',
			target: res.url,
			name,
			previewUrl: res.url,
			ingestedAt: new Date().toISOString(),
		},
		files: [],
		database: {
			source: 'none',
			tables: [],
			views: [],
			policies: [],
			rpcFunctions: [],
			storageBuckets: [],
			enums: {},
		},
		frontend: {
			routes: [],
			themeTokens: {},
			envReferences: signals.envReferences,
			thirdPartyHosts,
		},
		backend: {
			supabaseUrls: signals.supabaseUrls,
			firebaseUrls: signals.firebaseUrls,
			edgeFunctionUrls: signals.edgeFunctionUrls,
			discoveredKeys: signals.discoveredKeys,
			edgeFunctions: [],
			secretReferences: signals.secretReferences,
			connectors: [],
		},
		http: {
			finalUrl: res.url,
			status: res.status,
			headers: res.headers,
			html,
			bundles,
			...(trustCenterJson ? { trustCenterJson } : {}),
		},
		warnings,
	};
}
