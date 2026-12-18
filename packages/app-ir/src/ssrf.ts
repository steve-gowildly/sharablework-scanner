import { lookup as nodeDnsLookup } from 'node:dns/promises';
import { isIP } from 'node:net';

export class SsrfBlockedError extends Error {
	constructor(
		message: string,
		readonly url: string,
	) {
		super(message);
		this.name = 'SsrfBlockedError';
	}
}

export interface DnsLookupEntry {
	address: string;
	family: number;
}

export type DnsLookupFn = (hostname: string) => Promise<DnsLookupEntry[]>;

export interface SafeFetchOptions {
	method?: string;
	headers?: Record<string, string>;
	body?: string;
	timeoutMs?: number;
	maxBytes?: number;
	maxRedirects?: number;
	fetch?: typeof fetch;
	dnsLookup?: DnsLookupFn;
}

export interface SafeFetchResult {
	url: string;
	status: number;
	headers: Record<string, string>;
	body: Uint8Array;
	text: () => string;
	truncated: boolean;
}

const BLOCKED_HOSTNAMES = new Set([
	'localhost',
	'localhost.localdomain',
	'ip6-localhost',
	'ip6-loopback',
	'metadata.google.internal',
	'metadata.goog',
	'metadata',
]);

const BLOCKED_SUFFIXES = ['.localhost', '.local', '.internal', '.home.arpa', '.localdomain'];

function ipv4ToInt(ip: string): number | null {
	const parts = ip.split('.');
	if (parts.length !== 4) return null;
	let out = 0;
	for (const part of parts) {
		if (!/^\d+$/.test(part)) return null;
		const n = Number(part);
		if (n < 0 || n > 255) return null;
		out = (out << 8) | n;
	}
	return out >>> 0;
}

function inCidr4(ipInt: number, base: string, prefix: number): boolean {
	const baseInt = ipv4ToInt(base);
	if (baseInt === null) return false;
	const mask = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0;
	return (ipInt & mask) === (baseInt & mask);
}

/** Returns true when an IPv4 or IPv6 address is non-public (loopback, RFC1918, link-local, metadata, ULA, etc.). */
export function isPrivateOrReservedIp(ipRaw: string): boolean {
	const ip = ipRaw
		.trim()
		.toLowerCase()
		.replace(/^\[|\]$/g, '');
	const version = isIP(ip);
	if (version === 4) {
		const n = ipv4ToInt(ip);
		if (n === null) return true;
		return (
			inCidr4(n, '0.0.0.0', 8) || // "This network"
			inCidr4(n, '10.0.0.0', 8) || // RFC1918
			inCidr4(n, '100.64.0.0', 10) || // CGNAT (RFC6598)
			inCidr4(n, '127.0.0.0', 8) || // Loopback
			inCidr4(n, '169.254.0.0', 16) || // Link-local & AWS/GCP/Azure metadata
			inCidr4(n, '172.16.0.0', 12) || // RFC1918
			inCidr4(n, '192.0.0.0', 24) || // IETF protocol assignments
			inCidr4(n, '192.0.2.0', 24) || // TEST-NET-1
			inCidr4(n, '192.168.0.0', 16) || // RFC1918
			inCidr4(n, '198.18.0.0', 15) || // Benchmarking
			inCidr4(n, '198.51.100.0', 24) || // TEST-NET-2
			inCidr4(n, '203.0.113.0', 24) || // TEST-NET-3
			inCidr4(n, '224.0.0.0', 4) || // Multicast
			inCidr4(n, '240.0.0.0', 4) // Reserved / broadcast
		);
	}
	if (version === 6) {
		const noZone = ip.split('%')[0];
		if (noZone === '::' || noZone === '::1') return true;
		// IPv4-mapped IPv6 (e.g. ::ffff:127.0.0.1 or ::ffff:7f00:1)
		const v4MappedDotted = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/.exec(noZone);
		if (v4MappedDotted) return isPrivateOrReservedIp(v4MappedDotted[1]);
		const v4MappedHex = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(noZone);
		if (v4MappedHex) {
			const hi = Number.parseInt(v4MappedHex[1], 16);
			const lo = Number.parseInt(v4MappedHex[2], 16);
			const dotted = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
			return isPrivateOrReservedIp(dotted);
		}
		const firstHextet = noZone.split(':')[0] || '0';
		const firstVal = Number.parseInt(firstHextet, 16);
		if (Number.isNaN(firstVal)) return true;
		// fc00::/7 (ULA), fe80::/10 (link-local), ff00::/8 (multicast), 100::/64 (discard), 2001:db8::/32 (docs)
		if ((firstVal & 0xfe00) === 0xfc00) return true;
		if ((firstVal & 0xffc0) === 0xfe80) return true;
		if ((firstVal & 0xff00) === 0xff00) return true;
		if (noZone.startsWith('2001:db8:') || noZone.startsWith('100::')) return true;
		return false;
	}
	return true;
}

const defaultDnsLookup: DnsLookupFn = async (hostname) => {
	const results = await nodeDnsLookup(hostname, { all: true, verbatim: true });
	return results.map((r) => ({ address: r.address, family: r.family }));
};

/** Validates a URL syntactically and resolves DNS to ensure every target IP is public. */
export async function assertSafeUrl(rawUrl: string, dnsLookup: DnsLookupFn = defaultDnsLookup): Promise<URL> {
	let parsed: URL;
	try {
		parsed = new URL(rawUrl);
	} catch {
		throw new SsrfBlockedError('Invalid URL.', rawUrl);
	}
	if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
		throw new SsrfBlockedError(`Blocked protocol '${parsed.protocol}'. Only http and https are allowed.`, rawUrl);
	}
	if (parsed.username || parsed.password) {
		throw new SsrfBlockedError('URLs with embedded credentials are not allowed.', rawUrl);
	}
	const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
	if (!host) throw new SsrfBlockedError('URL has an empty hostname.', rawUrl);
	if (BLOCKED_HOSTNAMES.has(host) || BLOCKED_SUFFIXES.some((s) => host.endsWith(s))) {
		throw new SsrfBlockedError(`Blocked private hostname '${host}'.`, rawUrl);
	}
	if (isIP(host)) {
		if (isPrivateOrReservedIp(host)) {
			throw new SsrfBlockedError(`Blocked private or reserved IP '${host}'.`, rawUrl);
		}
		return parsed;
	}
	let addresses: DnsLookupEntry[];
	try {
		addresses = await dnsLookup(host);
	} catch (err) {
		throw new SsrfBlockedError(
			`DNS resolution failed for '${host}': ${err instanceof Error ? err.message : String(err)}`,
			rawUrl,
		);
	}
	if (addresses.length === 0) {
		throw new SsrfBlockedError(`No DNS records found for '${host}'.`, rawUrl);
	}
	for (const entry of addresses) {
		if (isPrivateOrReservedIp(entry.address)) {
			throw new SsrfBlockedError(`Hostname '${host}' resolves to blocked IP '${entry.address}'.`, rawUrl);
		}
	}
	return parsed;
}

/** SSRF-safe HTTP fetcher with manual redirect validation, timeout, and streaming byte cap. */
export async function safeFetch(rawUrl: string, opts: SafeFetchOptions = {}): Promise<SafeFetchResult> {
	const fetchImpl = opts.fetch ?? fetch;
	const dnsLookup = opts.dnsLookup ?? defaultDnsLookup;
	const timeoutMs = opts.timeoutMs ?? 10_000;
	const maxBytes = opts.maxBytes ?? 2 * 1024 * 1024;
	const maxRedirects = opts.maxRedirects ?? 5;

	let currentUrl = rawUrl;
	for (let hop = 0; hop <= maxRedirects; hop++) {
		const validated = await assertSafeUrl(currentUrl, dnsLookup);
		const controller = new AbortController();
		const timer = setTimeout(() => controller.abort(), timeoutMs);
		let res: Response;
		try {
			res = await fetchImpl(validated.toString(), {
				method: opts.method ?? 'GET',
				headers: {
					'user-agent': 'SharableSecurityScanner/0.1 (+https://sharable.work)',
					...opts.headers,
				},
				body: opts.body,
				redirect: 'manual',
				signal: controller.signal,
			});
		} finally {
			clearTimeout(timer);
		}

		if (res.status >= 300 && res.status < 400) {
			const loc = res.headers.get('location');
			if (loc) {
				if (hop === maxRedirects) {
					throw new SsrfBlockedError(`Too many redirects (>${maxRedirects}).`, currentUrl);
				}
				currentUrl = new URL(loc, validated).toString();
				continue;
			}
		}

		const headers: Record<string, string> = {};
		res.headers.forEach((v, k) => {
			headers[k.toLowerCase()] = v;
		});

		const chunks: Uint8Array[] = [];
		let total = 0;
		let truncated = false;
		if (res.body && opts.method !== 'HEAD') {
			const reader = res.body.getReader();
			try {
				for (;;) {
					const { done, value } = await reader.read();
					if (done) break;
					if (!value) continue;
					if (total + value.byteLength > maxBytes) {
						const remaining = maxBytes - total;
						if (remaining > 0) chunks.push(value.subarray(0, remaining));
						truncated = true;
						await reader.cancel().catch(() => {});
						break;
					}
					chunks.push(value);
					total += value.byteLength;
				}
			} finally {
				reader.releaseLock();
			}
		}

		const body = new Uint8Array(chunks.reduce((acc, c) => acc + c.byteLength, 0));
		let offset = 0;
		for (const c of chunks) {
			body.set(c, offset);
			offset += c.byteLength;
		}

		return {
			url: validated.toString(),
			status: res.status,
			headers,
			body,
			text: () => new TextDecoder().decode(body),
			truncated,
		};
	}

	throw new SsrfBlockedError('Unexpected redirect termination.', rawUrl);
}
