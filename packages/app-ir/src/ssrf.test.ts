import { describe, expect, it } from 'vitest';
import { assertSafeUrl, isPrivateOrReservedIp, SsrfBlockedError, safeFetch } from './ssrf.ts';

describe('SSRF guard', () => {
	it('blocks private, loopback, link-local, metadata, and IPv6 internal IPs', () => {
		const blocked = [
			'127.0.0.1',
			'127.255.255.254',
			'10.0.0.1',
			'172.16.0.1',
			'172.31.255.255',
			'192.168.1.10',
			'169.254.169.254',
			'100.64.0.1',
			'0.0.0.0',
			'::1',
			'::',
			'fc00::1',
			'fd12:3456::1',
			'fe80::1',
			'::ffff:127.0.0.1',
			'::ffff:169.254.169.254',
		];
		for (const ip of blocked) {
			expect(isPrivateOrReservedIp(ip), `expected ${ip} to be blocked`).toBe(true);
		}
		expect(isPrivateOrReservedIp('93.184.216.34')).toBe(false);
		expect(isPrivateOrReservedIp('1.1.1.1')).toBe(false);
		expect(isPrivateOrReservedIp('2606:2800:220:1:248:1893:25c8:1946')).toBe(false);
	});

	it('blocks non-http protocols, credentials, localhost, and private DNS resolutions', async () => {
		const publicDns = async () => [{ address: '93.184.216.34', family: 4 }];
		const metadataDns = async () => [{ address: '169.254.169.254', family: 4 }];

		await expect(assertSafeUrl('file:///etc/passwd', publicDns)).rejects.toThrow(SsrfBlockedError);
		await expect(assertSafeUrl('http://user:pass@example.com', publicDns)).rejects.toThrow(SsrfBlockedError);
		await expect(assertSafeUrl('http://localhost:4000', publicDns)).rejects.toThrow(SsrfBlockedError);
		await expect(assertSafeUrl('http://metadata.google.internal', publicDns)).rejects.toThrow(SsrfBlockedError);
		await expect(assertSafeUrl('http://169.254.169.254/latest/meta-data/', publicDns)).rejects.toThrow(
			SsrfBlockedError,
		);
		await expect(assertSafeUrl('https://rebind.example.com', metadataDns)).rejects.toThrow(SsrfBlockedError);

		const ok = await assertSafeUrl('https://my-app.lovable.app', publicDns);
		expect(ok.hostname).toBe('my-app.lovable.app');
	});

	it('blocks redirects to private internal hosts', async () => {
		const fakeFetch: typeof fetch = async () =>
			new Response(null, {
				status: 302,
				headers: { location: 'http://169.254.169.254/latest/meta-data/' },
			});
		const publicDns = async () => [{ address: '93.184.216.34', family: 4 }];

		await expect(safeFetch('https://evil.example.com', { fetch: fakeFetch, dnsLookup: publicDns })).rejects.toThrow(
			SsrfBlockedError,
		);
	});
});
