import { buildAppIRFromFiles, ingestUrl } from '@sharable/app-ir';
import { DEMO_VULNERABLE_PROJECT, FakeLovableServer, ingestLovableProject, LovableMcpClient } from '@sharable/lovable';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createMigrationHandoffToken, verifyMigrationHandoffToken } from './handoff.ts';
import { formatMarkdown, formatSarif, formatTerminal } from './reporters.ts';
import { scanAppIR } from './scan.ts';

function fakeJwt(payload: Record<string, unknown>): string {
	const head = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
	const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
	return `${head}.${body}.fakesig1234567890`;
}

describe('Layer 1: Live URL & passive PostgREST scanner', () => {
	it('detects exposed Supabase tables (CVE-2025-48757) without storing PII row values, plus leaked service_role & sourcemaps', async () => {
		const anon = fakeJwt({ iss: 'supabase', role: 'anon' });
		const service = fakeJwt({ iss: 'supabase', role: 'service_role' });

		const fakeFetch: typeof fetch = async (input) => {
			const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
			if (url === 'https://leaky.lovable.app/') {
				return new Response(
					'<html><head><title>Leaky CRM</title><script type="module" src="/assets/index.js"></script></head></html>',
					{ status: 200, headers: { 'content-type': 'text/html' } },
				);
			}
			if (url === 'https://leaky.lovable.app/assets/index.js') {
				return new Response(
					`const sb="https://leakyproj.supabase.co";const a="${anon}";const s="${service}";//# sourceMappingURL=index.js.map`,
					{ status: 200, headers: { 'content-type': 'application/javascript' } },
				);
			}
			if (url === 'https://leaky.lovable.app/assets/index.js.map') {
				return new Response('{"version":3}', { status: 200, headers: { 'content-type': 'application/json' } });
			}
			if (url === 'https://leakyproj.supabase.co/rest/v1/') {
				return new Response(
					JSON.stringify({
						paths: {
							'/': {},
							'/customers': {},
							'/rpc/reset_all': {},
						},
						definitions: {
							customers: { properties: { id: {}, email: {}, ssn: {} } },
						},
					}),
					{ status: 200, headers: { 'content-type': 'application/openapi+json' } },
				);
			}
			if (url.startsWith('https://leakyproj.supabase.co/rest/v1/customers')) {
				return new Response(JSON.stringify([{ id: '1', email: 'alice@secret.com', ssn: '123-45-6789' }]), {
					status: 206,
					headers: { 'content-type': 'application/json', 'content-range': '0-0/412' },
				});
			}
			if (url === 'https://leakyproj.supabase.co/auth/v1/settings') {
				return new Response(JSON.stringify({ disable_signup: false, mailer_autoconfirm: true }), {
					status: 200,
					headers: { 'content-type': 'application/json' },
				});
			}
			return new Response('not found', { status: 404 });
		};
		const publicDns = async () => [{ address: '93.184.216.34', family: 4 }];

		const ir = await ingestUrl('https://leaky.lovable.app', { fetch: fakeFetch, dnsLookup: publicDns });
		const report = await scanAppIR(ir, { fetch: fakeFetch, dnsLookup: publicDns });

		expect(report.grade).toBe('F');
		const ruleIds = report.findings.map((f) => f.ruleId);
		expect(ruleIds).toContain('SECRET_SERVICE_ROLE_EXPOSED');
		expect(ruleIds).toContain('SUPABASE_UNAUTH_TABLE_READ');
		expect(ruleIds).toContain('SOURCEMAP_EXPOSED');
		expect(ruleIds).toContain('SUPABASE_OPEN_AUTOCONFIRM_SIGNUP');

		// Ensure ZERO third-party PII row values were stored anywhere in the report!
		const serialized = JSON.stringify(report);
		expect(serialized).not.toContain('alice@secret.com');
		expect(serialized).not.toContain('123-45-6789');
		expect(serialized).not.toContain(service);
	});
});

describe('Layer 2 & 3: Static + Live DB drift scan via FakeLovableServer', () => {
	const fake = new FakeLovableServer([DEMO_VULNERABLE_PROJECT]);

	beforeAll(async () => {
		await fake.start();
	});
	afterAll(async () => {
		await fake.stop();
	});

	it('catches RLS disabled, live schema drift, open Edge Function AI proxy, client localStorage admin check, and generates SARIF + signed handoff', async () => {
		const mcp = new LovableMcpClient({ apiKey: 'lov_test', url: fake.mcpUrl });
		try {
			const ir = await ingestLovableProject(mcp, DEMO_VULNERABLE_PROJECT.id);
			const report = await scanAppIR(ir, { enablePassiveBackendProbes: false });

			expect(report.grade).toBe('F');
			const ruleIds = report.findings.map((f) => f.ruleId);
			expect(ruleIds).toContain('LIVE_DB_RLS_DISABLED');
			expect(ruleIds).toContain('LIVE_DB_DRIFT_UNDOCUMENTED_TABLE');
			expect(ruleIds).toContain('EDGE_FN_VERIFY_JWT_DISABLED');
			expect(ruleIds).toContain('EDGE_FN_OPEN_AI_PROXY');
			expect(ruleIds).toContain('CLIENT_SIDE_ADMIN_CHECK');
			expect(ruleIds).toContain('LIVE_DB_PUBLIC_STORAGE_BUCKET');

			// Verify SARIF, Markdown, Terminal outputs
			const sarif = formatSarif(report);
			expect(sarif.version).toBe('2.1.0');
			expect(formatMarkdown(report)).toContain('Eliminated in Sharable');
			expect(formatTerminal(report)).toContain('Grade: F');

			// Verify signed Migration Handoff token round-trip & tamper detection
			const token = createMigrationHandoffToken(ir, report, 'test-hmac-secret');
			const verified = verifyMigrationHandoffToken(token, 'test-hmac-secret');
			expect(verified?.scanId).toBe(report.id);
			expect(verified?.tables.map((t) => t.name)).toContain('customers');
			expect(verifyMigrationHandoffToken(token, 'wrong-secret')).toBeNull();
		} finally {
			await mcp.close();
		}
	});

	it('gives a clean grade A to a properly hardened Supabase project', async () => {
		const ir = buildAppIRFromFiles(
			[
				{
					path: 'supabase/migrations/001_secure.sql',
					size: 300,
					content: `
						CREATE TABLE public.notes (id uuid PRIMARY KEY, user_id uuid NOT NULL, body text);
						ALTER TABLE public.notes ENABLE ROW LEVEL SECURITY;
						CREATE POLICY "own_notes" ON public.notes FOR ALL TO authenticated
							USING (auth.uid() = user_id) WITH CHECK (auth.uid() = user_id);
					`,
				},
			],
			{ sourceKind: 'directory', target: '/clean-app', name: 'Clean App' },
		);
		const report = await scanAppIR(ir, { enablePassiveBackendProbes: false });
		expect(report.grade).toBe('A');
		expect(report.score).toBe(100);
		expect(report.findings).toHaveLength(0);
	});
});
