import { describe, expect, it } from 'vitest';
import { ingestUrl } from './ingestors/url.ts';
import { decodeJwtPayload, extractSurfaceSignals } from './parsers/frontend.ts';
import {
	mergeDatabaseInfo,
	parseSqlMigrations,
	parseSupabaseConfigToml,
	parseSupabaseTypesFile,
} from './parsers/supabase.ts';

function fakeJwt(payload: Record<string, unknown>): string {
	const head = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
	const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
	return `${head}.${body}.fakesignature123456`;
}

describe('Supabase & frontend parsers', () => {
	it('parses SQL migrations for tables, RLS flags, policies, RPCs, views, and storage buckets', () => {
		const sql = `
			CREATE TABLE public.customers (
				id uuid PRIMARY KEY,
				email text NOT NULL,
				credit_card text
			);
			CREATE TABLE public.orders (
				id uuid PRIMARY KEY,
				customer_id uuid REFERENCES public.customers(id)
			);
			ALTER TABLE public.orders ENABLE ROW LEVEL SECURITY;
			CREATE POLICY "anyone_read" ON public.orders FOR SELECT TO anon USING (true);
			CREATE FUNCTION public.admin_wipe() RETURNS void LANGUAGE sql SECURITY DEFINER AS $$ DELETE FROM public.orders; $$;
			CREATE VIEW public.customer_summary AS SELECT id, email FROM public.customers;
			INSERT INTO storage.buckets (id, name, public) VALUES ('uploads', 'uploads', true);
		`;
		const db = parseSqlMigrations([{ path: 'supabase/migrations/001.sql', content: sql }]);
		expect(db.source).toBe('migrations');
		expect(db.tables).toHaveLength(2);

		const customers = db.tables.find((t) => t.name === 'customers')!;
		expect(customers.rlsEnabled).toBe(false);
		expect(customers.columns.find((c) => c.name === 'email')?.sensitivity).toContain('pii');
		expect(customers.columns.find((c) => c.name === 'credit_card')?.sensitivity).toContain('financial');

		const orders = db.tables.find((t) => t.name === 'orders')!;
		expect(orders.rlsEnabled).toBe(true);
		expect(orders.foreignKeys[0]).toMatchObject({ column: 'customer_id', referencedTable: 'customers' });

		expect(db.policies[0]).toMatchObject({ table: 'orders', command: 'SELECT', roles: ['anon'], using: 'true' });
		expect(db.rpcFunctions[0]).toMatchObject({ name: 'admin_wipe', securityDefiner: true, hasSearchPath: false });
		expect(db.views[0]).toMatchObject({ name: 'customer_summary', securityInvoker: false });
		expect(db.storageBuckets[0]).toMatchObject({ id: 'uploads', isPublic: true });
	});

	it('parses supabase/types.ts and merges with SQL migrations', () => {
		const ts = `
			export type Database = {
				public: {
					Tables: {
						leads: {
							Row: { id: string; email: string | null; };
							Relationships: [];
						};
					};
				};
			};
		`;
		const tsTables = parseSupabaseTypesFile(ts, 'src/integrations/supabase/types.ts');
		expect(tsTables).toHaveLength(1);
		expect(tsTables[0].columns.map((c) => c.name)).toEqual(['id', 'email']);
		expect(tsTables[0].columns[1].nullable).toBe(true);

		const merged = mergeDatabaseInfo(parseSqlMigrations([]), tsTables);
		expect(merged.source).toBe('supabase-types');
		expect(merged.tables).toHaveLength(1);
	});

	it('parses supabase/config.toml verify_jwt flags', () => {
		const toml = `
			[functions.chat-proxy]
			verify_jwt = false
			[functions.billing]
			verify_jwt = true
		`;
		const map = parseSupabaseConfigToml(toml);
		expect(map.get('chat-proxy')).toEqual({ verifyJwt: false });
		expect(map.get('billing')).toEqual({ verifyJwt: true });
	});

	it('distinguishes supabase anon keys from leaked service_role keys', () => {
		const anon = fakeJwt({ iss: 'supabase', role: 'anon' });
		const service = fakeJwt({ iss: 'supabase', role: 'service_role' });
		expect(decodeJwtPayload(service)?.role).toBe('service_role');

		const signals = extractSurfaceSignals([
			{
				name: 'bundle.js',
				content: `const u = "https://abc12345.supabase.co"; const a="${anon}"; const s="${service}";`,
			},
		]);
		expect(signals.supabaseUrls).toEqual(['https://abc12345.supabase.co']);
		expect(signals.discoveredKeys.find((k) => k.kind === 'supabase-anon-key')?.raw).toBe(anon);
		// Service role key must NEVER store raw value
		const srv = signals.discoveredKeys.find((k) => k.kind === 'supabase-service-role-key');
		expect(srv).toBeDefined();
		expect(srv?.raw).toBeUndefined();
	});

	it('ingests a live URL, its bundles, source map check, and embedded Supabase metadata', async () => {
		const anon = fakeJwt({ iss: 'supabase', role: 'anon' });
		const responses: Record<string, { status: number; body: string; contentType: string }> = {
			'https://demo.lovable.app/': {
				status: 200,
				contentType: 'text/html',
				body: '<html><head><title>Demo App</title><script type="module" src="/assets/app.js"></script></head></html>',
			},
			'https://demo.lovable.app/assets/app.js': {
				status: 200,
				contentType: 'application/javascript',
				body: `const url="https://demoproj.supabase.co";const key="${anon}";//# sourceMappingURL=app.js.map`,
			},
			'https://demo.lovable.app/assets/app.js.map': {
				status: 200,
				contentType: 'application/json',
				body: '{"version":3}',
			},
		};
		const fakeFetch: typeof fetch = async (input) => {
			const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
			const hit = responses[url];
			if (!hit) return new Response('not found', { status: 404 });
			return new Response(hit.body, { status: hit.status, headers: { 'content-type': hit.contentType } });
		};
		const publicDns = async () => [{ address: '93.184.216.34', family: 4 }];

		const ir = await ingestUrl('https://demo.lovable.app', { fetch: fakeFetch, dnsLookup: publicDns });
		expect(ir.provenance.platform).toBe('lovable-vite');
		expect(ir.provenance.name).toBe('Demo App');
		expect(ir.http?.bundles[0].hasSourceMap).toBe(true);
		expect(ir.backend.supabaseUrls).toEqual(['https://demoproj.supabase.co']);
		expect(ir.backend.discoveredKeys[0].kind).toBe('supabase-anon-key');
	});
});
