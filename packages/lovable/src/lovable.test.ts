import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { DEMO_VULNERABLE_PROJECT, FakeLovableServer } from './fake.ts';
import { ingestLovableProject } from './ingest.ts';
import { LovableMcpClient } from './mcp-client.ts';
import { LovableRestClient } from './rest-client.ts';
import { assertReadOnlySql, UnsafeSqlError } from './sql-guard.ts';

describe('Read-only SQL guard', () => {
	it('allows valid SELECT and WITH ... SELECT introspection queries', () => {
		expect(() => assertReadOnlySql('SELECT table_name FROM information_schema.tables;')).not.toThrow();
		expect(() => assertReadOnlySql("WITH t AS (SELECT 'DELETE FROM users' AS note) SELECT * FROM t")).not.toThrow();
	});

	it('rejects mutating statements, stacked queries, SELECT INTO, locking, and dangerous pg functions', () => {
		const dangerous = [
			'DELETE FROM customers',
			'UPDATE customers SET email = null',
			'INSERT INTO customers VALUES (1)',
			'DROP TABLE customers',
			'SELECT 1; DROP TABLE customers;',
			'SELECT * INTO backup_users FROM users',
			'SELECT * FROM users FOR UPDATE',
			"SELECT pg_read_file('/etc/passwd')",
			'ALTER TABLE customers DISABLE ROW LEVEL SECURITY',
		];
		for (const q of dangerous) {
			expect(() => assertReadOnlySql(q), `expected rejection for: ${q}`).toThrow(UnsafeSqlError);
		}
	});
});

describe('FakeLovableServer MCP + REST integration', () => {
	const fake = new FakeLovableServer([DEMO_VULNERABLE_PROJECT]);

	beforeAll(async () => {
		await fake.start();
	});

	afterAll(async () => {
		await fake.stop();
	});

	it('lists workspaces, projects, and security findings via LovableRestClient', async () => {
		const rest = new LovableRestClient({ apiKey: 'lov_test_key', baseUrl: fake.baseUrl });
		const workspaces = await rest.listWorkspaces();
		expect(workspaces[0].id).toBe('ws_acme');

		const projects = await rest.listProjects('ws_acme');
		expect(projects[0].id).toBe(DEMO_VULNERABLE_PROJECT.id);

		const findings = await rest.listSecurityScanFindings(DEMO_VULNERABLE_PROJECT.id, 'scan_latest');
		expect(findings).toHaveLength(1);
		expect(findings[0].severity).toBe('critical');
	});

	it('ingests source files and live Postgres DB catalog/drift via LovableMcpClient', async () => {
		const mcp = new LovableMcpClient({ apiKey: 'lov_test_key', url: fake.mcpUrl });
		try {
			const ir = await ingestLovableProject(mcp, DEMO_VULNERABLE_PROJECT.id);
			expect(ir.provenance.platform).toBe('lovable-vite');
			expect(ir.provenance.sourceKind).toBe('lovable');
			expect(ir.files.length).toBeGreaterThanOrEqual(6);
			expect(ir.backend.edgeFunctions[0]).toMatchObject({
				name: 'ai-assistant',
				verifyJwt: false,
				usesServiceRole: true,
				callsExternalAi: true,
			});
			// Committed migration tables vs live DB drift table (`api_secrets_backup`)
			expect(ir.database.tables.map((t) => t.name)).toContain('customers');
			expect(ir.liveDatabase?.tables.map((t) => t.name)).toContain('api_secrets_backup');
			expect(ir.liveDatabase?.storageBuckets[0]).toMatchObject({ name: 'exports', isPublic: true });
		} finally {
			await mcp.close();
		}
	});
});
