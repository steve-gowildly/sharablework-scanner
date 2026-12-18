import { type AppIR, isSensitiveTableName } from '@sharable/app-ir';
import type { Finding } from '../types.ts';

function isAlwaysTrue(expr: string | undefined): boolean {
	if (!expr) return false;
	const cleaned = expr.replace(/[()\s]/g, '').toLowerCase();
	return cleaned === 'true' || cleaned === '1=1';
}

/**
 * Layer 3 scanner: audits live Postgres ground truth (from Lovable MCP `query_database`)
 * and detects schema/RLS drift between the live database and committed SQL migrations.
 */
export function runLiveDbRules(ir: AppIR): Finding[] {
	const liveDb = ir.liveDatabase;
	if (!liveDb) return [];

	const findings: Finding[] = [];
	let seq = 0;
	const nextId = (ruleId: string) => `livedb-${ruleId.toLowerCase()}-${++seq}`;

	const committedTables = new Set(ir.database.tables.map((t) => `${t.schema}.${t.name}`.toLowerCase()));

	// 1. Live tables with RLS actually disabled in Postgres right now
	for (const table of liveDb.tables) {
		if (table.schema !== 'public') continue;
		const key = `${table.schema}.${table.name}`.toLowerCase();
		const hasSensitive = table.columns.some((c) => c.sensitivity.length > 0) || isSensitiveTableName(table.name);

		if (table.rlsEnabled === false) {
			findings.push({
				id: nextId('LIVE_DB_RLS_DISABLED'),
				ruleId: 'LIVE_DB_RLS_DISABLED',
				layer: 'live-db',
				category: 'rls-database',
				severity: 'critical',
				confidence: 'high',
				cwe: 'CWE-862',
				owasp: 'A01:2021',
				title: `Live database table \`${table.name}\` currently has Row Level Security DISABLED`,
				plainEnglishImpact: hasSensitive
					? `Verified directly against your live Postgres catalog: \`${table.name}\` has RLS turned off and contains sensitive columns, meaning anyone with the public anon key can read and modify every row.`
					: `Verified directly against your live Postgres catalog: \`${table.name}\` has Row Level Security turned off.`,
				evidence: {
					table: table.name,
					details: {
						schema: table.schema,
						rlsEnabled: false,
						sensitiveColumns: table.columns.filter((c) => c.sensitivity.length > 0).map((c) => c.name),
					},
				},
				remediation: `Run \`ALTER TABLE public."${table.name}" ENABLE ROW LEVEL SECURITY;\` immediately and add strict policies.`,
				sharableMitigation:
					'Porting this app into Sharable with our in-place Supabase connector lets you revoke direct `anon` PostgREST access across every live table with one generated lockdown SQL script.',
			});
		}

		// 2. Drift detection: table exists in live DB but not in committed SQL migrations
		if (ir.database.source === 'migrations' && !committedTables.has(key)) {
			findings.push({
				id: nextId('LIVE_DB_DRIFT_UNDOCUMENTED_TABLE'),
				ruleId: 'LIVE_DB_DRIFT_UNDOCUMENTED_TABLE',
				layer: 'live-db',
				category: 'governance',
				severity: table.rlsEnabled === false ? 'high' : 'medium',
				confidence: 'high',
				title: `Undocumented live table \`${table.name}\` missing from SQL migrations (schema drift)`,
				plainEnglishImpact:
					'This table exists in your live database—likely created directly in the SQL Editor—but is absent from version-controlled migrations, making security reviews miss it.',
				evidence: { table: table.name, details: { rlsEnabled: table.rlsEnabled } },
				remediation: 'Capture this table’s DDL and RLS policies in `supabase/migrations/` or drop it if unused.',
				sharableMitigation:
					'Sharable’s open package format and Transparency Report keep every table, field classification, and policy versioned in one source of truth.',
			});
		}
	}

	// 3. Live permissive policies in pg_policies
	for (const pol of liveDb.policies) {
		const targetsAnon = pol.roles.some((r) => r.toLowerCase() === 'anon' || r.toLowerCase() === 'public');
		if (pol.permissive && (isAlwaysTrue(pol.using) || isAlwaysTrue(pol.withCheck))) {
			findings.push({
				id: nextId('LIVE_DB_PERMISSIVE_POLICY'),
				ruleId: 'LIVE_DB_PERMISSIVE_POLICY',
				layer: 'live-db',
				category: 'rls-database',
				severity: targetsAnon ? 'critical' : 'high',
				confidence: 'high',
				cwe: 'CWE-862',
				owasp: 'A01:2021',
				title: `Live RLS policy \`${pol.name}\` on \`${pol.table}\` unconditionally returns true`,
				plainEnglishImpact: targetsAnon
					? `Verified in \`pg_policies\`: anonymous visitors can ${pol.command.toLowerCase()} any row in \`${pol.table}\`.`
					: `Verified in \`pg_policies\`: every signed-in user can ${pol.command.toLowerCase()} all rows in \`${pol.table}\`.`,
				evidence: {
					table: pol.table,
					snippet: `FOR ${pol.command} TO ${pol.roles.join(', ')} USING (${pol.using ?? '-'}) WITH CHECK (${pol.withCheck ?? '-'})`,
				},
				remediation: `Drop and recreate policy \`${pol.name}\` with a proper \`auth.uid()\` ownership check.`,
				sharableMitigation:
					'Sharable enforces Record Type scopes and App Roles server-side—eliminating manual `pg_policies` drift.',
			});
		}
	}

	// 4. Live public storage buckets
	for (const b of liveDb.storageBuckets) {
		if (!b.isPublic) continue;
		findings.push({
			id: nextId('LIVE_DB_PUBLIC_STORAGE_BUCKET'),
			ruleId: 'LIVE_DB_PUBLIC_STORAGE_BUCKET',
			layer: 'live-db',
			category: 'storage',
			severity: 'medium',
			confidence: 'high',
			cwe: 'CWE-732',
			title: `Live Storage bucket \`${b.name}\` is publicly readable`,
			plainEnglishImpact:
				'Verified directly in `storage.buckets`: objects in this bucket can be fetched without signing in.',
			evidence: { snippet: `storage.buckets id=${b.id} public=true` },
			remediation: 'Switch the bucket to private unless it holds intentionally public marketing assets.',
			sharableMitigation: 'Sharable serves uploaded files through authenticated, short-lived presigned blob URLs.',
		});
	}

	return findings;
}
