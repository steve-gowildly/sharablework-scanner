import {
	type ColumnDef,
	classifyFieldSensitivity,
	type DatabaseInfo,
	type ForeignKeyDef,
	type RlsPolicyDef,
	type RpcFunctionDef,
	type StorageBucketDef,
	type TableDef,
	type ViewDef,
} from '@sharable/app-ir';

/** Standard read-only Postgres introspection queries safe for Lovable Cloud / Supabase databases. */
export const INTROSPECTION_QUERIES = {
	tables: `
SELECT
  n.nspname AS schema,
  c.relname AS table_name,
  c.relrowsecurity AS rls_enabled,
  c.relforcerowsecurity AS rls_forced
FROM pg_catalog.pg_class c
JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
WHERE c.relkind IN ('r', 'p')
  AND n.nspname IN ('public')
ORDER BY n.nspname, c.relname
`.trim(),

	columns: `
SELECT
  table_schema AS schema,
  table_name,
  column_name,
  data_type,
  is_nullable,
  column_default
FROM information_schema.columns
WHERE table_schema IN ('public')
ORDER BY table_schema, table_name, ordinal_position
`.trim(),

	foreignKeys: `
SELECT
  tc.table_schema AS schema,
  tc.table_name,
  kcu.column_name,
  ccu.table_schema AS referenced_schema,
  ccu.table_name AS referenced_table,
  ccu.column_name AS referenced_column
FROM information_schema.table_constraints tc
JOIN information_schema.key_column_usage kcu
  ON tc.constraint_name = kcu.constraint_name AND tc.table_schema = kcu.table_schema
JOIN information_schema.constraint_column_usage ccu
  ON ccu.constraint_name = tc.constraint_name AND ccu.table_schema = tc.table_schema
WHERE tc.constraint_type = 'FOREIGN KEY'
  AND tc.table_schema IN ('public')
`.trim(),

	policies: `
SELECT
  schemaname AS schema,
  tablename AS table_name,
  policyname AS policy_name,
  permissive,
  roles,
  cmd AS command,
  qual AS using_expr,
  with_check AS with_check_expr
FROM pg_catalog.pg_policies
WHERE schemaname IN ('public', 'storage')
ORDER BY schemaname, tablename, policyname
`.trim(),

	views: `
SELECT
  n.nspname AS schema,
  c.relname AS view_name,
  COALESCE(c.reloptions::text, '') AS reloptions
FROM pg_catalog.pg_class c
JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
WHERE c.relkind = 'v'
  AND n.nspname IN ('public')
ORDER BY n.nspname, c.relname
`.trim(),

	rpcFunctions: `
SELECT
  n.nspname AS schema,
  p.proname AS function_name,
  p.prosecdef AS security_definer,
  COALESCE(array_to_string(p.proconfig, ','), '') AS config,
  pg_catalog.pg_get_functiondef(p.oid) AS definition
FROM pg_catalog.pg_proc p
JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
WHERE n.nspname IN ('public')
  AND p.prokind = 'f'
ORDER BY n.nspname, p.proname
`.trim(),

	storageBuckets: `
SELECT
  id,
  name,
  public AS is_public
FROM storage.buckets
ORDER BY name
`.trim(),
} as const;

export interface LiveIntrospectionRows {
	tables?: Record<string, unknown>[];
	columns?: Record<string, unknown>[];
	foreignKeys?: Record<string, unknown>[];
	policies?: Record<string, unknown>[];
	views?: Record<string, unknown>[];
	rpcFunctions?: Record<string, unknown>[];
	storageBuckets?: Record<string, unknown>[];
}

function asBool(v: unknown): boolean {
	return v === true || v === 'true' || v === 't' || v === 'YES' || v === 1;
}

function parseRoles(v: unknown): string[] {
	if (Array.isArray(v)) return v.map(String);
	if (typeof v === 'string') {
		return v
			.replace(/^\{|\}$/g, '')
			.split(',')
			.map((s) => s.trim().replace(/^"|"$/g, ''))
			.filter(Boolean);
	}
	return ['public'];
}

/** Convert raw Postgres catalog rows returned by Lovable MCP `query_database` into a normalized `DatabaseInfo`. */
export function buildLiveDatabaseInfo(rows: LiveIntrospectionRows): DatabaseInfo {
	const tableMap = new Map<string, TableDef>();
	const keyOf = (schema: string, name: string) => `${schema}.${name}`.toLowerCase();

	for (const r of rows.tables ?? []) {
		const schema = String(r.schema ?? 'public');
		const name = String(r.table_name ?? '');
		if (!name) continue;
		tableMap.set(keyOf(schema, name), {
			schema,
			name,
			columns: [],
			foreignKeys: [],
			rlsEnabled: asBool(r.rls_enabled),
			rlsForced: asBool(r.rls_forced),
		});
	}

	for (const r of rows.columns ?? []) {
		const schema = String(r.schema ?? 'public');
		const tableName = String(r.table_name ?? '');
		const colName = String(r.column_name ?? '');
		if (!tableName || !colName) continue;
		const t = tableMap.get(keyOf(schema, tableName));
		if (!t) continue;
		const col: ColumnDef = {
			name: colName,
			type: String(r.data_type ?? 'text'),
			nullable: asBool(r.is_nullable),
			defaultValue: r.column_default != null ? String(r.column_default) : undefined,
			sensitivity: classifyFieldSensitivity(colName),
		};
		t.columns.push(col);
	}

	for (const r of rows.foreignKeys ?? []) {
		const schema = String(r.schema ?? 'public');
		const tableName = String(r.table_name ?? '');
		const t = tableMap.get(keyOf(schema, tableName));
		if (!t) continue;
		const fk: ForeignKeyDef = {
			column: String(r.column_name ?? ''),
			referencedSchema: String(r.referenced_schema ?? 'public'),
			referencedTable: String(r.referenced_table ?? ''),
			referencedColumn: String(r.referenced_column ?? 'id'),
		};
		if (fk.column && fk.referencedTable) t.foreignKeys.push(fk);
	}

	const policies: RlsPolicyDef[] = (rows.policies ?? []).map((r) => {
		const cmdRaw = String(r.command ?? 'ALL').toUpperCase();
		const command = (
			['ALL', 'SELECT', 'INSERT', 'UPDATE', 'DELETE'].includes(cmdRaw) ? cmdRaw : 'ALL'
		) as RlsPolicyDef['command'];
		return {
			schema: String(r.schema ?? 'public'),
			table: String(r.table_name ?? ''),
			name: String(r.policy_name ?? ''),
			command,
			permissive: String(r.permissive ?? 'PERMISSIVE').toUpperCase() !== 'RESTRICTIVE',
			roles: parseRoles(r.roles),
			using: r.using_expr != null ? String(r.using_expr) : undefined,
			withCheck: r.with_check_expr != null ? String(r.with_check_expr) : undefined,
		};
	});

	const views: ViewDef[] = (rows.views ?? []).map((r) => ({
		schema: String(r.schema ?? 'public'),
		name: String(r.view_name ?? ''),
		securityInvoker: /security_invoker\s*=\s*(true|on|1)/i.test(String(r.reloptions ?? '')),
	}));

	const rpcFunctions: RpcFunctionDef[] = (rows.rpcFunctions ?? []).map((r) => {
		const config = String(r.config ?? '');
		const def = String(r.definition ?? '');
		return {
			schema: String(r.schema ?? 'public'),
			name: String(r.function_name ?? ''),
			securityDefiner: asBool(r.security_definer),
			hasSearchPath: /search_path\s*=/i.test(config) || /SET\s+search_path\b/i.test(def),
			usesAuthUid: /\bauth\.uid\s*\(\s*\)/i.test(def) || /\bauth\.role\s*\(\s*\)/i.test(def),
		};
	});

	const storageBuckets: StorageBucketDef[] = (rows.storageBuckets ?? []).map((r) => ({
		id: String(r.id ?? ''),
		name: String(r.name ?? r.id ?? ''),
		isPublic: asBool(r.is_public),
	}));

	return {
		source: 'live-db',
		tables: [...tableMap.values()],
		views,
		policies,
		rpcFunctions,
		storageBuckets,
		enums: {},
	};
}
