import { classifyFieldSensitivity } from '../sensitivity.ts';
import type {
	ColumnDef,
	DatabaseInfo,
	ForeignKeyDef,
	RlsPolicyDef,
	RpcFunctionDef,
	StorageBucketDef,
	TableDef,
	ViewDef,
} from '../types.ts';

/** Compute 1-based line number of a character offset. */
function lineAt(source: string, index: number): number {
	let line = 1;
	for (let i = 0; i < index && i < source.length; i++) {
		if (source.charCodeAt(i) === 10) line++;
	}
	return line;
}

/** Strip SQL line & block comments while preserving newlines for accurate line numbers. */
function stripSqlComments(sql: string): string {
	return sql
		.replace(/--[^\n]*/g, (m) => ' '.repeat(m.length))
		.replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, ' '));
}

function unquoteIdent(raw: string): string {
	return raw.trim().replace(/^"(.*)"$/, '$1');
}

function parseQualifiedName(raw: string): { schema: string; name: string } {
	const cleaned = raw.trim();
	const dot = cleaned.indexOf('.');
	if (dot === -1) return { schema: 'public', name: unquoteIdent(cleaned) };
	return {
		schema: unquoteIdent(cleaned.slice(0, dot)),
		name: unquoteIdent(cleaned.slice(dot + 1)),
	};
}

function splitTopLevelCommas(body: string): string[] {
	const parts: string[] = [];
	let depth = 0;
	let inSingle = false;
	let start = 0;
	for (let i = 0; i < body.length; i++) {
		const ch = body[i];
		if (ch === "'" && body[i - 1] !== '\\') {
			inSingle = !inSingle;
			continue;
		}
		if (inSingle) continue;
		if (ch === '(') depth++;
		else if (ch === ')') depth = Math.max(0, depth - 1);
		else if (ch === ',' && depth === 0) {
			parts.push(body.slice(start, i));
			start = i + 1;
		}
	}
	if (start < body.length) parts.push(body.slice(start));
	return parts;
}

function extractBalancedParens(text: string, openIndex: number): { content: string; endIndex: number } | null {
	if (text[openIndex] !== '(') return null;
	let depth = 0;
	let inSingle = false;
	for (let i = openIndex; i < text.length; i++) {
		const ch = text[i];
		if (ch === "'" && text[i - 1] !== '\\') {
			inSingle = !inSingle;
			continue;
		}
		if (inSingle) continue;
		if (ch === '(') depth++;
		else if (ch === ')') {
			depth--;
			if (depth === 0) {
				return { content: text.slice(openIndex + 1, i), endIndex: i };
			}
		}
	}
	return null;
}

/** Parse Supabase/Postgres SQL migrations into tables, RLS flags, policies, RPCs, views, and storage buckets. */
export function parseSqlMigrations(files: { path: string; content: string }[]): DatabaseInfo {
	const tableMap = new Map<string, TableDef>();
	const views: ViewDef[] = [];
	const policies: RlsPolicyDef[] = [];
	const rpcFunctions: RpcFunctionDef[] = [];
	const storageBuckets: StorageBucketDef[] = [];
	const enums: Record<string, string[]> = {};

	const keyOf = (schema: string, name: string) => `${schema}.${name}`.toLowerCase();
	const ensureTable = (schema: string, name: string, sourceFile?: string, line?: number): TableDef => {
		const k = keyOf(schema, name);
		let t = tableMap.get(k);
		if (!t) {
			t = {
				schema,
				name,
				columns: [],
				foreignKeys: [],
				rlsEnabled: null,
				rlsForced: null,
				sourceFile,
				line,
			};
			tableMap.set(k, t);
		}
		return t;
	};

	const sorted = [...files].sort((a, b) => a.path.localeCompare(b.path));

	for (const file of sorted) {
		const clean = stripSqlComments(file.content);

		// 1. CREATE TABLE [IF NOT EXISTS] [schema.]name (...)
		const createTableRe =
			/\bCREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?((?:"[^"]+"|[a-zA-Z_][\w$]*)(?:\.(?:"[^"]+"|[a-zA-Z_][\w$]*))?)\s*\(/gi;
		for (let m = createTableRe.exec(clean); m; m = createTableRe.exec(clean)) {
			const { schema, name } = parseQualifiedName(m[1]);
			const openParen = m.index + m[0].length - 1;
			const balanced = extractBalancedParens(clean, openParen);
			const table = ensureTable(schema, name, file.path, lineAt(clean, m.index));
			if (table.rlsEnabled === null) table.rlsEnabled = false; // Postgres default: RLS disabled until ALTER TABLE
			if (!balanced) continue;

			for (const rawItem of splitTopLevelCommas(balanced.content)) {
				const item = rawItem.trim();
				if (!item) continue;
				// Table-level FOREIGN KEY
				const fkMatch =
					/^(?:CONSTRAINT\s+\S+\s+)?FOREIGN\s+KEY\s*\(\s*("?[\w$]+"?)\s*\)\s+REFERENCES\s+((?:"[^"]+"|[a-zA-Z_][\w$]*)(?:\.(?:"[^"]+"|[a-zA-Z_][\w$]*))?)\s*\(\s*("?[\w$]+"?)\s*\)/i.exec(
						item,
					);
				if (fkMatch) {
					const ref = parseQualifiedName(fkMatch[2]);
					table.foreignKeys.push({
						column: unquoteIdent(fkMatch[1]),
						referencedSchema: ref.schema,
						referencedTable: ref.name,
						referencedColumn: unquoteIdent(fkMatch[3]),
					});
					continue;
				}
				if (/^(CONSTRAINT|PRIMARY\s+KEY|UNIQUE|CHECK|EXCLUDE)\b/i.test(item)) continue;

				const colMatch = /^("[^"]+"|[a-zA-Z_][\w$]*)\s+([a-zA-Z_][\w$]*(?:\s*\([^)]*\))?(?:\[\])?)/i.exec(item);
				if (!colMatch) continue;
				const colName = unquoteIdent(colMatch[1]);
				const colType = colMatch[2].trim();
				const col: ColumnDef = {
					name: colName,
					type: colType,
					nullable: !/\bNOT\s+NULL\b/i.test(item) && !/\bPRIMARY\s+KEY\b/i.test(item),
					isPrimaryKey: /\bPRIMARY\s+KEY\b/i.test(item) || undefined,
					sensitivity: classifyFieldSensitivity(colName),
				};
				if (!table.columns.some((c) => c.name === col.name)) {
					table.columns.push(col);
				}

				const inlineRef =
					/\bREFERENCES\s+((?:"[^"]+"|[a-zA-Z_][\w$]*)(?:\.(?:"[^"]+"|[a-zA-Z_][\w$]*))?)\s*(?:\(\s*("?[\w$]+"?)\s*\))?/i.exec(
						item,
					);
				if (inlineRef) {
					const ref = parseQualifiedName(inlineRef[1]);
					table.foreignKeys.push({
						column: colName,
						referencedSchema: ref.schema,
						referencedTable: ref.name,
						referencedColumn: inlineRef[2] ? unquoteIdent(inlineRef[2]) : 'id',
					});
				}
			}
		}

		// 2. ALTER TABLE ... ENABLE/DISABLE/FORCE ROW LEVEL SECURITY
		const alterRlsRe =
			/\bALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?((?:"[^"]+"|[a-zA-Z_][\w$]*)(?:\.(?:"[^"]+"|[a-zA-Z_][\w$]*))?)\s+(ENABLE|DISABLE|FORCE|NO\s+FORCE)\s+ROW\s+LEVEL\s+SECURITY\b/gi;
		for (let m = alterRlsRe.exec(clean); m; m = alterRlsRe.exec(clean)) {
			const { schema, name } = parseQualifiedName(m[1]);
			const action = m[2].toUpperCase().replace(/\s+/g, ' ');
			const table = ensureTable(schema, name, file.path, lineAt(clean, m.index));
			if (action === 'ENABLE') table.rlsEnabled = true;
			else if (action === 'DISABLE') table.rlsEnabled = false;
			else if (action === 'FORCE') table.rlsForced = true;
			else if (action === 'NO FORCE') table.rlsForced = false;
		}

		// 3. CREATE POLICY "name" ON [schema.]table [AS PERMISSIVE|RESTRICTIVE] [FOR cmd] [TO roles] [USING (...)] [WITH CHECK (...)]
		const policyRe =
			/\bCREATE\s+POLICY\s+("[^"]+"|[a-zA-Z_][\w$]*)\s+ON\s+((?:"[^"]+"|[a-zA-Z_][\w$]*)(?:\.(?:"[^"]+"|[a-zA-Z_][\w$]*))?)([\s\S]*?);/gi;
		for (let m = policyRe.exec(clean); m; m = policyRe.exec(clean)) {
			const policyName = unquoteIdent(m[1]);
			const { schema, name: tableName } = parseQualifiedName(m[2]);
			const clause = m[3];
			const permissive = !/\bAS\s+RESTRICTIVE\b/i.test(clause);
			const cmdMatch = /\bFOR\s+(ALL|SELECT|INSERT|UPDATE|DELETE)\b/i.exec(clause);
			const command = (cmdMatch ? cmdMatch[1].toUpperCase() : 'ALL') as RlsPolicyDef['command'];
			const toMatch = /\bTO\s+([\s\S]*?)(?=\bUSING\b|\bWITH\s+CHECK\b|$)/i.exec(clause);
			const roles = toMatch
				? toMatch[1]
						.split(',')
						.map((r) => unquoteIdent(r))
						.filter(Boolean)
				: ['public'];

			let usingExpr: string | undefined;
			const usingIdx = clause.search(/\bUSING\s*\(/i);
			if (usingIdx !== -1) {
				const openIdx = clause.indexOf('(', usingIdx);
				const bal = extractBalancedParens(clause, openIdx);
				if (bal) usingExpr = bal.content.trim();
			}

			let withCheckExpr: string | undefined;
			const checkIdx = clause.search(/\bWITH\s+CHECK\s*\(/i);
			if (checkIdx !== -1) {
				const openIdx = clause.indexOf('(', checkIdx);
				const bal = extractBalancedParens(clause, openIdx);
				if (bal) withCheckExpr = bal.content.trim();
			}

			policies.push({
				schema,
				table: tableName,
				name: policyName,
				command,
				permissive,
				roles,
				using: usingExpr,
				withCheck: withCheckExpr,
				sourceFile: file.path,
				line: lineAt(clean, m.index),
			});
		}

		// 4. CREATE [OR REPLACE] FUNCTION ...
		const fnRe =
			/\bCREATE\s+(?:OR\s+REPLACE\s+)?FUNCTION\s+((?:"[^"]+"|[a-zA-Z_][\w$]*)(?:\.(?:"[^"]+"|[a-zA-Z_][\w$]*))?)\s*\([\s\S]*?(?=\bCREATE\s+(?:OR\s+REPLACE\s+)?(?:FUNCTION|TABLE|VIEW|POLICY|TRIGGER|INDEX)\b|$)/gi;
		for (let m = fnRe.exec(clean); m; m = fnRe.exec(clean)) {
			const { schema, name } = parseQualifiedName(m[1]);
			const block = m[0];
			rpcFunctions.push({
				schema,
				name,
				securityDefiner: /\bSECURITY\s+DEFINER\b/i.test(block),
				hasSearchPath: /\bSET\s+search_path\b/i.test(block),
				usesAuthUid: /\bauth\.uid\s*\(\s*\)/i.test(block) || /\bauth\.role\s*\(\s*\)/i.test(block),
				sourceFile: file.path,
				line: lineAt(clean, m.index),
			});
		}

		// 5. CREATE [OR REPLACE] VIEW ...
		const viewRe =
			/\bCREATE\s+(?:OR\s+REPLACE\s+)?VIEW\s+((?:"[^"]+"|[a-zA-Z_][\w$]*)(?:\.(?:"[^"]+"|[a-zA-Z_][\w$]*))?)([\s\S]*?)\bAS\b/gi;
		for (let m = viewRe.exec(clean); m; m = viewRe.exec(clean)) {
			const { schema, name } = parseQualifiedName(m[1]);
			const opts = m[2];
			views.push({
				schema,
				name,
				securityInvoker: /\bsecurity_invoker\s*=\s*(true|on|1)\b/i.test(opts),
				sourceFile: file.path,
				line: lineAt(clean, m.index),
			});
		}

		// 6. CREATE TYPE ... AS ENUM (...)
		const enumRe =
			/\bCREATE\s+TYPE\s+((?:"[^"]+"|[a-zA-Z_][\w$]*)(?:\.(?:"[^"]+"|[a-zA-Z_][\w$]*))?)\s+AS\s+ENUM\s*\(([^)]+)\)/gi;
		for (let m = enumRe.exec(clean); m; m = enumRe.exec(clean)) {
			const { name } = parseQualifiedName(m[1]);
			const vals = [...m[2].matchAll(/'([^']+)'/g)].map((v) => v[1]);
			if (vals.length) enums[name] = vals;
		}

		// 7. INSERT INTO storage.buckets (id, name, public) VALUES (...)
		const bucketRe = /\bINSERT\s+INTO\s+storage\.buckets\s*\(([^)]+)\)\s*VALUES\s*\(([^)]+)\)/gi;
		for (let m = bucketRe.exec(clean); m; m = bucketRe.exec(clean)) {
			const cols = m[1].split(',').map((c) => unquoteIdent(c).toLowerCase());
			const vals = m[2].split(',').map((v) => v.trim());
			const idIdx = cols.indexOf('id');
			const nameIdx = cols.indexOf('name');
			const pubIdx = cols.indexOf('public');
			const idVal = idIdx >= 0 ? vals[idIdx]?.replace(/^'|'$/g, '') : undefined;
			const nameVal = nameIdx >= 0 ? vals[nameIdx]?.replace(/^'|'$/g, '') : idVal;
			const pubVal = pubIdx >= 0 ? vals[pubIdx]?.toLowerCase() === 'true' : false;
			if (idVal) {
				storageBuckets.push({
					id: idVal,
					name: nameVal ?? idVal,
					isPublic: pubVal,
					sourceFile: file.path,
				});
			}
		}
	}

	return {
		source: tableMap.size > 0 || policies.length > 0 ? 'migrations' : 'none',
		tables: [...tableMap.values()],
		views,
		policies,
		rpcFunctions,
		storageBuckets,
		enums,
	};
}

/** Extract brace-delimited block `{ ... }` starting at `openBraceIndex`. */
function extractBraces(text: string, openBraceIndex: number): { content: string; endIndex: number } | null {
	if (text[openBraceIndex] !== '{') return null;
	let depth = 0;
	for (let i = openBraceIndex; i < text.length; i++) {
		const ch = text[i];
		if (ch === '{') depth++;
		else if (ch === '}') {
			depth--;
			if (depth === 0) return { content: text.slice(openBraceIndex + 1, i), endIndex: i };
		}
	}
	return null;
}

/**
 * Parse Lovable/Supabase auto-generated `src/integrations/supabase/types.ts` (or `database.types.ts`)
 * to extract exact tables, columns, nullable flags, and foreign key relationships.
 */
export function parseSupabaseTypesFile(content: string, sourceFile: string): TableDef[] {
	const tablesAnchor = /\bTables:\s*\{/.exec(content);
	if (!tablesAnchor) return [];
	const openIdx = tablesAnchor.index + tablesAnchor[0].length - 1;
	const tablesBlock = extractBraces(content, openIdx);
	if (!tablesBlock) return [];

	const tables: TableDef[] = [];
	const body = tablesBlock.content;
	let cursor = 0;

	while (cursor < body.length) {
		const tableMatch = /([a-zA-Z_][\w$]*|"[^"]+")\s*:\s*\{/g;
		tableMatch.lastIndex = cursor;
		const m = tableMatch.exec(body);
		if (!m) break;
		const tableName = unquoteIdent(m[1]);
		const braceIdx = m.index + m[0].length - 1;
		const block = extractBraces(body, braceIdx);
		if (!block) break;
		cursor = block.endIndex + 1;

		const columns: ColumnDef[] = [];
		const foreignKeys: ForeignKeyDef[] = [];

		// Parse Row: { col: type }
		const rowMatch = /\bRow:\s*\{/.exec(block.content);
		if (rowMatch) {
			const rowBlock = extractBraces(block.content, rowMatch.index + rowMatch[0].length - 1);
			if (rowBlock) {
				for (const entry of rowBlock.content.split(/[;\n]/)) {
					const colM = /^\s*([a-zA-Z_][\w$]*|"[^"]+")\s*:\s*([^;\n]+?)\s*$/.exec(entry);
					if (!colM) continue;
					const colName = unquoteIdent(colM[1]);
					const rawType = colM[2].trim();
					const nullable = /\|\s*null\b/.test(rawType);
					const cleanType = rawType.replace(/\s*\|\s*null\b/g, '').trim();
					columns.push({
						name: colName,
						type: cleanType,
						nullable,
						isPrimaryKey: colName === 'id' ? true : undefined,
						sensitivity: classifyFieldSensitivity(colName),
					});
				}
			}
		}

		// Parse Relationships: [ { columns: ["..."], referencedRelation: "...", referencedColumns: ["..."] } ]
		const relRe =
			/columns:\s*\[\s*"([^"]+)"\s*\][\s\S]*?referencedRelation:\s*"([^"]+)"[\s\S]*?referencedColumns:\s*\[\s*"([^"]+)"\s*\]/g;
		for (let rm = relRe.exec(block.content); rm; rm = relRe.exec(block.content)) {
			foreignKeys.push({
				column: rm[1],
				referencedSchema: 'public',
				referencedTable: rm[2],
				referencedColumn: rm[3],
			});
		}

		tables.push({
			schema: 'public',
			name: tableName,
			columns,
			foreignKeys,
			rlsEnabled: null,
			rlsForced: null,
			sourceFile,
		});
	}

	return tables;
}

/** Parse `supabase/config.toml` to extract `[functions.<name>] verify_jwt = <bool>`. */
export function parseSupabaseConfigToml(content: string): Map<string, { verifyJwt: boolean }> {
	const out = new Map<string, { verifyJwt: boolean }>();
	let currentFn: string | null = null;
	for (const rawLine of content.split('\n')) {
		const line = rawLine.replace(/#.*$/, '').trim();
		if (!line) continue;
		const section = /^\[(.+)\]$/.exec(line);
		if (section) {
			const fnMatch = /^functions\.(?:"([^"]+)"|'([^']+)'|([a-zA-Z0-9_-]+))$/.exec(section[1].trim());
			currentFn = fnMatch ? (fnMatch[1] ?? fnMatch[2] ?? fnMatch[3]) : null;
			continue;
		}
		if (currentFn) {
			const kv = /^verify_jwt\s*=\s*(true|false)$/i.exec(line);
			if (kv) {
				out.set(currentFn, { verifyJwt: kv[1].toLowerCase() === 'true' });
			}
		}
	}
	return out;
}

/** Merge SQL migration tables with Supabase generated TypeScript types (preserving RLS flags from SQL). */
export function mergeDatabaseInfo(migrations: DatabaseInfo, tsTables: TableDef[]): DatabaseInfo {
	const byKey = new Map<string, TableDef>();
	for (const t of migrations.tables) {
		byKey.set(`${t.schema}.${t.name}`.toLowerCase(), {
			...t,
			columns: [...t.columns],
			foreignKeys: [...t.foreignKeys],
		});
	}
	for (const ts of tsTables) {
		const k = `${ts.schema}.${ts.name}`.toLowerCase();
		const existing = byKey.get(k);
		if (!existing) {
			byKey.set(k, ts);
		} else {
			for (const c of ts.columns) {
				if (!existing.columns.some((ec) => ec.name === c.name)) existing.columns.push(c);
			}
			for (const fk of ts.foreignKeys) {
				if (!existing.foreignKeys.some((ef) => ef.column === fk.column && ef.referencedTable === fk.referencedTable)) {
					existing.foreignKeys.push(fk);
				}
			}
		}
	}
	const source: DatabaseInfo['source'] =
		migrations.source === 'migrations' ? 'migrations' : tsTables.length > 0 ? 'supabase-types' : 'none';
	return {
		...migrations,
		source,
		tables: [...byKey.values()],
	};
}
