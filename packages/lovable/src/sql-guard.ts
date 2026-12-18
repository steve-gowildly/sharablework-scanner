export class UnsafeSqlError extends Error {
	constructor(message: string) {
		super(message);
		this.name = 'UnsafeSqlError';
	}
}

/**
 * Strip SQL comments, single-quoted string literals, and dollar-quoted bodies
 * so keyword checks cannot be bypassed or fooled by literals.
 */
function sanitizeSqlForInspection(sql: string): string {
	let out = sql;
	// Remove block comments /* ... */
	out = out.replace(/\/\*[\s\S]*?\*\//g, ' ');
	// Remove line comments -- ...
	out = out.replace(/--[^\n]*/g, ' ');
	// Replace dollar-quoted strings ($tag$...$tag$ or $$...$$)
	out = out.replace(/\$([a-zA-Z_]\w*)?\$[\s\S]*?\$\1\$/g, "''");
	// Replace single-quoted string literals (handling '' escapes)
	out = out.replace(/'(?:''|[^'])*'/g, "''");
	return out.trim();
}

const FORBIDDEN_KEYWORDS = new RegExp(
	'\\b(' +
		[
			'INSERT',
			'UPDATE',
			'DELETE',
			'MERGE',
			'DROP',
			'ALTER',
			'CREATE',
			'TRUNCATE',
			'GRANT',
			'REVOKE',
			'COPY',
			'CALL',
			'DO',
			'EXECUTE',
			'PREPARE',
			'DEALLOCATE',
			'SET',
			'RESET',
			'VACUUM',
			'ANALYZE',
			'CLUSTER',
			'REINDEX',
			'LOCK',
			'LISTEN',
			'NOTIFY',
			'COMMENT',
			'SECURITY',
			'BEGIN',
			'COMMIT',
			'ROLLBACK',
			'SAVEPOINT',
			'pg_read_file',
			'pg_read_binary_file',
			'pg_ls_dir',
			'pg_stat_file',
			'pg_execute_server_program',
			'lo_import',
			'lo_export',
			'dblink',
			'dblink_exec',
		].join('|') +
		')\\b',
	'i',
);

/**
 * Strict read-only SQL guard for Lovable MCP's `query_database` tool.
 * Only permits a single SELECT or WITH ... SELECT statement with zero mutating keywords or dangerous functions.
 */
export function assertReadOnlySql(sql: string): string {
	const trimmed = sql.trim();
	if (!trimmed) throw new UnsafeSqlError('SQL query cannot be empty.');
	if (trimmed.length > 20_000) throw new UnsafeSqlError('SQL query exceeds maximum allowed length.');

	const inspected = sanitizeSqlForInspection(trimmed).replace(/;\s*$/, '');
	if (!inspected) throw new UnsafeSqlError('SQL query contains no executable statement.');

	// Reject stacked statements (any remaining semicolon after stripping trailing one).
	if (inspected.includes(';')) {
		throw new UnsafeSqlError('Multi-statement SQL queries are not allowed.');
	}

	// Must start with SELECT or WITH
	if (!/^(SELECT|WITH)\b/i.test(inspected)) {
		throw new UnsafeSqlError('Only SELECT or WITH ... SELECT read-only queries are allowed.');
	}

	// Reject SELECT ... INTO
	if (/\bSELECT\b[\s\S]*?\bINTO\b/i.test(inspected)) {
		throw new UnsafeSqlError('SELECT INTO is not allowed in read-only mode.');
	}

	// Reject locking clauses (FOR UPDATE / FOR SHARE)
	if (/\bFOR\s+(?:NO\s+KEY\s+)?(?:UPDATE|SHARE)\b/i.test(inspected)) {
		throw new UnsafeSqlError('Row-locking SELECT clauses are not allowed.');
	}

	const forbidden = FORBIDDEN_KEYWORDS.exec(inspected);
	if (forbidden) {
		throw new UnsafeSqlError(`Keyword or function '${forbidden[1]}' is forbidden in read-only mode.`);
	}

	return trimmed;
}
