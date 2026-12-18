import { readdir, readFile, stat } from 'node:fs/promises';
import { join, relative } from 'node:path';
import { detectPlatform, extractRoutes, extractSurfaceSignals, extractThemeTokens } from '../parsers/frontend.ts';
import {
	mergeDatabaseInfo,
	parseSqlMigrations,
	parseSupabaseConfigToml,
	parseSupabaseTypesFile,
} from '../parsers/supabase.ts';
import { APP_IR_VERSION, type AppIR, type EdgeFunctionDef, type Provenance, type VirtualFile } from '../types.ts';
import { extractZipEntries } from './zip.ts';

const SKIP_DIRS = new Set([
	'node_modules',
	'.git',
	'.next',
	'.nuxt',
	'.output',
	'dist',
	'build',
	'.turbo',
	'.vercel',
	'.cache',
	'coverage',
]);

const BINARY_EXT =
	/\.(png|jpe?g|gif|webp|ico|woff2?|ttf|eot|otf|mp4|webm|mp3|wav|pdf|zip|gz|tar|wasm|exe|dll|so|dylib)$/i;

export const MAX_TEXT_FILE_BYTES = 512 * 1024;
export const MAX_INGEST_FILES = 1_000;

export function shouldSkipPath(relPath: string): boolean {
	const parts = relPath.replace(/\\/g, '/').split('/');
	return parts.some((p) => SKIP_DIRS.has(p));
}

function isLikelyBinary(path: string, bytes?: Uint8Array): boolean {
	if (BINARY_EXT.test(path)) return true;
	if (!bytes) return false;
	const sample = bytes.subarray(0, Math.min(bytes.byteLength, 512));
	for (let i = 0; i < sample.length; i++) {
		if (sample[i] === 0) return true;
	}
	return false;
}

/** Extract Supabase Edge Functions from `supabase/functions/<name>/index.ts` + `supabase/config.toml`. */
function extractEdgeFunctions(files: VirtualFile[]): EdgeFunctionDef[] {
	const configFile = files.find((f) => f.path === 'supabase/config.toml');
	const configMap = configFile
		? parseSupabaseConfigToml(configFile.content)
		: new Map<string, { verifyJwt: boolean }>();

	const fnDirs = new Map<string, VirtualFile[]>();
	for (const file of files) {
		const m = /^supabase\/functions\/([^/]+)\/(.+)$/.exec(file.path);
		if (!m || m[1] === '_shared') continue;
		const list = fnDirs.get(m[1]) ?? [];
		list.push(file);
		fnDirs.set(m[1], list);
	}

	const result: EdgeFunctionDef[] = [];
	for (const [name, fnFiles] of fnDirs) {
		const combined = fnFiles.map((f) => f.content).join('\n');
		const entry = fnFiles.find((f) => f.path.endsWith('/index.ts') || f.path.endsWith('/index.js')) ?? fnFiles[0];
		const cfg = configMap.get(name);
		const usesServiceRole = /SUPABASE_SERVICE_ROLE_KEY/i.test(combined) || /service_role/i.test(combined);
		const verifiesAuthManually =
			/\.auth\.getUser\s*\(/.test(combined) ||
			/\.auth\.getClaims\s*\(/.test(combined) ||
			/jwtVerify|verifyJwt|jose/i.test(combined) ||
			/x-webhook-secret|stripe-signature|constructEvent/i.test(combined);
		const callsExternalAi =
			/(api\.openai\.com|api\.anthropic\.com|generativelanguage\.googleapis\.com|ai\.gateway\.lovable\.dev|openrouter\.ai|new\s+OpenAI\b|new\s+Anthropic\b)/i.test(
				combined,
			);

		result.push({
			name,
			path: `supabase/functions/${name}`,
			verifyJwt: cfg ? cfg.verifyJwt : null,
			usesServiceRole,
			verifiesAuthManually,
			callsExternalAi,
			sourceFile: entry?.path,
		});
	}

	// Include functions declared only in config.toml
	for (const [name, cfg] of configMap) {
		if (!fnDirs.has(name)) {
			result.push({
				name,
				verifyJwt: cfg.verifyJwt,
				usesServiceRole: false,
				verifiesAuthManually: false,
				callsExternalAi: false,
				sourceFile: 'supabase/config.toml',
			});
		}
	}

	return result.sort((a, b) => a.name.localeCompare(b.name));
}

/** Build a complete normalized AppIR from a collection of virtual source files. */
export function buildAppIRFromFiles(
	files: VirtualFile[],
	provenanceInput: Omit<Provenance, 'platform' | 'ingestedAt'> & {
		platform?: Provenance['platform'];
		ingestedAt?: string;
	},
	extra: {
		connectors?: string[];
		warnings?: string[];
	} = {},
): AppIR {
	const htmlFile = files.find((f) => f.path === 'index.html' || f.path.endsWith('/index.html'));
	const platform = provenanceInput.platform ?? detectPlatform(files, htmlFile?.content, provenanceInput.previewUrl);

	// 1. Parse SQL migrations
	const sqlFiles = files.filter((f) => /^supabase\/migrations\/.+\.sql$/i.test(f.path) || /\.sql$/i.test(f.path));
	const migrationDb = parseSqlMigrations(sqlFiles);

	// 2. Parse Supabase generated types
	const typesFile = files.find(
		(f) =>
			f.path === 'src/integrations/supabase/types.ts' ||
			f.path.endsWith('/supabase/types.ts') ||
			f.path.endsWith('/database.types.ts'),
	);
	const tsTables = typesFile ? parseSupabaseTypesFile(typesFile.content, typesFile.path) : [];
	const database = mergeDatabaseInfo(migrationDb, tsTables);

	// 3. Extract frontend routes, theme tokens, and surface signals
	const routes = extractRoutes(files);
	const themeTokens = extractThemeTokens(files);
	const textFiles = files.filter((f) => !f.binary && !f.path.endsWith('-lock.yaml') && !f.path.endsWith('-lock.json'));
	const signals = extractSurfaceSignals(textFiles.map((f) => ({ name: f.path, content: f.content })));
	const edgeFunctions = extractEdgeFunctions(files);

	// 4. Third-party script hosts from index.html
	const thirdPartyHosts = new Set<string>();
	if (htmlFile) {
		for (const m of htmlFile.content.matchAll(/<script\b[^>]*\bsrc\s*=\s*["'](https?:\/\/[^"']+)["']/gi)) {
			try {
				thirdPartyHosts.add(new URL(m[1]).hostname);
			} catch {
				// ignore malformed script src
			}
		}
	}

	return {
		version: APP_IR_VERSION,
		provenance: {
			...provenanceInput,
			platform,
			ingestedAt: provenanceInput.ingestedAt ?? new Date().toISOString(),
		},
		files,
		database,
		frontend: {
			routes,
			themeTokens,
			envReferences: signals.envReferences,
			thirdPartyHosts: [...thirdPartyHosts].sort(),
		},
		backend: {
			supabaseUrls: signals.supabaseUrls,
			firebaseUrls: signals.firebaseUrls,
			edgeFunctionUrls: signals.edgeFunctionUrls,
			discoveredKeys: signals.discoveredKeys,
			edgeFunctions,
			secretReferences: signals.secretReferences,
			connectors: extra.connectors ?? [],
		},
		warnings: extra.warnings ?? [],
	};
}

/** Recursively ingest a local directory into a normalized AppIR. */
export async function ingestDirectory(dirPath: string): Promise<AppIR> {
	const files: VirtualFile[] = [];
	const warnings: string[] = [];

	async function walk(current: string) {
		if (files.length >= MAX_INGEST_FILES) return;
		const entries = await readdir(current, { withFileTypes: true });
		for (const entry of entries) {
			if (files.length >= MAX_INGEST_FILES) {
				warnings.push(`Stopped after ${MAX_INGEST_FILES} files.`);
				return;
			}
			const full = join(current, entry.name);
			const rel = relative(dirPath, full).replace(/\\/g, '/');
			if (shouldSkipPath(rel)) continue;
			if (entry.isDirectory()) {
				await walk(full);
			} else if (entry.isFile()) {
				const st = await stat(full);
				if (isLikelyBinary(rel)) {
					files.push({ path: rel, content: '', size: st.size, binary: true });
					continue;
				}
				const buf = await readFile(full);
				if (isLikelyBinary(rel, buf)) {
					files.push({ path: rel, content: '', size: st.size, binary: true });
					continue;
				}
				const truncated = buf.byteLength > MAX_TEXT_FILE_BYTES;
				const content = new TextDecoder().decode(truncated ? buf.subarray(0, MAX_TEXT_FILE_BYTES) : buf);
				files.push({ path: rel, content, size: buf.byteLength, ...(truncated ? { truncated: true } : {}) });
			}
		}
	}

	await walk(dirPath);
	const name = dirPath.replace(/\/+$/, '').split('/').pop();
	return buildAppIRFromFiles(files, { sourceKind: 'directory', target: dirPath, name }, { warnings });
}

/** Ingest a ZIP archive (e.g., Lovable/Bolt/v0/Replit code export) into a normalized AppIR. */
export function ingestZip(bytes: Uint8Array, filename = 'archive.zip'): AppIR {
	const entries = extractZipEntries(bytes, { maxFiles: MAX_INGEST_FILES });
	const files: VirtualFile[] = [];
	for (const entry of entries) {
		if (shouldSkipPath(entry.path)) continue;
		if (isLikelyBinary(entry.path, entry.data)) {
			files.push({ path: entry.path, content: '', size: entry.data.byteLength, binary: true });
			continue;
		}
		const truncated = entry.data.byteLength > MAX_TEXT_FILE_BYTES;
		const content = new TextDecoder().decode(truncated ? entry.data.subarray(0, MAX_TEXT_FILE_BYTES) : entry.data);
		files.push({
			path: entry.path,
			content,
			size: entry.data.byteLength,
			...(truncated ? { truncated: true } : {}),
		});
	}
	return buildAppIRFromFiles(files, {
		sourceKind: 'zip',
		target: filename,
		name: filename.replace(/\.zip$/i, ''),
	});
}
