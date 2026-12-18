import {
	type AppIR,
	buildAppIRFromFiles,
	MAX_TEXT_FILE_BYTES,
	shouldSkipPath,
	type VirtualFile,
} from '@sharable/app-ir';
import type { LovableMcpClient } from './mcp-client.ts';

export interface IngestLovableOptions {
	maxFiles?: number;
	includeLiveDatabase?: boolean;
}

const BINARY_EXT = /\.(png|jpe?g|gif|webp|ico|woff2?|ttf|eot|otf|mp4|webm|mp3|pdf|zip|gz|tar|wasm)$/i;

/**
 * Ingest a Lovable project through the Lovable MCP server (`https://mcp.lovable.dev`):
 * fetches source files, project metadata/preview URL, enabled connectors, and (when enabled)
 * read-only live Postgres catalog + RLS policies for drift detection.
 */
export async function ingestLovableProject(
	mcp: LovableMcpClient,
	projectId: string,
	opts: IngestLovableOptions = {},
): Promise<AppIR> {
	const maxFiles = opts.maxFiles ?? 250;
	const warnings: string[] = [];

	const [project, allPaths] = await Promise.all([mcp.getProject(projectId), mcp.listAllSourceFiles(projectId)]);
	const connectors = await mcp.listConnectors(project.workspaceId);

	const filtered = allPaths.filter((p) => !shouldSkipPath(p) && !BINARY_EXT.test(p));
	const priority = (p: string): number => {
		if (/^supabase\//i.test(p)) return 0;
		if (p === 'package.json' || p.startsWith('.env')) return 1;
		if (/integrations\/supabase\//i.test(p)) return 2;
		if (/^src\//i.test(p)) return 3;
		return 4;
	};
	filtered.sort((a, b) => priority(a) - priority(b) || a.localeCompare(b));
	const selected = filtered.slice(0, maxFiles);
	if (filtered.length > maxFiles) {
		warnings.push(`Read ${maxFiles} prioritized source files of ${filtered.length} total files.`);
	}

	const files: VirtualFile[] = [];
	const CONCURRENCY = 6;
	for (let i = 0; i < selected.length; i += CONCURRENCY) {
		const batch = selected.slice(i, i + CONCURRENCY);
		const results = await Promise.allSettled(
			batch.map(async (path) => {
				const raw = await mcp.readSourceFile(projectId, path);
				const truncated = raw.length > MAX_TEXT_FILE_BYTES;
				const content = truncated ? raw.slice(0, MAX_TEXT_FILE_BYTES) : raw;
				return { path, content, size: raw.length, ...(truncated ? { truncated: true } : {}) } satisfies VirtualFile;
			}),
		);
		for (const r of results) {
			if (r.status === 'fulfilled') files.push(r.value);
		}
	}

	const ir = buildAppIRFromFiles(
		files,
		{
			sourceKind: 'lovable',
			target: `lovable:${project.id}`,
			name: project.name,
			workspaceId: project.workspaceId,
			projectId: project.id,
			previewUrl: project.previewUrl,
			screenshotUrl: project.screenshotUrl,
		},
		{ connectors, warnings },
	);

	if (opts.includeLiveDatabase !== false) {
		try {
			const liveDb = await mcp.introspectDatabase(projectId);
			if (liveDb) {
				ir.liveDatabase = liveDb;
				if (ir.database.source === 'none') {
					ir.database = liveDb;
				}
			}
		} catch (err) {
			ir.warnings.push(`Live database introspection skipped: ${err instanceof Error ? err.message : String(err)}`);
		}
	}

	return ir;
}
