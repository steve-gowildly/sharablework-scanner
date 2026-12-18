import type { AppIR, VirtualFile } from '../types.ts';
import { buildAppIRFromFiles, MAX_INGEST_FILES, MAX_TEXT_FILE_BYTES, shouldSkipPath } from './files.ts';

export interface IngestGitHubOptions {
	/** Optional GitHub PAT or installation token (required for private repos; increases rate limits for public repos). */
	token?: string;
	branch?: string;
	apiUrl?: string;
	fetch?: typeof fetch;
	maxFiles?: number;
}

/** Parse `owner/repo` or `https://github.com/owner/repo[.git]` into `{ owner, repo }`. */
export function parseGitHubRepoSpec(input: string): { owner: string; repo: string } {
	const trimmed = input
		.trim()
		.replace(/\.git$/i, '')
		.replace(/\/+$/, '');
	const urlMatch = /^https?:\/\/github\.com\/([^/]+)\/([^/]+)/i.exec(trimmed);
	if (urlMatch) return { owner: urlMatch[1], repo: urlMatch[2] };
	const slugMatch = /^([a-zA-Z0-9_.-]+)\/([a-zA-Z0-9_.-]+)$/.exec(trimmed);
	if (slugMatch) return { owner: slugMatch[1], repo: slugMatch[2] };
	throw new Error(`Invalid GitHub repository '${input}'. Expected 'owner/repo' or a github.com URL.`);
}

const BINARY_EXT = /\.(png|jpe?g|gif|webp|ico|woff2?|ttf|eot|otf|mp4|webm|mp3|pdf|zip|gz|tar|wasm)$/i;

/** Fetch a GitHub repository's file tree and build a normalized AppIR. */
export async function ingestGitHubRepo(repoSpec: string, opts: IngestGitHubOptions = {}): Promise<AppIR> {
	const { owner, repo } = parseGitHubRepoSpec(repoSpec);
	const apiBase = (opts.apiUrl ?? 'https://api.github.com').replace(/\/$/, '');
	const fetchImpl = opts.fetch ?? fetch;
	const maxFiles = opts.maxFiles ?? Math.min(300, MAX_INGEST_FILES);

	const headers: Record<string, string> = {
		accept: 'application/vnd.github+json',
		'x-github-api-version': '2022-11-28',
		'user-agent': 'SharableSecurityScanner/0.1',
		...(opts.token ? { authorization: `Bearer ${opts.token}` } : {}),
	};

	const ghJson = async <T>(path: string): Promise<T> => {
		const res = await fetchImpl(`${apiBase}${path}`, { headers });
		if (!res.ok) {
			const msg = await res.text().catch(() => '');
			throw new Error(`GitHub API ${res.status} for ${path}: ${msg.slice(0, 200)}`);
		}
		return (await res.json()) as T;
	};

	const repoMeta = await ghJson<{ full_name: string; default_branch: string; name: string }>(
		`/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}`,
	);
	const branch = opts.branch ?? repoMeta.default_branch;
	const tree = await ghJson<{
		sha: string;
		truncated?: boolean;
		tree: { path: string; type: string; sha: string; size?: number }[];
	}>(
		`/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/git/trees/${encodeURIComponent(branch)}?recursive=1`,
	);

	const warnings: string[] = [];
	if (tree.truncated) warnings.push('GitHub tree response was truncated by the API.');

	const blobs = tree.tree.filter((item) => item.type === 'blob' && !shouldSkipPath(item.path));
	const files: VirtualFile[] = [];
	const textBlobs: typeof blobs = [];

	for (const item of blobs) {
		if (BINARY_EXT.test(item.path)) {
			files.push({ path: item.path, content: '', size: item.size ?? 0, binary: true });
			continue;
		}
		if ((item.size ?? 0) > MAX_TEXT_FILE_BYTES) {
			warnings.push(`Skipped oversized file '${item.path}' (${item.size} bytes).`);
			continue;
		}
		textBlobs.push(item);
	}

	// Prioritize security-critical files first if repo exceeds maxFiles
	const priorityScore = (p: string): number => {
		if (/^supabase\//i.test(p)) return 0;
		if (p === 'package.json' || p === '.env' || p.startsWith('.env.')) return 1;
		if (/integrations\/supabase\//i.test(p)) return 2;
		if (/^src\//i.test(p)) return 3;
		return 4;
	};
	textBlobs.sort((a, b) => priorityScore(a.path) - priorityScore(b.path) || a.path.localeCompare(b.path));
	const selected = textBlobs.slice(0, maxFiles);
	if (textBlobs.length > maxFiles) {
		warnings.push(`Fetched ${maxFiles} prioritized files of ${textBlobs.length} total text files.`);
	}

	// Fetch blobs in small concurrent batches to stay friendly with GitHub rate limits
	const CONCURRENCY = 8;
	for (let i = 0; i < selected.length; i += CONCURRENCY) {
		const batch = selected.slice(i, i + CONCURRENCY);
		const fetched = await Promise.allSettled(
			batch.map(async (item) => {
				const blob = await ghJson<{ content?: string; encoding?: string; size?: number }>(
					`/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/git/blobs/${item.sha}`,
				);
				const content =
					blob.encoding === 'base64' && blob.content
						? Buffer.from(blob.content.replace(/\n/g, ''), 'base64').toString('utf8')
						: (blob.content ?? '');
				return { path: item.path, content, size: blob.size ?? content.length } satisfies VirtualFile;
			}),
		);
		for (const r of fetched) {
			if (r.status === 'fulfilled') files.push(r.value);
		}
	}

	return buildAppIRFromFiles(
		files,
		{
			sourceKind: 'github',
			target: repoMeta.full_name,
			name: repoMeta.name,
			commit: tree.sha,
		},
		{ warnings },
	);
}
