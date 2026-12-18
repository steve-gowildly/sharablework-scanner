#!/usr/bin/env node
import { execFile } from 'node:child_process';
import { readFile, stat, writeFile } from 'node:fs/promises';
import { type AppIR, ingestDirectory, ingestGitHubRepo, ingestUrl, ingestZip } from '@sharable/app-ir';
import {
	DEFAULT_LOVABLE_MCP_URL,
	ingestLovableProject,
	LovableMcpClient,
	loginLovableLocalhost,
} from '@sharable/lovable';
import { formatMarkdown, formatSarif, formatTerminal, type Severity, scanAppIR } from '@sharable/scanner';

const USAGE = `
Sharable Security Scanner — audit vibe-coded apps (Lovable, Bolt, v0, Replit, Supabase)

Usage:
  sharable-scan <url | directory | zip | owner/repo> [options]
  sharable-scan --lovable [project-id] [options]

Options:
  --lovable [id]          Connect to Lovable MCP (uses LOVABLE_API_KEY, or automatic localhost OAuth on all plans)
  --format <fmt>          Output format: table (default) | json | sarif | md
  --out <path>            Write formatted report to a file
  --fail-on <severity>    Exit with code 1 if findings >= critical | high | medium | low
  --no-live-probes        Skip passive PostgREST / GoTrue network probes
  --help                  Show this help message

Environment:
  LOVABLE_API_KEY         Optional Lovable Business/Enterprise workspace API key (lov_…)
  GITHUB_TOKEN            Optional GitHub token for private repos or higher rate limits
  LOVABLE_MCP_URL         Override MCP endpoint (default: ${DEFAULT_LOVABLE_MCP_URL})
`.trim();

const SEV_RANK: Record<Severity, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };

function openBrowser(url: string): void {
	const cmd = process.platform === 'darwin' ? 'open' : process.platform === 'win32' ? 'cmd' : 'xdg-open';
	const args = process.platform === 'win32' ? ['/c', 'start', '', url] : [url];
	execFile(cmd, args, () => {});
}

async function main() {
	const args = process.argv.slice(2);
	if (args.length === 0 || args.includes('--help') || args.includes('-h')) {
		console.log(USAGE);
		return;
	}

	let target: string | undefined;
	let useLovable = false;
	let lovableProjectId: string | undefined;
	let format: 'table' | 'json' | 'sarif' | 'md' = 'table';
	let outPath: string | undefined;
	let failOn: Severity | undefined;
	let enableLiveProbes = true;

	for (let i = 0; i < args.length; i++) {
		const a = args[i];
		if (a === '--lovable') {
			useLovable = true;
			const next = args[i + 1];
			if (next && !next.startsWith('-')) {
				lovableProjectId = next;
				i++;
			}
		} else if (a === '--format') {
			const val = args[++i];
			if (val === 'table' || val === 'json' || val === 'sarif' || val === 'md') format = val;
			else throw new Error(`Unsupported --format '${val}'. Use table, json, sarif, or md.`);
		} else if (a === '--out') {
			outPath = args[++i];
		} else if (a === '--fail-on') {
			const val = args[++i] as Severity;
			if (!(val in SEV_RANK)) throw new Error(`Unsupported --fail-on '${val}'.`);
			failOn = val;
		} else if (a === '--no-live-probes') {
			enableLiveProbes = false;
		} else if (!a.startsWith('-')) {
			target = a;
		}
	}

	let ir: AppIR;

	if (useLovable) {
		const mcpUrl = process.env.LOVABLE_MCP_URL ?? DEFAULT_LOVABLE_MCP_URL;
		const apiKey = process.env.LOVABLE_API_KEY;
		let oauthToken = process.env.LOVABLE_OAUTH_TOKEN;

		if (!apiKey && !oauthToken) {
			console.error('Opening Lovable sign-in in your browser (works on all Lovable plans via localhost OAuth)...');
			const tok = await loginLovableLocalhost({
				mcpUrl,
				onAuthUrl: (url) => {
					console.error(`Sign in URL: ${url}`);
					openBrowser(url);
				},
			});
			oauthToken = tok.accessToken;
		}

		const mcp = new LovableMcpClient({ apiKey, oauthToken, url: mcpUrl });
		try {
			if (!lovableProjectId) {
				const projects = await mcp.listProjects();
				if (projects.length === 0) throw new Error('No Lovable projects found in this account.');
				console.log('Lovable projects:');
				for (const p of projects) {
					console.log(`  ${p.id}  ${p.name}${p.previewUrl ? `  (${p.previewUrl})` : ''}`);
				}
				console.log('\nRe-run with: sharable-scan --lovable <project-id>');
				return;
			}
			ir = await ingestLovableProject(mcp, lovableProjectId);
		} finally {
			await mcp.close().catch(() => {});
		}
	} else {
		if (!target) {
			console.error(USAGE);
			process.exitCode = 1;
			return;
		}
		if (/^https?:\/\/github\.com\//i.test(target) || /^[a-zA-Z0-9_.-]+\/[a-zA-Z0-9_.-]+$/.test(target)) {
			ir = await ingestGitHubRepo(target, { token: process.env.GITHUB_TOKEN });
		} else if (/^https?:\/\//i.test(target)) {
			ir = await ingestUrl(target);
		} else {
			const st = await stat(target);
			if (st.isDirectory()) {
				ir = await ingestDirectory(target);
			} else if (target.toLowerCase().endsWith('.zip')) {
				ir = ingestZip(new Uint8Array(await readFile(target)), target);
			} else {
				throw new Error(`Target '${target}' must be a URL, directory, .zip file, or GitHub owner/repo.`);
			}
		}
	}

	const report = await scanAppIR(ir, { enablePassiveBackendProbes: enableLiveProbes });
	let output: string;
	if (format === 'json') output = JSON.stringify(report, null, 2);
	else if (format === 'sarif') output = JSON.stringify(formatSarif(report), null, 2);
	else if (format === 'md') output = formatMarkdown(report);
	else output = formatTerminal(report);

	if (outPath) {
		await writeFile(outPath, output, 'utf8');
		console.error(`Wrote ${format} report to ${outPath} (Grade ${report.grade}, ${report.score}/100).`);
	} else {
		console.log(output);
	}

	if (failOn) {
		const threshold = SEV_RANK[failOn];
		const tripped = report.findings.some((f) => SEV_RANK[f.severity] >= threshold);
		if (tripped) process.exitCode = 1;
	}
}

main().catch((err) => {
	console.error(`Error: ${err instanceof Error ? err.message : String(err)}`);
	process.exitCode = 1;
});
