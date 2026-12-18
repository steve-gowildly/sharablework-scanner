import type { ScanReport } from '@sharable/scanner';
import { type FormEvent, useEffect, useState } from 'react';
import { ReportCard } from './ReportCard.tsx';

type Mode = 'url' | 'github' | 'zip' | 'lovable';

interface ScanResponse {
	report: ScanReport;
	sharePath: string;
	handoffUrl: string;
}

const API_BASE = (import.meta.env.VITE_API_ORIGIN as string | undefined)?.replace(/\/$/, '') ?? '';

export function App() {
	const [theme, setTheme] = useState<'light' | 'dark'>('light');
	const [mode, setMode] = useState<Mode>('url');
	const [urlInput, setUrlInput] = useState('');
	const [repoInput, setRepoInput] = useState('');
	const [githubToken, setGithubToken] = useState('');
	const [lovableKey, setLovableKey] = useState('');
	const [lovableProjectId, setLovableProjectId] = useState('');
	const [lovableProjects, setLovableProjects] = useState<{ id: string; name: string; previewUrl?: string }[]>([]);
	const [zipFile, setZipFile] = useState<File | null>(null);

	const [loading, setLoading] = useState(false);
	const [error, setError] = useState<string | null>(null);
	const [result, setResult] = useState<ScanResponse | null>(null);

	useEffect(() => {
		document.documentElement.dataset.theme = theme;
	}, [theme]);

	// Load permalinked report when visiting `/r/<id>`
	useEffect(() => {
		const m = /^\/r\/([^/]+)$/.exec(window.location.pathname);
		if (!m) return;
		setLoading(true);
		fetch(`${API_BASE}/api/reports/${encodeURIComponent(m[1])}`)
			.then(async (r) => {
				if (!r.ok) throw new Error('Report not found or expired.');
				return (await r.json()) as ScanResponse;
			})
			.then((data) => setResult(data))
			.catch((err) => setError(err instanceof Error ? err.message : 'Unable to load report.'))
			.finally(() => setLoading(false));
	}, []);

	const handleResult = (data: ScanResponse) => {
		setResult(data);
		window.history.replaceState(null, '', data.sharePath);
	};

	const runScan = async (e: FormEvent) => {
		e.preventDefault();
		setError(null);
		setLoading(true);
		try {
			let res: Response;
			if (mode === 'url') {
				res = await fetch(`${API_BASE}/api/scan/url`, {
					method: 'POST',
					headers: { 'content-type': 'application/json' },
					body: JSON.stringify({ url: urlInput }),
				});
			} else if (mode === 'github') {
				res = await fetch(`${API_BASE}/api/scan/github`, {
					method: 'POST',
					headers: { 'content-type': 'application/json' },
					body: JSON.stringify({ repo: repoInput, ...(githubToken ? { token: githubToken } : {}) }),
				});
			} else if (mode === 'zip') {
				if (!zipFile) throw new Error('Choose a .zip archive exported from Lovable, Bolt, v0, or Replit.');
				const form = new FormData();
				form.append('file', zipFile);
				res = await fetch(`${API_BASE}/api/scan/zip`, { method: 'POST', body: form });
			} else {
				res = await fetch(`${API_BASE}/api/scan/lovable`, {
					method: 'POST',
					headers: { 'content-type': 'application/json' },
					body: JSON.stringify({
						apiKey: lovableKey,
						...(lovableProjectId ? { projectId: lovableProjectId } : {}),
					}),
				});
				const json = (await res.json()) as {
					error?: string;
					message?: string;
					projects?: { id: string; name: string; previewUrl?: string }[];
				} & Partial<ScanResponse>;
				if (!res.ok) throw new Error(json.message ?? 'Lovable scan failed.');
				if (json.projects && !json.report) {
					setLovableProjects(json.projects);
					if (json.projects[0]) setLovableProjectId(json.projects[0].id);
					return;
				}
				if (json.report && json.sharePath && json.handoffUrl) {
					handleResult(json as ScanResponse);
				}
				return;
			}

			const json = (await res.json()) as { error?: string; message?: string } & Partial<ScanResponse>;
			if (!res.ok) throw new Error(json.message ?? `Scan failed (${res.status}).`);
			if (json.report && json.sharePath && json.handoffUrl) {
				handleResult(json as ScanResponse);
			}
		} catch (err) {
			setError(err instanceof Error ? err.message : 'Unexpected scan error.');
		} finally {
			setLoading(false);
		}
	};

	const runDemo = async () => {
		setError(null);
		setLoading(true);
		try {
			const res = await fetch(`${API_BASE}/api/scan/demo`, { method: 'POST' });
			const json = (await res.json()) as ScanResponse & { message?: string };
			if (!res.ok) throw new Error(json.message ?? 'Demo scan failed.');
			handleResult(json);
		} catch (err) {
			setError(err instanceof Error ? err.message : 'Demo scan failed.');
		} finally {
			setLoading(false);
		}
	};

	return (
		<>
			<header className="nav">
				<div className="nav-inner">
					<a className="brand" href="/">
						<img src="/sharable-icon.svg" alt="" />
						<span>Sharable</span>
						<span className="brand-pill">Security Scanner</span>
					</a>
					<div className="nav-actions">
						<a className="nav-link" href="https://sharable.work" target="_blank" rel="noreferrer">
							sharable.work
						</a>
						<a className="nav-link" href="https://app.sharable.work" target="_blank" rel="noreferrer">
							Sign in
						</a>
						<button
							type="button"
							className="icon-btn"
							onClick={() => setTheme((t) => (t === 'light' ? 'dark' : 'light'))}
						>
							{theme === 'light' ? 'Dark' : 'Light'}
						</button>
					</div>
				</div>
			</header>

			<main>
				<section className="hero">
					<div className="hero-backdrop" aria-hidden="true" />
					<div className="container">
						<div className="hero-head">
							<h1>Check any vibe-coded app before you share it.</h1>
							<p>
								Inspect Lovable, Bolt, v0, Replit, and Supabase apps for open database tables, missing Row Level
								Security, leaked API keys, and unauthenticated Edge Functions.
							</p>
						</div>

						<div className="scan-card">
							<div className="tabs" role="tablist" aria-label="Scan source">
								{(
									[
										['url', 'Live URL'],
										['github', 'GitHub Repo'],
										['zip', 'ZIP Export'],
										['lovable', 'Lovable Project'],
									] as const
								).map(([id, label]) => (
									<button
										key={id}
										type="button"
										role="tab"
										className="tab"
										aria-selected={mode === id}
										onClick={() => {
											setMode(id);
											setError(null);
										}}
									>
										{label}
									</button>
								))}
							</div>

							<form onSubmit={runScan}>
								{mode === 'url' && (
									<div className="input-row">
										<input
											className="input"
											type="text"
											placeholder="https://my-app.lovable.app"
											value={urlInput}
											onChange={(e) => setUrlInput(e.target.value)}
											required
										/>
										<button className="btn-primary" type="submit" disabled={loading}>
											{loading ? 'Scanning…' : 'Scan app'}
										</button>
									</div>
								)}

								{mode === 'github' && (
									<div style={{ display: 'flex', flexDirection: 'column', gap: '0.6rem' }}>
										<div className="input-row">
											<input
												className="input"
												type="text"
												placeholder="owner/repo or https://github.com/owner/repo"
												value={repoInput}
												onChange={(e) => setRepoInput(e.target.value)}
												required
											/>
											<button className="btn-primary" type="submit" disabled={loading}>
												{loading ? 'Scanning…' : 'Scan repo'}
											</button>
										</div>
										<input
											className="input"
											type="password"
											placeholder="Optional GitHub token (only needed for private repositories)"
											value={githubToken}
											onChange={(e) => setGithubToken(e.target.value)}
										/>
									</div>
								)}

								{mode === 'zip' && (
									<div className="input-row">
										<input
											className="input"
											type="file"
											accept=".zip"
											onChange={(e) => setZipFile(e.target.files?.[0] ?? null)}
											required
										/>
										<button className="btn-primary" type="submit" disabled={loading}>
											{loading ? 'Scanning…' : 'Scan ZIP'}
										</button>
									</div>
								)}

								{mode === 'lovable' && (
									<div style={{ display: 'flex', flexDirection: 'column', gap: '0.6rem' }}>
										<div className="input-row">
											<input
												className="input"
												type="password"
												placeholder="Lovable API key (lov_… — Business & Enterprise)"
												value={lovableKey}
												onChange={(e) => setLovableKey(e.target.value)}
												required
											/>
											<button className="btn-primary" type="submit" disabled={loading}>
												{loading ? 'Working…' : lovableProjectId ? 'Scan project' : 'List projects'}
											</button>
										</div>
										{lovableProjects.length > 0 && (
											<select
												className="input"
												value={lovableProjectId}
												onChange={(e) => setLovableProjectId(e.target.value)}
											>
												{lovableProjects.map((p) => (
													<option key={p.id} value={p.id}>
														{p.name} ({p.id})
													</option>
												))}
											</select>
										)}
										<div className="cli-box">
											<div>
												<strong>On Lovable Free or Pro?</strong> Run the CLI locally to sign in via Lovable MCP
												localhost OAuth (full source code + live RLS introspection, no API key needed):
											</div>
											<code>npx @sharable/scanner --lovable</code>
										</div>
									</div>
								)}
							</form>

							{error && <div className="error-banner">{error}</div>}

							<div className="card-foot">
								<span>Passive read-only checks. We never store customer database rows or credentials.</span>
								<button type="button" className="btn-secondary" onClick={runDemo} disabled={loading}>
									Try sample Lovable app
								</button>
							</div>
						</div>
					</div>
				</section>

				{result && (
					<ReportCard
						report={result.report}
						sharePath={result.sharePath}
						handoffUrl={result.handoffUrl}
						apiBase={API_BASE}
					/>
				)}
			</main>

			<footer className="footer">
				A free security utility from{' '}
				<a href="https://sharable.work" target="_blank" rel="noreferrer">
					Sharable
				</a>{' '}
				· Reusable building blocks and policy-based sharing on top of your enterprise data.
			</footer>
		</>
	);
}
