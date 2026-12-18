import type { Finding, Grade, ScanReport, Severity } from '@sharable/scanner';
import { useState } from 'react';

interface ReportCardProps {
	report: ScanReport;
	sharePath: string;
	handoffUrl: string;
	apiBase: string;
}

const GRADE_COLOR: Record<Grade, string> = {
	A: 'var(--mint)',
	B: 'var(--sky)',
	C: 'var(--marigold)',
	D: '#e67e22',
	F: 'var(--crimson)',
};

function GradeGauge({ grade, score }: { grade: Grade; score: number }) {
	const r = 46;
	const circ = 2 * Math.PI * r;
	const dash = circ * (Math.max(4, score) / 100);
	const color = GRADE_COLOR[grade];
	return (
		<svg
			className="grade-ring"
			viewBox="0 0 116 116"
			role="img"
			aria-label={`Security grade ${grade}, score ${score} out of 100`}
		>
			<circle cx="58" cy="58" r={r} fill="none" stroke="var(--border)" strokeWidth="10" />
			<circle
				cx="58"
				cy="58"
				r={r}
				fill="none"
				stroke={color}
				strokeWidth="10"
				strokeLinecap="round"
				strokeDasharray={`${dash} ${circ}`}
				transform="rotate(-90 58 58)"
			/>
			<text x="58" y="56" textAnchor="middle" fill={color} fontSize="34" fontWeight="800">
				{grade}
			</text>
			<text x="58" y="76" textAnchor="middle" fill="var(--secondary)" fontSize="12" fontWeight="600">
				{score} / 100
			</text>
		</svg>
	);
}

export function ReportCard({ report, sharePath, handoffUrl, apiBase }: ReportCardProps) {
	const [sevFilter, setSevFilter] = useState<Severity | 'all'>('all');
	const [showTechnical, setShowTechnical] = useState(false);
	const [copied, setCopied] = useState(false);

	const filtered = sevFilter === 'all' ? report.findings : report.findings.filter((f) => f.severity === sevFilter);

	const copyShareUrl = async () => {
		const url = `${window.location.origin}${sharePath}`;
		await navigator.clipboard.writeText(url).catch(() => {});
		setCopied(true);
		setTimeout(() => setCopied(false), 2000);
	};

	const renderFinding = (f: Finding) => {
		const location = f.evidence.file
			? `${f.evidence.file}${f.evidence.line ? `:${f.evidence.line}` : ''}`
			: (f.evidence.url ?? (f.evidence.table ? `table: ${f.evidence.table}` : undefined));

		return (
			<article key={f.id} className="finding-card">
				<div className="finding-head">
					<h3 className="finding-title">{f.title}</h3>
					<div style={{ display: 'flex', gap: '0.4rem', flexWrap: 'wrap' }}>
						<span className={`sev-pill sev-${f.severity}`}>{f.severity.toUpperCase()}</span>
						{showTechnical && <span className="sev-pill">{f.ruleId}</span>}
						{showTechnical && f.cwe && <span className="sev-pill">{f.cwe}</span>}
					</div>
				</div>

				<p className="finding-impact">{f.plainEnglishImpact}</p>

				<div className="compare-grid">
					<div className="compare-box">
						<div className="compare-label">Fix in your current app</div>
						<div>{f.remediation}</div>
					</div>
					<div className="compare-box sharable">
						<div className="compare-label">Eliminated in Sharable</div>
						<div>{f.sharableMitigation}</div>
					</div>
				</div>

				{showTechnical && (location || f.evidence.snippet || f.evidence.details) && (
					<div className="tech-evidence">
						{location && (
							<div>
								<strong>Location:</strong> <code>{location}</code>
							</div>
						)}
						{f.evidence.snippet && (
							<div style={{ marginTop: '0.25rem' }}>
								<strong>Evidence:</strong> <code>{f.evidence.snippet}</code>
							</div>
						)}
						{f.evidence.details && (
							<pre style={{ margin: '0.35rem 0 0', whiteSpace: 'pre-wrap' }}>
								{JSON.stringify(f.evidence.details, null, 2)}
							</pre>
						)}
					</div>
				)}
			</article>
		);
	};

	return (
		<section className="report-wrap" aria-label="Security scan report">
			<div className="report-hero">
				<GradeGauge grade={report.grade} score={report.score} />
				<div>
					<h2 style={{ margin: '0 0 0.25rem', fontSize: '1.35rem', letterSpacing: '-0.02em' }}>
						{report.appName ?? report.target}
					</h2>
					<div style={{ fontSize: '0.85rem', color: 'var(--muted)' }}>
						<code>{report.target}</code> · {report.platform} · {report.metadata.layersRun.join(' + ')} checks
					</div>
					<p style={{ margin: '0.6rem 0 0', fontSize: '0.98rem', color: 'var(--fg)', fontWeight: 500 }}>
						{report.summary.headline}
					</p>
					<div className="sev-pills">
						<button
							type="button"
							className={`sev-pill ${sevFilter === 'all' ? 'active' : ''}`}
							onClick={() => setSevFilter('all')}
						>
							All ({report.summary.total})
						</button>
						{(['critical', 'high', 'medium', 'low', 'info'] as const).map((sev) =>
							report.summary[sev] > 0 ? (
								<button
									key={sev}
									type="button"
									className={`sev-pill sev-${sev} ${sevFilter === sev ? 'active' : ''}`}
									onClick={() => setSevFilter(sev)}
								>
									{sev[0].toUpperCase() + sev.slice(1)} ({report.summary[sev]})
								</button>
							) : null,
						)}
					</div>
				</div>
			</div>

			<div className="report-toolbar">
				<div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
					<button type="button" className="btn-secondary" onClick={() => setShowTechnical((v) => !v)}>
						{showTechnical ? 'Plain-English view' : 'Show technical evidence'}
					</button>
					<button type="button" className="btn-secondary" onClick={copyShareUrl}>
						{copied ? 'Link copied' : 'Copy share link'}
					</button>
				</div>
				<div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
					<a
						className="btn-secondary"
						href={`${apiBase}/api/reports/${report.id}?format=md`}
						target="_blank"
						rel="noreferrer"
					>
						Markdown
					</a>
					<a
						className="btn-secondary"
						href={`${apiBase}/api/reports/${report.id}?format=sarif`}
						target="_blank"
						rel="noreferrer"
					>
						SARIF (CI)
					</a>
				</div>
			</div>

			{filtered.length === 0 ? (
				<div className="finding-card" style={{ textAlign: 'center', color: 'var(--secondary)' }}>
					No findings match this filter.
				</div>
			) : (
				<div className="findings-list">{filtered.map(renderFinding)}</div>
			)}

			<div className="migrate-cta">
				<div>
					<h2>Keep your Supabase data in place. Lock down everything else.</h2>
					<p>
						Port this app into Sharable to put your existing Supabase tables behind One Data Plane, policy-based
						sharing, KMS secrets, and an automatic REST API and MCP server—with zero data migration.
					</p>
				</div>
				<a className="btn-primary" href={handoffUrl}>
					Port &amp; Secure in Sharable →
				</a>
			</div>
		</section>
	);
}
