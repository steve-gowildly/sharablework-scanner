import type { Finding, ScanReport, Severity } from './types.ts';

function sarifLevel(sev: Severity): 'error' | 'warning' | 'note' {
	if (sev === 'critical' || sev === 'high') return 'error';
	if (sev === 'medium') return 'warning';
	return 'note';
}

/** Export a ScanReport as SARIF 2.1.0 JSON for GitHub Code Scanning and CI pipelines. */
export function formatSarif(report: ScanReport): Record<string, unknown> {
	const rulesMap = new Map<string, Finding>();
	for (const f of report.findings) {
		if (!rulesMap.has(f.ruleId)) rulesMap.set(f.ruleId, f);
	}

	return {
		$schema: 'https://json.schemastore.org/sarif-2.1.0.json',
		version: '2.1.0',
		runs: [
			{
				tool: {
					driver: {
						name: 'Sharable Security Scanner',
						informationUri: 'https://sharable.work',
						version: '0.1.0',
						rules: [...rulesMap.values()].map((f) => ({
							id: f.ruleId,
							shortDescription: { text: f.title },
							fullDescription: { text: f.plainEnglishImpact },
							help: {
								text: `${f.remediation}\n\nSharable mitigation: ${f.sharableMitigation}`,
							},
							properties: {
								tags: [f.category, ...(f.cwe ? [f.cwe] : []), ...(f.owasp ? [f.owasp] : [])],
								severity: f.severity,
							},
						})),
					},
				},
				results: report.findings.map((f) => ({
					ruleId: f.ruleId,
					level: sarifLevel(f.severity),
					message: { text: `${f.title} — ${f.plainEnglishImpact}` },
					locations: [
						{
							physicalLocation: {
								artifactLocation: { uri: f.evidence.file ?? f.evidence.url ?? report.target },
								...(f.evidence.line ? { region: { startLine: f.evidence.line } } : {}),
							},
						},
					],
				})),
			},
		],
	};
}

/** Export a ScanReport as clean Markdown for PR comments, docs, or sharing. */
export function formatMarkdown(report: ScanReport): string {
	const lines: string[] = [
		`# Security Scan Report — ${report.appName ?? report.target}`,
		'',
		`- **Grade:** ${report.grade} (${report.score}/100)`,
		`- **Target:** \`${report.target}\` (${report.platform}, via ${report.sourceKind})`,
		`- **Summary:** ${report.summary.headline}`,
		`- **Counts:** ${report.summary.critical} critical · ${report.summary.high} high · ${report.summary.medium} medium · ${report.summary.low} low · ${report.summary.info} info`,
		'',
	];

	if (report.findings.length === 0) {
		lines.push('No security issues were detected across the inspected surfaces.');
		return lines.join('\n');
	}

	lines.push('## Findings', '');
	for (const f of report.findings) {
		const loc = f.evidence.file
			? `${f.evidence.file}${f.evidence.line ? `:${f.evidence.line}` : ''}`
			: (f.evidence.url ?? f.evidence.table ?? '');
		lines.push(`### [${f.severity.toUpperCase()}] ${f.title}`);
		if (loc) lines.push(`- **Where:** \`${loc}\``);
		lines.push(`- **Impact:** ${f.plainEnglishImpact}`);
		lines.push(`- **Fix in place:** ${f.remediation}`);
		lines.push(`- **Eliminated in Sharable:** ${f.sharableMitigation}`);
		lines.push('');
	}

	return lines.join('\n');
}

/** Compact terminal report for `sharable-scan` CLI. */
export function formatTerminal(report: ScanReport): string {
	const badge: Record<Severity, string> = {
		critical: 'CRIT',
		high: 'HIGH',
		medium: 'MED ',
		low: 'LOW ',
		info: 'INFO',
	};
	const out: string[] = [
		`Sharable Security Scanner — ${report.appName ?? report.target}`,
		`Grade: ${report.grade} (${report.score}/100)  |  Platform: ${report.platform}  |  Source: ${report.sourceKind}`,
		report.summary.headline,
		`Critical: ${report.summary.critical}  High: ${report.summary.high}  Medium: ${report.summary.medium}  Low: ${report.summary.low}  Info: ${report.summary.info}`,
		'',
	];

	for (const f of report.findings) {
		const loc = f.evidence.file
			? `${f.evidence.file}${f.evidence.line ? `:${f.evidence.line}` : ''}`
			: (f.evidence.url ?? f.evidence.table ?? '');
		out.push(`[${badge[f.severity]}] ${f.ruleId} — ${f.title}`);
		if (loc) out.push(`       Location: ${loc}`);
		out.push(`       Impact:   ${f.plainEnglishImpact}`);
		out.push(`       Fix:      ${f.remediation}`);
		out.push('');
	}
	return out.join('\n');
}
