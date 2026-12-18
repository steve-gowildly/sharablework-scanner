import type { Finding, Grade, ScanSummary, Severity } from './types.ts';

const WEIGHTS: Record<Severity, number> = {
	critical: 28,
	high: 14,
	medium: 6,
	low: 2,
	info: 0,
};

const SEVERITY_ORDER: Record<Severity, number> = {
	critical: 0,
	high: 1,
	medium: 2,
	low: 3,
	info: 4,
};

export function sortFindings(findings: Finding[]): Finding[] {
	return [...findings].sort(
		(a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity] || a.ruleId.localeCompare(b.ruleId),
	);
}

/**
 * Compute weighted 0–100 security score, letter grade (A–F), and plain-English headline.
 * Any unresolved critical finding caps the grade at D (or F when 2+ criticals exist).
 */
export function scoreFindings(findings: Finding[]): { score: number; grade: Grade; summary: ScanSummary } {
	const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
	let penalty = 0;

	for (const f of findings) {
		counts[f.severity]++;
		penalty += WEIGHTS[f.severity];
	}

	const rawScore = Math.max(0, 100 - penalty);
	let score = rawScore;
	if (counts.critical >= 2) score = Math.min(score, 39);
	else if (counts.critical === 1) score = Math.min(score, 59);
	else if (counts.high >= 2) score = Math.min(score, 69);

	let grade: Grade;
	if (score >= 90) grade = 'A';
	else if (score >= 80) grade = 'B';
	else if (score >= 65) grade = 'C';
	else if (score >= 45) grade = 'D';
	else grade = 'F';

	let headline: string;
	if (counts.critical > 0) {
		headline = `${counts.critical} critical ${counts.critical === 1 ? 'issue exposes' : 'issues expose'} data or privileged access right now.`;
	} else if (counts.high > 0) {
		headline = `${counts.high} high-risk ${counts.high === 1 ? 'issue needs' : 'issues need'} attention before sharing widely.`;
	} else if (counts.medium > 0) {
		headline = `No critical leaks found, with ${counts.medium} medium hardening ${counts.medium === 1 ? 'opportunity' : 'opportunities'}.`;
	} else {
		headline = 'Clean scan across all checks run on this surface.';
	}

	return {
		score,
		grade,
		summary: {
			total: findings.length,
			...counts,
			headline,
		},
	};
}
