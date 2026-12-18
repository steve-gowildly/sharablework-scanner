import { randomUUID } from 'node:crypto';
import type { AppIR } from '@sharable/app-ir';
import { type LiveProbeOptions, runLiveRules } from './rules/live.ts';
import { runLiveDbRules } from './rules/live-db.ts';
import { runStaticRules } from './rules/static.ts';
import { scoreFindings, sortFindings } from './score.ts';
import type { Finding, FindingLayer, ScanReport } from './types.ts';

export interface ScanOptions extends LiveProbeOptions {
	id?: string;
}

/**
 * Deduplicate overlapping static vs live-DB findings on the same table (preferring live-DB ground truth
 * when both layers flag the exact same RLS-disabled table).
 */
function deduplicateFindings(findings: Finding[]): Finding[] {
	const liveDbRlsDisabledTables = new Set(
		findings.filter((f) => f.ruleId === 'LIVE_DB_RLS_DISABLED' && f.evidence.table).map((f) => f.evidence.table!),
	);
	const seen = new Set<string>();
	const out: Finding[] = [];
	for (const f of findings) {
		if (f.ruleId === 'SQL_RLS_DISABLED' && f.evidence.table && liveDbRlsDisabledTables.has(f.evidence.table)) {
			continue;
		}
		const key = `${f.ruleId}:${f.evidence.file ?? ''}:${f.evidence.line ?? ''}:${f.evidence.table ?? ''}:${f.evidence.url ?? ''}`;
		if (seen.has(key)) continue;
		seen.add(key);
		out.push(f);
	}
	return out;
}

/** Execute all applicable scanner layers over a normalized AppIR and return a scored ScanReport. */
export async function scanAppIR(ir: AppIR, opts: ScanOptions = {}): Promise<ScanReport> {
	const layersRun: FindingLayer[] = ['live'];
	const liveFindings = await runLiveRules(ir, opts);

	let staticFindings: Finding[] = [];
	if (ir.files.length > 0 || ir.database.tables.length > 0 || ir.database.policies.length > 0) {
		layersRun.push('static');
		staticFindings = runStaticRules(ir);
	}

	let liveDbFindings: Finding[] = [];
	if (ir.liveDatabase) {
		layersRun.push('live-db');
		liveDbFindings = runLiveDbRules(ir);
	}

	const findings = sortFindings(deduplicateFindings([...liveFindings, ...staticFindings, ...liveDbFindings]));
	const { score, grade, summary } = scoreFindings(findings);
	const tablesCount = Math.max(ir.database.tables.length, ir.liveDatabase?.tables.length ?? 0);

	return {
		id: opts.id ?? randomUUID(),
		scannedAt: new Date().toISOString(),
		target: ir.provenance.target,
		appName: ir.provenance.name,
		platform: ir.provenance.platform,
		sourceKind: ir.provenance.sourceKind,
		score,
		grade,
		summary,
		findings,
		metadata: {
			layersRun,
			filesInspected: ir.files.length,
			bundlesInspected: ir.http?.bundles.length ?? 0,
			tablesInspected: tablesCount,
			supabaseUrl: ir.backend.supabaseUrls[0],
			warnings: [...ir.warnings],
		},
	};
}
