import type { PlatformKind, SourceKind } from '@sharable/app-ir';
import { z } from 'zod';

export const SeveritySchema = z.enum(['critical', 'high', 'medium', 'low', 'info']);
export type Severity = z.infer<typeof SeveritySchema>;

export const FindingCategorySchema = z.enum([
	'rls-database',
	'secrets',
	'auth-logic',
	'edge-functions',
	'storage',
	'web-headers',
	'dependencies',
	'ai-safety',
	'governance',
]);
export type FindingCategory = z.infer<typeof FindingCategorySchema>;

export const FindingLayerSchema = z.enum(['live', 'static', 'live-db']);
export type FindingLayer = z.infer<typeof FindingLayerSchema>;

export const EvidenceSchema = z.object({
	file: z.string().optional(),
	line: z.number().int().positive().optional(),
	url: z.string().optional(),
	table: z.string().optional(),
	snippet: z.string().optional(),
	details: z.record(z.string(), z.unknown()).optional(),
});
export type FindingEvidence = z.infer<typeof EvidenceSchema>;

export const FindingSchema = z.object({
	id: z.string(),
	ruleId: z.string(),
	layer: FindingLayerSchema,
	category: FindingCategorySchema,
	severity: SeveritySchema,
	confidence: z.enum(['high', 'medium', 'low']),
	cwe: z.string().optional(),
	owasp: z.string().optional(),
	title: z.string(),
	/** Plain-English explanation for non-technical makers and executives. */
	plainEnglishImpact: z.string(),
	evidence: EvidenceSchema,
	/** Actionable remediation in the existing app (Lovable/Supabase/code). */
	remediation: z.string(),
	/** How porting into Sharable (keeping Supabase data in place) eliminates this vulnerability class. */
	sharableMitigation: z.string(),
});
export type Finding = z.infer<typeof FindingSchema>;

export const GradeSchema = z.enum(['A', 'B', 'C', 'D', 'F']);
export type Grade = z.infer<typeof GradeSchema>;

export interface ScanSummary {
	total: number;
	critical: number;
	high: number;
	medium: number;
	low: number;
	info: number;
	headline: string;
}

export interface ScanReport {
	id: string;
	scannedAt: string;
	target: string;
	appName?: string;
	platform: PlatformKind;
	sourceKind: SourceKind;
	score: number;
	grade: Grade;
	summary: ScanSummary;
	findings: Finding[];
	metadata: {
		layersRun: FindingLayer[];
		filesInspected: number;
		bundlesInspected: number;
		tablesInspected: number;
		supabaseUrl?: string;
		warnings: string[];
	};
}
