import { z } from 'zod';

export const APP_IR_VERSION = 1 as const;

export const PlatformKind = z.enum([
	'lovable-vite',
	'lovable-tanstack-start',
	'bolt',
	'v0-next',
	'replit',
	'generic-spa',
	'unknown',
]);
export type PlatformKind = z.infer<typeof PlatformKind>;

export const SourceKind = z.enum(['url', 'github', 'zip', 'directory', 'lovable']);
export type SourceKind = z.infer<typeof SourceKind>;

export const SensitivityTag = z.enum(['pii', 'financial', 'health', 'credential']);
export type SensitivityTag = z.infer<typeof SensitivityTag>;

export const ProvenanceSchema = z.object({
	platform: PlatformKind,
	sourceKind: SourceKind,
	/** Canonical target identifier (URL, owner/repo, project ID, or path). */
	target: z.string(),
	name: z.string().optional(),
	workspaceId: z.string().optional(),
	projectId: z.string().optional(),
	previewUrl: z.string().optional(),
	screenshotUrl: z.string().optional(),
	commit: z.string().optional(),
	ingestedAt: z.string(),
});
export type Provenance = z.infer<typeof ProvenanceSchema>;

export const VirtualFileSchema = z.object({
	path: z.string(),
	content: z.string(),
	size: z.number().int().nonnegative(),
	truncated: z.boolean().optional(),
	binary: z.boolean().optional(),
});
export type VirtualFile = z.infer<typeof VirtualFileSchema>;

export const ColumnSchema = z.object({
	name: z.string(),
	type: z.string(),
	nullable: z.boolean().default(true),
	isPrimaryKey: z.boolean().optional(),
	defaultValue: z.string().optional(),
	sensitivity: z.array(SensitivityTag).default([]),
});
export type ColumnDef = z.infer<typeof ColumnSchema>;

export const ForeignKeySchema = z.object({
	column: z.string(),
	referencedSchema: z.string().default('public'),
	referencedTable: z.string(),
	referencedColumn: z.string(),
});
export type ForeignKeyDef = z.infer<typeof ForeignKeySchema>;

export const RlsPolicySchema = z.object({
	schema: z.string().default('public'),
	table: z.string(),
	name: z.string(),
	command: z.enum(['ALL', 'SELECT', 'INSERT', 'UPDATE', 'DELETE']),
	permissive: z.boolean().default(true),
	roles: z.array(z.string()).default(['public']),
	using: z.string().optional(),
	withCheck: z.string().optional(),
	sourceFile: z.string().optional(),
	line: z.number().int().positive().optional(),
});
export type RlsPolicyDef = z.infer<typeof RlsPolicySchema>;

export const TableSchema = z.object({
	schema: z.string().default('public'),
	name: z.string(),
	columns: z.array(ColumnSchema).default([]),
	foreignKeys: z.array(ForeignKeySchema).default([]),
	rlsEnabled: z.boolean().nullable().default(null),
	rlsForced: z.boolean().nullable().default(null),
	sourceFile: z.string().optional(),
	line: z.number().int().positive().optional(),
});
export type TableDef = z.infer<typeof TableSchema>;

export const ViewSchema = z.object({
	schema: z.string().default('public'),
	name: z.string(),
	securityInvoker: z.boolean().nullable().default(null),
	sourceFile: z.string().optional(),
	line: z.number().int().positive().optional(),
});
export type ViewDef = z.infer<typeof ViewSchema>;

export const RpcFunctionSchema = z.object({
	schema: z.string().default('public'),
	name: z.string(),
	securityDefiner: z.boolean().default(false),
	hasSearchPath: z.boolean().default(false),
	usesAuthUid: z.boolean().default(false),
	sourceFile: z.string().optional(),
	line: z.number().int().positive().optional(),
});
export type RpcFunctionDef = z.infer<typeof RpcFunctionSchema>;

export const StorageBucketSchema = z.object({
	id: z.string(),
	name: z.string(),
	isPublic: z.boolean().default(false),
	sourceFile: z.string().optional(),
});
export type StorageBucketDef = z.infer<typeof StorageBucketSchema>;

export const DatabaseSchema = z.object({
	source: z.enum(['live-db', 'migrations', 'supabase-types', 'openapi', 'inferred', 'none']),
	tables: z.array(TableSchema).default([]),
	views: z.array(ViewSchema).default([]),
	policies: z.array(RlsPolicySchema).default([]),
	rpcFunctions: z.array(RpcFunctionSchema).default([]),
	storageBuckets: z.array(StorageBucketSchema).default([]),
	enums: z.record(z.string(), z.array(z.string())).default({}),
});
export type DatabaseInfo = z.infer<typeof DatabaseSchema>;

export const RouteSchema = z.object({
	path: z.string(),
	component: z.string().optional(),
	sourceFile: z.string().optional(),
	isAdminLike: z.boolean().optional(),
});
export type RouteDef = z.infer<typeof RouteSchema>;

export const FrontendSurfaceSchema = z.object({
	routes: z.array(RouteSchema).default([]),
	themeTokens: z.record(z.string(), z.string()).default({}),
	envReferences: z.array(z.string()).default([]),
	thirdPartyHosts: z.array(z.string()).default([]),
});
export type FrontendSurface = z.infer<typeof FrontendSurfaceSchema>;

export const EdgeFunctionSchema = z.object({
	name: z.string(),
	path: z.string().optional(),
	verifyJwt: z.boolean().nullable().default(null),
	usesServiceRole: z.boolean().default(false),
	verifiesAuthManually: z.boolean().default(false),
	callsExternalAi: z.boolean().default(false),
	sourceFile: z.string().optional(),
});
export type EdgeFunctionDef = z.infer<typeof EdgeFunctionSchema>;

export const DiscoveredKeySchema = z.object({
	kind: z.string(),
	/** Redacted preview (never stores the raw secret verbatim in persistent reports). */
	preview: z.string(),
	/** Raw value kept only in memory for live safe probes when kind is supabase-anon-key. */
	raw: z.string().optional(),
	source: z.string(),
	line: z.number().int().positive().optional(),
	jwtRole: z.string().optional(),
});
export type DiscoveredKey = z.infer<typeof DiscoveredKeySchema>;

export const BackendSurfaceSchema = z.object({
	supabaseUrls: z.array(z.string()).default([]),
	firebaseUrls: z.array(z.string()).default([]),
	edgeFunctionUrls: z.array(z.string()).default([]),
	discoveredKeys: z.array(DiscoveredKeySchema).default([]),
	edgeFunctions: z.array(EdgeFunctionSchema).default([]),
	secretReferences: z.array(z.string()).default([]),
	connectors: z.array(z.string()).default([]),
});
export type BackendSurface = z.infer<typeof BackendSurfaceSchema>;

export const BundleAssetSchema = z.object({
	url: z.string(),
	content: z.string(),
	size: z.number().int().nonnegative(),
	hasSourceMap: z.boolean().default(false),
	sourceMapUrl: z.string().optional(),
});
export type BundleAsset = z.infer<typeof BundleAssetSchema>;

export const HttpSurfaceSchema = z.object({
	finalUrl: z.string(),
	status: z.number().int(),
	headers: z.record(z.string(), z.string()),
	html: z.string().optional(),
	bundles: z.array(BundleAssetSchema).default([]),
	trustCenterJson: z.record(z.string(), z.unknown()).optional(),
});
export type HttpSurface = z.infer<typeof HttpSurfaceSchema>;

export const AppIRSchema = z.object({
	version: z.literal(APP_IR_VERSION),
	provenance: ProvenanceSchema,
	files: z.array(VirtualFileSchema).default([]),
	database: DatabaseSchema,
	/** Live DB ground truth when ingested alongside committed SQL migrations (for drift detection). */
	liveDatabase: DatabaseSchema.optional(),
	frontend: FrontendSurfaceSchema,
	backend: BackendSurfaceSchema,
	http: HttpSurfaceSchema.optional(),
	warnings: z.array(z.string()).default([]),
});
export type AppIR = z.infer<typeof AppIRSchema>;
