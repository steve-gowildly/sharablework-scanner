import type { ScanReport } from '@sharable/scanner';

export interface StoredReport {
	report: ScanReport;
	handoffUrl: string;
	createdAt: number;
	expiresAt: number;
}

export interface ReportStore {
	put(entry: StoredReport): Promise<void>;
	get(id: string): Promise<StoredReport | null>;
}

/** In-memory report store with automatic TTL expiration (swap for DynamoDB/S3 in AWS production). */
export class MemoryReportStore implements ReportStore {
	private readonly items = new Map<string, StoredReport>();

	constructor(private readonly maxEntries = 2_000) {}

	async put(entry: StoredReport): Promise<void> {
		this.prune();
		if (this.items.size >= this.maxEntries) {
			const oldest = this.items.keys().next().value;
			if (oldest) this.items.delete(oldest);
		}
		this.items.set(entry.report.id, entry);
	}

	async get(id: string): Promise<StoredReport | null> {
		const hit = this.items.get(id);
		if (!hit) return null;
		if (hit.expiresAt < Date.now()) {
			this.items.delete(id);
			return null;
		}
		return hit;
	}

	private prune(): void {
		const now = Date.now();
		for (const [k, v] of this.items) {
			if (v.expiresAt < now) this.items.delete(k);
		}
	}
}
