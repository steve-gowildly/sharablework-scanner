/** Simple sliding-window per-key rate limiter for public scan endpoints. */
export class SlidingWindowLimiter {
	private readonly hits = new Map<string, number[]>();

	constructor(
		private readonly limit: number,
		private readonly windowMs: number,
	) {}

	check(key: string, now = Date.now()): { allowed: boolean; remaining: number; retryAfterSeconds: number } {
		const cutoff = now - this.windowMs;
		const list = (this.hits.get(key) ?? []).filter((ts) => ts > cutoff);
		if (list.length >= this.limit) {
			const oldest = list[0];
			const retryAfterSeconds = Math.max(1, Math.ceil((oldest + this.windowMs - now) / 1000));
			this.hits.set(key, list);
			return { allowed: false, remaining: 0, retryAfterSeconds };
		}
		list.push(now);
		this.hits.set(key, list);
		return { allowed: true, remaining: this.limit - list.length, retryAfterSeconds: 0 };
	}
}
