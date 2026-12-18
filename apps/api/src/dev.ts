import { serve } from '@hono/node-server';
import { DEMO_VULNERABLE_PROJECT, FakeLovableServer } from '@sharable/lovable';
import { createScannerApp } from './app.ts';

const port = Number(process.env.PORT ?? 4100);

let fake: FakeLovableServer | undefined;
if (process.env.FAKE_LOVABLE === '1') {
	fake = new FakeLovableServer([DEMO_VULNERABLE_PROJECT]);
	await fake.start();
	console.log(`Fake Lovable MCP + REST server running at ${fake.baseUrl}`);
}

const app = createScannerApp({
	...(fake ? { lovableMcpUrl: fake.mcpUrl } : {}),
});

serve({ fetch: app.fetch, port }, (info) => {
	console.log(`Sharable Security Scanner API listening on http://localhost:${info.port}`);
});
