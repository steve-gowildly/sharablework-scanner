import { createHash, randomBytes } from 'node:crypto';
import { createServer } from 'node:http';
import { DEFAULT_LOVABLE_MCP_URL } from './mcp-client.ts';

export interface OAuthMetadata {
	authorization_endpoint: string;
	token_endpoint: string;
	registration_endpoint?: string;
}

export interface LovableTokenResult {
	accessToken: string;
	refreshToken?: string;
	expiresIn?: number;
	scope?: string;
}

export interface LocalhostOAuthOptions {
	mcpUrl?: string;
	clientName?: string;
	scopes?: string[];
	timeoutMs?: number;
	/** Called with the authorization URL so the CLI can print or open it in the user's browser. */
	onAuthUrl: (url: string) => void | Promise<void>;
	fetch?: typeof fetch;
}

function base64url(buf: Buffer): string {
	return buf.toString('base64url');
}

function sha256Base64url(input: string): string {
	return createHash('sha256').update(input).digest('base64url');
}

/** Discover OAuth 2.1 authorization server metadata for `https://mcp.lovable.dev` (RFC 9728 / RFC 8414). */
export async function discoverLovableOAuth(
	mcpUrl = DEFAULT_LOVABLE_MCP_URL,
	fetchImpl: typeof fetch = fetch,
): Promise<OAuthMetadata> {
	const origin = new URL(mcpUrl).origin;
	let authOrigin = origin;

	// Try protected resource metadata first (MCP spec)
	try {
		const prm = await fetchImpl(`${origin}/.well-known/oauth-protected-resource`);
		if (prm.ok) {
			const json = (await prm.json()) as { authorization_servers?: string[] };
			if (json.authorization_servers?.[0]) authOrigin = json.authorization_servers[0].replace(/\/$/, '');
		}
	} catch {
		// fall back to auth server metadata on same origin
	}

	const asMeta = await fetchImpl(`${authOrigin}/.well-known/oauth-authorization-server`);
	if (!asMeta.ok) {
		throw new Error(`Failed to discover Lovable OAuth metadata (${asMeta.status}).`);
	}
	return (await asMeta.json()) as OAuthMetadata;
}

/**
 * Automatic localhost PKCE OAuth 2.1 flow for `https://mcp.lovable.dev`.
 * Per Lovable docs, clients completing login on `127.0.0.1` / `localhost` register automatically
 * on ALL Lovable plans (Free, Pro, Business, Enterprise) without requiring app verification.
 */
export async function loginLovableLocalhost(opts: LocalhostOAuthOptions): Promise<LovableTokenResult> {
	const fetchImpl = opts.fetch ?? fetch;
	const mcpUrl = opts.mcpUrl ?? DEFAULT_LOVABLE_MCP_URL;
	const meta = await discoverLovableOAuth(mcpUrl, fetchImpl);

	const codeVerifier = base64url(randomBytes(32));
	const codeChallenge = sha256Base64url(codeVerifier);
	const state = base64url(randomBytes(16));

	// Start ephemeral loopback callback listener on 127.0.0.1:0
	let resolveCode!: (code: string) => void;
	let rejectCode!: (err: Error) => void;
	const codePromise = new Promise<string>((resolve, reject) => {
		resolveCode = resolve;
		rejectCode = reject;
	});

	const server = createServer((req, res) => {
		const reqUrl = new URL(req.url ?? '/', 'http://127.0.0.1');
		if (reqUrl.pathname !== '/callback') {
			res.writeHead(404).end('Not found');
			return;
		}
		const err = reqUrl.searchParams.get('error');
		const code = reqUrl.searchParams.get('code');
		const returnedState = reqUrl.searchParams.get('state');
		if (err) {
			res
				.writeHead(400, { 'content-type': 'text/html' })
				.end('<h1>Lovable sign-in failed</h1><p>You can close this tab.</p>');
			rejectCode(new Error(`Lovable OAuth error: ${err}`));
			return;
		}
		if (!code || returnedState !== state) {
			res.writeHead(400, { 'content-type': 'text/html' }).end('<h1>Invalid OAuth state</h1>');
			rejectCode(new Error('Invalid OAuth state or missing authorization code.'));
			return;
		}
		res
			.writeHead(200, { 'content-type': 'text/html' })
			.end('<h1>Connected to Lovable</h1><p>Return to your terminal — Sharable Scanner is continuing.</p>');
		resolveCode(code);
	});

	await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
	const addr = server.address();
	const port = typeof addr === 'object' && addr ? addr.port : 0;
	const redirectUri = `http://127.0.0.1:${port}/callback`;

	const timer = setTimeout(() => {
		rejectCode(new Error('Timed out waiting for Lovable OAuth callback.'));
	}, opts.timeoutMs ?? 180_000);

	try {
		// Dynamic client registration (RFC 7591)
		if (!meta.registration_endpoint) {
			throw new Error('Lovable OAuth metadata did not advertise a registration_endpoint.');
		}
		const regRes = await fetchImpl(meta.registration_endpoint, {
			method: 'POST',
			headers: { 'content-type': 'application/json' },
			body: JSON.stringify({
				client_name: opts.clientName ?? 'Sharable Security Scanner CLI',
				redirect_uris: [redirectUri],
				grant_types: ['authorization_code', 'refresh_token'],
				response_types: ['code'],
				token_endpoint_auth_method: 'none',
			}),
		});
		if (!regRes.ok) {
			throw new Error(`Dynamic OAuth client registration failed (${regRes.status}).`);
		}
		const reg = (await regRes.json()) as { client_id: string };

		const authUrl = new URL(meta.authorization_endpoint);
		authUrl.searchParams.set('response_type', 'code');
		authUrl.searchParams.set('client_id', reg.client_id);
		authUrl.searchParams.set('redirect_uri', redirectUri);
		authUrl.searchParams.set('code_challenge', codeChallenge);
		authUrl.searchParams.set('code_challenge_method', 'S256');
		authUrl.searchParams.set('state', state);
		if (opts.scopes?.length) authUrl.searchParams.set('scope', opts.scopes.join(' '));

		await opts.onAuthUrl(authUrl.toString());
		const code = await codePromise;

		const tokenRes = await fetchImpl(meta.token_endpoint, {
			method: 'POST',
			headers: { 'content-type': 'application/x-www-form-urlencoded' },
			body: new URLSearchParams({
				grant_type: 'authorization_code',
				client_id: reg.client_id,
				code,
				redirect_uri: redirectUri,
				code_verifier: codeVerifier,
			}),
		});
		if (!tokenRes.ok) {
			throw new Error(`Lovable token exchange failed (${tokenRes.status}).`);
		}
		const tok = (await tokenRes.json()) as {
			access_token: string;
			refresh_token?: string;
			expires_in?: number;
			scope?: string;
		};
		return {
			accessToken: tok.access_token,
			refreshToken: tok.refresh_token,
			expiresIn: tok.expires_in,
			scope: tok.scope,
		};
	} finally {
		clearTimeout(timer);
		server.close();
	}
}
