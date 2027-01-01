---
title: With Better Auth
---

# With Better Auth

[Better Auth](https://better-auth.com) signs people in and issues tokens bound
to the client's key. Lacewing checks the token in your API, and Antlion checks
that the caller holds the key. A stolen token is then useless without it.

Tested with Better Auth 1.7.32, Lacewing 4.0.2 and `openid-client` 6.8.8, with
the `client_credentials` grant. A browser sign-in wasn't tried.

## The authorization server: Better Auth

Set it up as in Lacewing's guide,
[Behind Better Auth](https://github.com/Smiduweorc/lacewing/blob/master/guides/better-auth.md).
It uses the `@better-auth/oauth-provider` plugin. Then require DPoP on the
resource:

```ts
resources: [
	{
		identifier: "https://api.example.com",
		accessTokenTtl: 600,
		dpopBoundAccessTokensRequired: true,
	},
],
```

Better Auth now refuses a token request for this API that has no proof.

`baseURL` has to be the public URL that clients call, because Better Auth
compares the proof with it.

## The client: `openid-client`

`clientId` and `clientSecret` come from the OAuth client you created in Better
Auth and linked to the resource.

```ts
import * as client from "openid-client";

const config = await client.discovery(
	new URL("https://auth.example.com/api/auth"),
	clientId,
	clientSecret,
);

const keyPair = await client.randomDPoPKeyPair("ES256");
const DPoP = client.getDPoPHandle(config, keyPair);

const tokens = await client.clientCredentialsGrant(
	config,
	{ resource: "https://api.example.com", scope: "read:posts" },
	{ DPoP },
);

const response = await client.fetchProtectedResource(
	config,
	tokens.access_token,
	new URL("https://api.example.com/posts"),
	"GET",
	undefined,
	undefined,
	{ DPoP },
);
```

Send `resource` with every token request. Without it Better Auth issues an
opaque token, which Lacewing can't read. Keep the same key for as long as you
use the token.

## The API: Lacewing and Antlion

```ts
import { AntlionError, defineDPoPProfile, SingleProcessReplayStore, verifyDPoPRequest } from "antlion-lacewing";
import { accessTokenProfile } from "lacewing";

const dpop = defineDPoPProfile({
	token: accessTokenProfile({
		issuer: "https://auth.example.com/api/auth", // the base URL plus /api/auth
		audience: "https://api.example.com",         // the resource identifier
		algorithms: ["EdDSA"],                       // Better Auth's default key
		keys: {
			jwksUri: "https://auth.example.com/api/auth/jwks",
			cacheTtlSeconds: 300,
			cooldownSeconds: 30,
			timeoutMs: 2000,
		},
	}),
	origin: "https://api.example.com",
	replay: new SingleProcessReplayStore({ maxEntries: 100_000 }), // one process only
	nonce: "off",
});

export async function handle(request: Request): Promise<Response> {
	try {
		const { token } = await verifyDPoPRequest(request, dpop);
		const scopes = String(token.payload.scope ?? "").split(" ");
		if (!scopes.includes("read:posts")) return new Response(null, { status: 403 });
		return Response.json({ client: token.payload.client_id });
	} catch (error) {
		if (error instanceof AntlionError && error.refusal !== undefined) {
			return new Response(null, error.refusal);
		}
		throw error;
	}
}
```

With more than one process, or on Cloudflare Workers, pick another replay
store: [Deployment](./deployment.md).

## What to expect

- `Authorization: Bearer` is refused, even with a valid token.
- Signing out takes effect when the token expires, as with Lacewing alone.
  Keep `accessTokenTtl` short.
- Better Auth also accepts `RS256` and `ES512` proofs, and Antlion doesn't.
  Use an `ES256`, `PS256` or Ed25519 key.
