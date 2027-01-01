// Runs dist/ inside workerd, the Cloudflare Workers runtime, with Lacewing
// fetching a remote JWKS and a Durable Object as the replay store.

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { setTimeout } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { calculateJwkThumbprint, exportJWK, generateKeyPair as generateClientKey, SignJWT } from "jose";
import { exportKeyJWK, generateKeyPair, newAccessToken } from "lacewing";
import { Miniflare, Response } from "miniflare";

const ROOT = fileURLToPath(new URL("../..", import.meta.url));
const URL_ = "https://api.example.com/accounts/42";

const build = spawnSync(
	"bun",
	["build", "tests/dist/fixtures/worker.js", "--format=esm", "--target=browser", "--external=cloudflare:workers"],
	{ cwd: ROOT, encoding: "utf8" }
);
assert.equal(build.status, 0, build.error?.message ?? build.stderr);

const issuer = await generateKeyPair("ES256");
const client = await generateClientKey("ES256");
const jwk = await exportJWK(client.publicKey);
const token = await newAccessToken()
	.issuer("https://auth.example.com")
	.audience("https://api.example.com")
	.subject("user-42")
	.expiresIn("5m")
	.claim("cnf", { jkt: await calculateJwkThumbprint(jwk) })
	.sign(issuer.privateKey);

function proof() {
	return new SignJWT({
		htm: "GET",
		htu: URL_,
		ath: createHash("sha256").update(token).digest("base64url"),
	})
		.setProtectedHeader({ typ: "dpop+jwt", alg: "ES256", jwk })
		.setIssuedAt()
		.setJti(randomUUID())
		.sign(client.privateKey);
}

/** Two Workers that share the Durable Objects of the first, each with its own memory. */
async function startWorkers(t) {
	const jwks = { keys: [await exportKeyJWK(issuer.publicKey)] };
	const worker = (name) => ({
		config: {
			name,
			compatibilityDate: "2026-12-01",
			manifest: {
				mainModule: "worker.js",
				modulesRoot: ROOT,
				modules: { "worker.js": { type: "esm", contents: build.stdout } },
			},
			env: { REPLAY: { type: "durable-object", worker: "first", exportName: "ReplayKey" } },
			exports: name === "first" ? { ReplayKey: { type: "durable-object", storage: "sqlite" } } : {},
		},
		dev: {
			rootPath: ROOT,
			outboundService: { type: "fetcher", handler: () => Response.json(jwks) },
		},
	});
	const miniflare = new Miniflare({
		telemetry: { enabled: false },
		workers: [worker("first"), worker("second")],
	});
	t.after(() => miniflare.dispose());
	return {
		miniflare,
		send: async (name, dpop, scheme = "DPoP") => {
			const target = await miniflare.getWorker(name);
			const response = await target.fetch(URL_, {
				headers: { authorization: `${scheme} ${token}`, dpop },
			});
			return { status: response.status, body: await response.json() };
		},
	};
}

const ACCEPTED = { status: 200, body: { sub: "user-42" } };
const REPLAYED = { status: 401, body: { code: "replayed" } };

test("a proof one Worker accepted is refused by another", async (t) => {
	const { send } = await startWorkers(t);
	const used = await proof();
	assert.deepEqual(await send("first", used), ACCEPTED);
	assert.deepEqual(await send("second", used), REPLAYED);
	assert.deepEqual(await send("second", await proof()), ACCEPTED);
	assert.deepEqual(await send("first", await proof(), "Bearer"), {
		status: 401,
		body: { code: "bearer-scheme" },
	});
});

test("of twenty copies sent to two Workers at once, one is accepted", async (t) => {
	const { send } = await startWorkers(t);
	const used = await proof();
	const results = await Promise.all(
		Array.from({ length: 20 }, (_, i) => send(i % 2 === 0 ? "first" : "second", used))
	);
	assert.equal(results.filter(({ status }) => status === 200).length, 1);
	assert.equal(results.filter(({ body }) => body.code === "replayed").length, 19);
});

test("the Durable Object forgets a key after its lifetime", async (t) => {
	const { miniflare } = await startWorkers(t);
	const key = (await miniflare.getDurableObjectNamespace("REPLAY", "first")).getByName("k");
	assert.equal(await key.claim(0.2), true);
	assert.equal(await key.claim(0.2), false);
	// The alarm runs on workerd's own clock, which a test can't move.
	const deadline = Date.now() + 10_000;
	while (!(await key.claim(60))) {
		assert.ok(Date.now() < deadline, "the key was still there after 10 seconds");
		await setTimeout(50);
	}
});

test("the store in the deployment guide is the one tested here", () => {
	const guide = readFileSync(new URL("../../guides/deployment.md", import.meta.url), "utf8");
	const fixture = readFileSync(new URL("./fixtures/worker.js", import.meta.url), "utf8");
	const section = guide.split("## Cloudflare Workers\n")[1].split("\n## ")[0];
	const store = section.match(/export class ReplayKey[\s\S]*?\n};\n/)[0];
	assert.ok(fixture.includes(store));
});
