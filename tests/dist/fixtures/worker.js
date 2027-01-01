import { AntlionError, defineDPoPProfile, verifyDPoPRequest } from "antlion-lacewing";
import { DurableObject, env } from "cloudflare:workers";
import { accessTokenProfile } from "lacewing";

// The same code as "Cloudflare Workers" in guides/deployment.md.
export class ReplayKey extends DurableObject {
	async claim(ttlSeconds) {
		if (await this.ctx.storage.get("used")) return false;
		await this.ctx.storage.put("used", true);
		await this.ctx.storage.setAlarm(Date.now() + ttlSeconds * 1000);
		return true;
	}

	async alarm() {
		await this.ctx.storage.deleteAll();
	}
}

const replay = {
	addIfAbsent: (key, ttlSeconds) => env.REPLAY.getByName(key).claim(ttlSeconds),
};

const dpop = defineDPoPProfile({
	token: accessTokenProfile({
		issuer: "https://auth.example.com",
		audience: "https://api.example.com",
		algorithms: ["ES256"],
		keys: {
			jwksUri: "https://auth.example.com/jwks",
			cacheTtlSeconds: 300,
			cooldownSeconds: 30,
			timeoutMs: 5000,
		},
	}),
	origin: "https://api.example.com",
	replay,
	nonce: "off",
});

export default {
	async fetch(request) {
		try {
			const { token } = await verifyDPoPRequest(request, dpop);
			return Response.json({ sub: token.payload.sub });
		} catch (error) {
			if (!(error instanceof AntlionError)) throw error;
			return Response.json({ code: error.code }, { status: 401 });
		}
	},
};
