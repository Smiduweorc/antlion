// NEGATIVE FIXTURE: must not compile. Secrets with nonces off
// means someone thinks nonces are on.

import type { accessTokenProfile } from "lacewing";
import { defineDPoPProfile, SingleProcessReplayStore } from "../../../index.js";

declare const token: ReturnType<typeof accessTokenProfile>;

export const confused = defineDPoPProfile({
	token,
	origin: "https://api.example.com",
	replay: new SingleProcessReplayStore({ maxEntries: 10 }),
	nonce: "off",
	nonceSecrets: [new Uint8Array(32)],
});
