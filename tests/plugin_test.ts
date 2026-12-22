import {
  assertEquals,
  assertInstanceOf,
  assertStrictEquals,
  assertStringIncludes,
  assertThrows,
} from "@std/assert";
import { encodeBase64Url } from "@std/encoding/base64url";
import { stub } from "@std/testing/mock";
import { App, HttpError } from "fresh";

import { CeremonyError } from "../src/server/errors.ts";
import { passkeyAuth } from "../src/server/plugin.ts";
import type {
  ChallengeEntry,
  PasskeyConfig,
  PasskeyStore,
  StoredPasskey,
  VerifiedRegistration,
} from "../src/server/types.ts";
import {
  failingStore,
  MemoryStore,
  RacingStore,
} from "./support/memory_store.ts";
import { must } from "./support/must.ts";
import { credentialResponse } from "./support/fixtures.ts";
import { resetServerMock, serverMock } from "./mocks/simplewebauthn_server.ts";

interface State {
  userId: string | null;
}

type Handler = (request: Request) => Promise<Response>;

interface BuildOptions {
  store: PasskeyConfig<State>["store"];
  userId?: string | null;
  validateUsername?: PasskeyConfig<State>["validateUsername"];
  expectedOrigin?: PasskeyConfig<State>["expectedOrigin"];
  basePath?: string;
  paths?: PasskeyConfig<State>["paths"];
  onRegistered?: PasskeyConfig<State>["onRegistered"];
  onAuthenticated?: PasskeyConfig<State>["onAuthenticated"];
  rpId?: string;
  onError?: PasskeyConfig<State>["onError"];
  getSessionUserId?: PasskeyConfig<State>["getSessionUserId"];
}

function build(opts: BuildOptions): Handler {
  resetServerMock();
  const app = new App<State>();
  app.use((ctx) => {
    ctx.state.userId = opts.userId ?? null;
    return ctx.next();
  });
  const config: PasskeyConfig<State> = {
    rpId: opts.rpId ?? "example.com",
    rpName: "Example",
    store: opts.store,
    getSessionUserId: opts.getSessionUserId ?? ((state) => state.userId),
    onError: opts.onError,
    validateUsername: opts.validateUsername,
    expectedOrigin: opts.expectedOrigin,
    basePath: opts.basePath,
    paths: opts.paths,
    onRegistered: opts.onRegistered ??
      ((verified) =>
        Promise.resolve(
          Response.json({ userId: verified.pendingUserId }, { status: 201 }),
        )),
    onAuthenticated: opts.onAuthenticated ??
      ((userId) => Promise.resolve(Response.json({ user: { id: userId } }))),
  };
  passkeyAuth(app, config);
  return app.handler() as Handler;
}

const URL_BASE = "http://localhost";

function get(path: string, headers?: HeadersInit): Request {
  return new Request(`${URL_BASE}${path}`, { headers });
}

function post(path: string, body: unknown, headers?: HeadersInit): Request {
  return new Request(`${URL_BASE}${path}`, {
    method: "POST",
    headers: { "Content-Type": "application/json", ...headers },
    body: typeof body === "string" ? body : JSON.stringify(body),
  });
}

// --- Registration -----------------------------------------------------------

Deno.test("GET /register: blank username -> 400", async () => {
  const handler = build({ store: new MemoryStore() });
  const res = await handler(get("/api/auth/register?username=%20%20"));
  assertEquals(res.status, 400);
  assertEquals(await res.json(), { error: "Username is required" });
});

Deno.test("GET /register: validator rejection -> 400 with its message", async () => {
  const handler = build({
    store: new MemoryStore(),
    validateUsername: () => "too short",
  });
  const res = await handler(get("/api/auth/register?username=al"));
  assertEquals(res.status, 400);
  assertEquals(await res.json(), { error: "too short" });
});

Deno.test("GET /register: store failure during begin -> generic 500, reported once", async () => {
  const failure = new Error("connect ECONNREFUSED 10.0.0.1");
  const { reports, onError } = recorder();
  const handler = build({
    store: failingStore("saveChallenge", failure),
    onError,
  });
  const response = await handler(get("/api/auth/register?username=alice"));
  await assertInternalError(response);
  assertReportedOnce(reports, failure, "/api/auth/register");
});

Deno.test("GET /register: success -> 200 with challenge + options", async () => {
  const handler = build({ store: new MemoryStore() });
  const res = await handler(get("/api/auth/register?username=alice"));
  assertEquals(res.status, 200);
  const body = await res.json();
  assertEquals(typeof body.challengeId, "string");
  assertEquals(body.options.challenge, "reg-challenge");
});

Deno.test("POST /register: invalid JSON -> 400", async () => {
  const handler = build({ store: new MemoryStore() });
  const res = await handler(post("/api/auth/register", "{not json"));
  assertEquals(res.status, 400);
  assertEquals(await res.json(), { error: "Invalid JSON body" });
});

Deno.test("POST /register: missing fields -> 400", async () => {
  const handler = build({ store: new MemoryStore() });
  const res = await handler(post("/api/auth/register", { challengeId: "c" }));
  assertEquals(res.status, 400);
  assertEquals(
    (await res.json()).error,
    "challengeId, username, and credential are required",
  );
});

Deno.test("POST /register: validator rejection -> 400", async () => {
  const handler = build({
    store: new MemoryStore(),
    validateUsername: () => "nope",
  });
  const res = await handler(
    post("/api/auth/register", {
      challengeId: "c",
      username: "alice",
      credential: {},
    }),
  );
  assertEquals(res.status, 400);
  assertEquals(await res.json(), { error: "nope" });
});

Deno.test("POST /register: missing challenge -> 400 (Invalid challenge)", async () => {
  const handler = build({ store: new MemoryStore() });
  const res = await handler(
    post("/api/auth/register", {
      challengeId: "absent",
      username: "alice",
      credential: {},
    }),
  );
  assertEquals(res.status, 400);
  assertEquals((await res.json()).error, "Invalid challenge");
});

Deno.test("POST /register: verification failure -> 401", async () => {
  const store = new MemoryStore();
  const handler = build({ store });
  const begin = await (await handler(get("/api/auth/register?username=alice")))
    .json();
  serverMock.registrationVerified = false;
  const res = await handler(
    post("/api/auth/register", {
      challengeId: begin.challengeId,
      username: "alice",
      credential: credentialResponse("browser-cred"),
    }),
  );
  assertEquals(res.status, 401);
  assertEquals((await res.json()).error, "Registration verification failed");
});

Deno.test("POST /register: username mismatch -> 400", async () => {
  const store = new MemoryStore();
  const handler = build({ store });
  const begin = await (await handler(get("/api/auth/register?username=alice")))
    .json();
  const res = await handler(
    post("/api/auth/register", {
      challengeId: begin.challengeId,
      username: "bob",
      credential: credentialResponse("cred-id"),
    }),
  );
  assertEquals(res.status, 400);
  assertEquals(
    (await res.json()).error,
    "Username does not match registration",
  );
});

Deno.test("POST /register: success -> host hook response", async () => {
  const store = new MemoryStore();
  const handler = build({ store });
  const begin = await (await handler(get("/api/auth/register?username=alice")))
    .json();
  const res = await handler(
    post("/api/auth/register", {
      challengeId: begin.challengeId,
      username: "alice",
      credential: credentialResponse("cred-id"),
    }),
  );
  assertEquals(res.status, 201);
  assertEquals(typeof (await res.json()).userId, "string");
});

Deno.test("POST /register: expired challenge -> 400", async () => {
  const store = new MemoryStore();
  // The store discards an expired challenge (expiry enforcement is the
  // storage-port's job), so finish sees it as missing -> invalid -> 400.
  store.saveChallenge("stale", {
    challenge: "reg-challenge",
    expiresAt: Date.now() - 1000,
    pendingUserId: "pending-1",
    username: "alice",
  });
  const handler = build({ store });
  const res = await handler(
    post("/api/auth/register", {
      challengeId: "stale",
      username: "alice",
      credential: credentialResponse("browser-cred"),
    }),
  );
  assertEquals(res.status, 400);
  assertEquals(await res.json(), { error: "Invalid challenge" });
});

Deno.test("POST /register: case-mismatched username -> 400", async () => {
  const store = new MemoryStore();
  const handler = build({ store });
  const begin = await (await handler(get("/api/auth/register?username=alice")))
    .json();
  // The finish username must match the begin username case-sensitively.
  const res = await handler(
    post("/api/auth/register", {
      challengeId: begin.challengeId,
      username: "Alice",
      credential: credentialResponse("cred-id"),
    }),
  );
  assertEquals(res.status, 400);
  assertEquals(
    (await res.json()).error,
    "Username does not match registration",
  );
});

Deno.test("POST /register: surrounding whitespace still matches -> 201", async () => {
  const store = new MemoryStore();
  const handler = build({ store });
  const begin = await (await handler(get("/api/auth/register?username=alice")))
    .json();
  // The comparison trims, so padded whitespace around the same name matches.
  const res = await handler(
    post("/api/auth/register", {
      challengeId: begin.challengeId,
      username: "  alice  ",
      credential: credentialResponse("cred-id"),
    }),
  );
  assertEquals(res.status, 201);
});

// --- Add passkey -------------------------------------------------------------

Deno.test("GET /add-passkey: no session -> 401", async () => {
  const handler = build({ store: new MemoryStore(), userId: null });
  const res = await handler(get("/api/auth/add-passkey"));
  assertEquals(res.status, 401);
  assertEquals(await res.json(), { error: "Unauthorized" });
});

Deno.test("GET /add-passkey: store failure -> 500", async () => {
  const handler = build({ store: failingStore("findUsername"), userId: "u1" });
  const res = await handler(get("/api/auth/add-passkey"));
  assertEquals(res.status, 500);
});

Deno.test("GET /add-passkey: success -> 200", async () => {
  const store = new MemoryStore();
  store.usernames.set("u1", "alice");
  const handler = build({ store, userId: "u1" });
  const res = await handler(get("/api/auth/add-passkey"));
  assertEquals(res.status, 200);
  assertEquals((await res.json()).options.challenge, "reg-challenge");
});

Deno.test("POST /add-passkey: no session -> 401", async () => {
  const handler = build({ store: new MemoryStore(), userId: null });
  const res = await handler(
    post("/api/auth/add-passkey", { challengeId: "c", credential: {} }),
  );
  assertEquals(res.status, 401);
});

Deno.test("POST /add-passkey: invalid JSON -> 400", async () => {
  const handler = build({ store: new MemoryStore(), userId: "u1" });
  const res = await handler(post("/api/auth/add-passkey", "{bad"));
  assertEquals(res.status, 400);
  assertEquals((await res.json()).error, "Invalid JSON body");
});

Deno.test("POST /add-passkey: missing fields -> 400", async () => {
  const handler = build({ store: new MemoryStore(), userId: "u1" });
  const res = await handler(
    post("/api/auth/add-passkey", { challengeId: "c" }),
  );
  assertEquals(res.status, 400);
  assertEquals(
    (await res.json()).error,
    "challengeId and credential are required",
  );
});

Deno.test("POST /add-passkey: challenge bound to another user -> 401", async () => {
  const store = new MemoryStore();
  store.saveChallenge("c1", {
    challenge: "reg-challenge",
    expiresAt: Date.now() + 60000,
    addPasskeyUserId: "someone-else",
  });
  const handler = build({ store, userId: "u1" });
  const res = await handler(
    post("/api/auth/add-passkey", { challengeId: "c1", credential: {} }),
  );
  assertEquals(res.status, 401);
  assertEquals(
    (await res.json()).error,
    "Challenge does not belong to the signed-in user",
  );
});

Deno.test("POST /add-passkey: missing challenge -> 400", async () => {
  const handler = build({ store: new MemoryStore(), userId: "u1" });
  const res = await handler(
    post("/api/auth/add-passkey", { challengeId: "absent", credential: {} }),
  );
  assertEquals(res.status, 400);
  assertEquals((await res.json()).error, "Invalid challenge");
});

Deno.test("POST /add-passkey: success -> 201 with credentialId", async () => {
  const store = new MemoryStore();
  store.usernames.set("u1", "alice");
  const handler = build({ store, userId: "u1" });
  const begin = await (await handler(get("/api/auth/add-passkey"))).json();
  const res = await handler(
    post("/api/auth/add-passkey", {
      challengeId: begin.challengeId,
      credential: credentialResponse("cred-id"),
    }),
  );
  assertEquals(res.status, 201);
  assertEquals(await res.json(), { ok: true, credentialId: "cred-id" });
  assertEquals(store.passkeys.get("cred-id"), {
    userId: "u1",
    credentialId: "cred-id",
    publicKey: encodeBase64Url(new Uint8Array([1, 2, 3, 4])),
    counter: 0,
    transports: JSON.stringify(["internal", "hybrid"]),
  });
});

Deno.test("POST /add-passkey: verification failure -> 401", async () => {
  const store = new MemoryStore();
  store.usernames.set("u1", "alice");
  const handler = build({ store, userId: "u1" });
  const begin = await (await handler(get("/api/auth/add-passkey"))).json();
  serverMock.registrationVerified = false;
  const res = await handler(
    post("/api/auth/add-passkey", {
      challengeId: begin.challengeId,
      credential: credentialResponse("browser-cred"),
    }),
  );
  assertEquals(res.status, 401);
  assertEquals((await res.json()).error, "Registration verification failed");
});

// --- Authentication ----------------------------------------------------------

Deno.test("GET /authenticate: no passkeys -> 404", async () => {
  const handler = build({ store: new MemoryStore() });
  const res = await handler(get("/api/auth/authenticate"));
  assertEquals(res.status, 404);
  assertEquals(await res.json(), { error: "No passkeys registered" });
});

Deno.test("GET /authenticate: store failure -> 500", async () => {
  const handler = build({ store: failingStore("hasAnyPasskeys") });
  const res = await handler(get("/api/auth/authenticate"));
  assertEquals(res.status, 500);
});

Deno.test("GET /authenticate: success -> 200", async () => {
  const store = new MemoryStore();
  store.createPasskey({
    userId: "u1",
    credentialId: "cred-id",
    publicKey: "cGs",
    counter: 0,
    transports: null,
  });
  const handler = build({ store });
  const res = await handler(get("/api/auth/authenticate"));
  assertEquals(res.status, 200);
  assertEquals((await res.json()).options.challenge, "auth-challenge");
});

Deno.test("POST /authenticate: invalid JSON -> 400", async () => {
  const handler = build({ store: new MemoryStore() });
  const res = await handler(post("/api/auth/authenticate", "{bad"));
  assertEquals(res.status, 400);
});

Deno.test("POST /authenticate: missing fields -> 400", async () => {
  const handler = build({ store: new MemoryStore() });
  const res = await handler(
    post("/api/auth/authenticate", { challengeId: "c" }),
  );
  assertEquals(res.status, 400);
});

Deno.test("POST /authenticate: missing challenge -> 400", async () => {
  const handler = build({ store: new MemoryStore() });
  const res = await handler(
    post("/api/auth/authenticate", { challengeId: "absent", credential: {} }),
  );
  assertEquals(res.status, 400);
  assertEquals((await res.json()).error, "Invalid challenge");
});

Deno.test("POST /authenticate: unknown credential -> 404", async () => {
  const store = new MemoryStore();
  store.createPasskey({
    userId: "u1",
    credentialId: "known",
    publicKey: "cGs",
    counter: 0,
    transports: null,
  });
  const handler = build({ store });
  const begin = await (await handler(get("/api/auth/authenticate"))).json();
  const res = await handler(
    post("/api/auth/authenticate", {
      challengeId: begin.challengeId,
      credential: { id: "unknown" },
    }),
  );
  assertEquals(res.status, 404);
  assertEquals((await res.json()).error, "Unknown credential");
});

Deno.test("POST /authenticate: verification failure -> 401", async () => {
  const store = new MemoryStore();
  store.createPasskey({
    userId: "u1",
    credentialId: "cred-id",
    publicKey: "cGs",
    counter: 0,
    transports: null,
  });
  const handler = build({ store });
  const begin = await (await handler(get("/api/auth/authenticate"))).json();
  serverMock.authenticationVerified = false;
  const res = await handler(
    post("/api/auth/authenticate", {
      challengeId: begin.challengeId,
      credential: { id: "cred-id" },
    }),
  );
  assertEquals(res.status, 401);
  assertEquals((await res.json()).error, "Auth verification failed");
});

Deno.test("POST /authenticate: success -> host hook response", async () => {
  const store = new MemoryStore();
  store.createPasskey({
    userId: "owner",
    credentialId: "cred-id",
    publicKey: "cGs",
    counter: 0,
    transports: null,
  });
  const handler = build({ store });
  const begin = await (await handler(get("/api/auth/authenticate"))).json();
  const res = await handler(
    post("/api/auth/authenticate", {
      challengeId: begin.challengeId,
      credential: { id: "cred-id" },
    }),
  );
  assertEquals(res.status, 200);
  assertEquals(await res.json(), { user: { id: "owner" } });
});

Deno.test("POST /authenticate: credential without id -> 401", async () => {
  const store = new MemoryStore();
  store.createPasskey({
    userId: "u1",
    credentialId: "cred-id",
    publicKey: "cGs",
    counter: 0,
    transports: null,
  });
  const handler = build({ store });
  const begin = await (await handler(get("/api/auth/authenticate"))).json();
  // Valid challenge, but the signed credential carries no id: per spec this is
  // a generic verification failure (401), distinct from unknown-id (404).
  const res = await handler(
    post("/api/auth/authenticate", {
      challengeId: begin.challengeId,
      credential: {},
    }),
  );
  assertEquals(res.status, 401);
  assertEquals((await res.json()).error, "Missing credential id");
});

Deno.test("POST /authenticate: non-advancing counter -> 401 (replay)", async () => {
  const store = new MemoryStore();
  store.createPasskey({
    userId: "u1",
    credentialId: "cred-id",
    publicKey: "cGs",
    counter: 5,
    transports: null,
  });
  const handler = build({ store });
  const begin = await (await handler(get("/api/auth/authenticate"))).json();
  serverMock.newCounter = 3; // lower than the stored 5 -> cloned authenticator
  const res = await handler(
    post("/api/auth/authenticate", {
      challengeId: begin.challengeId,
      credential: credentialResponse("cred-id"),
    }),
  );
  assertEquals(res.status, 401);
  assertEquals(store.setCounterCalls, []);
});

// --- Custom paths ------------------------------------------------------------

Deno.test("custom base path and segment override are mounted", async () => {
  const handler = build({
    store: new MemoryStore(),
    basePath: "/auth",
    paths: { register: "/signup" },
  });
  const ok = await handler(get("/auth/signup?username=alice"));
  assertEquals(ok.status, 200);
  // The default path is no longer mounted.
  const missing = await handler(get("/api/auth/register?username=alice"));
  assertEquals(missing.status, 404);
});

// --- Error handling ----------------------------------------------------------

const INTERNAL_ERROR_BODY = '{"error":"Internal server error"}';

interface Report {
  error: unknown;
  request: Request;
}

/** An `onError` that records every call it receives. */
function recorder() {
  const reports: Report[] = [];
  const onError = (error: unknown, request: Request): void => {
    reports.push({ error, request });
  };
  return { reports, onError };
}

async function assertInternalError(response: Response): Promise<void> {
  assertEquals(response.status, 500);
  assertStringIncludes(
    must(response.headers.get("content-type")),
    "application/json",
  );
  assertEquals(await response.text(), INTERNAL_ERROR_BODY);
}

async function assertJsonError(
  response: Response,
  status: number,
  message: string,
): Promise<void> {
  assertEquals(response.status, status);
  assertEquals(await response.json(), { error: message });
}

function assertReportedOnce(
  reports: Report[],
  error: unknown,
  path: string,
): void {
  assertEquals(reports.length, 1);
  const report = must(reports[0]);
  assertStrictEquals(report.error, error);
  assertInstanceOf(report.request, Request);
  assertEquals(new URL(report.request.url).pathname, path);
}

function assertCeremonyReport(
  reports: Report[],
  status: number,
): CeremonyError {
  assertEquals(reports.length, 1);
  const { error } = must(reports[0]);
  assertInstanceOf(error, CeremonyError);
  assertEquals(error.status, status);
  return error;
}

function storedPasskey(publicKey = "cGs"): StoredPasskey {
  return {
    userId: "u1",
    credentialId: "cred-id",
    publicKey,
    counter: 0,
    transports: null,
  };
}

function liveChallenge(
  fields: Omit<ChallengeEntry, "challenge" | "expiresAt">,
  challenge = "reg-challenge",
): ChallengeEntry {
  return { challenge, expiresAt: Date.now() + 60000, ...fields };
}

interface FinishEndpoint {
  name: string;
  path: string;
  requiredMessage: string;
  verificationMessage: string;
  /** A body that succeeds against what `seed` stores. */
  body: () => Record<string, unknown>;
  seed: (store: PasskeyStore) => Promise<void>;
}

const REGISTER_FINISH: FinishEndpoint = {
  name: "register",
  path: "/api/auth/register",
  requiredMessage: "challengeId, username, and credential are required",
  verificationMessage: "Registration verification failed",
  body: () => ({
    challengeId: "c1",
    username: "alice",
    credential: credentialResponse("cred-id"),
  }),
  seed: async (store) => {
    await store.saveChallenge(
      "c1",
      liveChallenge({ pendingUserId: "pending-1", username: "alice" }),
    );
  },
};

const ADD_PASSKEY_FINISH: FinishEndpoint = {
  name: "add-passkey",
  path: "/api/auth/add-passkey",
  requiredMessage: "challengeId and credential are required",
  verificationMessage: "Registration verification failed",
  body: () => ({
    challengeId: "c1",
    credential: credentialResponse("cred-id"),
  }),
  seed: async (store) => {
    await store.saveChallenge(
      "c1",
      liveChallenge({ addPasskeyUserId: "u1" }),
    );
  },
};

const AUTHENTICATE_FINISH: FinishEndpoint = {
  name: "authenticate",
  path: "/api/auth/authenticate",
  requiredMessage: "challengeId and credential are required",
  verificationMessage: "Auth verification failed",
  body: () => ({
    challengeId: "c1",
    credential: credentialResponse("cred-id"),
  }),
  seed: async (store) => {
    await store.saveChallenge("c1", liveChallenge({}, "auth-challenge"));
    await store.createPasskey(storedPasskey());
  },
};

const FINISH_ENDPOINTS = [
  REGISTER_FINISH,
  ADD_PASSKEY_FINISH,
  AUTHENTICATE_FINISH,
];

// --- Begin-phase errors ------------------------------------------------------

const VALIDATOR_REQUESTS = [
  { method: "GET", request: () => get("/api/auth/register?username=alice") },
  {
    method: "POST",
    request: () => post(REGISTER_FINISH.path, REGISTER_FINISH.body()),
  },
];

for (const { method, request } of VALIDATOR_REQUESTS) {
  Deno.test(`${method} /register: throwing validator -> generic 500, reported`, async () => {
    const failure = new Error("validator exploded");
    const { reports, onError } = recorder();
    const store = new MemoryStore();
    await REGISTER_FINISH.seed(store);
    const handler = build({
      store,
      validateUsername: () => {
        throw failure;
      },
      onError,
    });
    await assertInternalError(await handler(request()));
    assertReportedOnce(reports, failure, "/api/auth/register");
  });

  Deno.test(`${method} /register: validator message -> 400, not reported`, async () => {
    const { reports, onError } = recorder();
    const store = new MemoryStore();
    await REGISTER_FINISH.seed(store);
    const handler = build({
      store,
      validateUsername: () => "Too short",
      onError,
    });
    await assertJsonError(await handler(request()), 400, "Too short");
    assertEquals(reports, []);
  });
}

Deno.test("GET /add-passkey: signed-in user without a username -> generic 500", async () => {
  const { reports, onError } = recorder();
  const handler = build({ store: new MemoryStore(), userId: "u1", onError });
  await assertInternalError(await handler(get("/api/auth/add-passkey")));
  assertEquals(reports.length, 1);
  const { error } = must(reports[0]);
  assertInstanceOf(error, Error);
  assertEquals(error.message, "User not found");
});

const ADD_PASSKEY_REQUESTS = [
  { method: "GET", request: () => get("/api/auth/add-passkey") },
  {
    method: "POST",
    request: () => post(ADD_PASSKEY_FINISH.path, ADD_PASSKEY_FINISH.body()),
  },
];

for (const { method, request } of ADD_PASSKEY_REQUESTS) {
  Deno.test(`${method} /add-passkey: throwing session hook -> generic 500, reported`, async () => {
    const failure = new Error("session store down");
    const { reports, onError } = recorder();
    const handler = build({
      store: new MemoryStore(),
      getSessionUserId: () => {
        throw failure;
      },
      onError,
    });
    await assertInternalError(await handler(request()));
    assertReportedOnce(reports, failure, "/api/auth/add-passkey");
  });

  Deno.test(`${method} /add-passkey: HttpError from the session hook passes through`, async () => {
    const { reports, onError } = recorder();
    const handler = build({
      store: new MemoryStore(),
      getSessionUserId: () => {
        throw new HttpError(403);
      },
      onError,
    });
    const response = await handler(request());
    assertEquals(response.status, 403);
    await response.body?.cancel();
    assertEquals(reports, []);
  });

  Deno.test(`${method} /add-passkey: no session -> 401 body, not reported`, async () => {
    const { reports, onError } = recorder();
    const handler = build({
      store: new MemoryStore(),
      getSessionUserId: () => null,
      onError,
    });
    await assertJsonError(await handler(request()), 401, "Unauthorized");
    assertEquals(reports, []);
  });
}

Deno.test("GET /authenticate: empty store is reported with status 404", async () => {
  const { reports, onError } = recorder();
  const handler = build({ store: new MemoryStore(), onError });
  await assertJsonError(
    await handler(get("/api/auth/authenticate")),
    404,
    "No passkeys registered",
  );
  assertCeremonyReport(reports, 404);
});

Deno.test("GET /authenticate: store error text does not select the status", async () => {
  const failure = new Error("No passkeys table");
  const { reports, onError } = recorder();
  const handler = build({
    store: failingStore("hasAnyPasskeys", failure),
    onError,
  });
  await assertInternalError(await handler(get("/api/auth/authenticate")));
  assertReportedOnce(reports, failure, "/api/auth/authenticate");
});

// --- Finish-phase input shape ------------------------------------------------

const NON_OBJECT_CREDENTIALS = [
  { label: "missing", credential: undefined },
  { label: "null", credential: null },
  { label: "a string", credential: "abc" },
  { label: "a number", credential: 5 },
  { label: "an array", credential: [] },
];

for (const endpoint of FINISH_ENDPOINTS) {
  for (const { label, credential } of NON_OBJECT_CREDENTIALS) {
    Deno.test(`POST /${endpoint.name}: credential ${label} -> 400, challenge kept`, async () => {
      const store = new MemoryStore();
      await endpoint.seed(store);
      const handler = build({ store, userId: "u1" });
      await assertJsonError(
        await handler(
          post(endpoint.path, { ...endpoint.body(), credential }),
        ),
        400,
        endpoint.requiredMessage,
      );
      assertEquals(store.challenges.has("c1"), true);
    });
  }
}

const NON_STRING_USERNAMES = [null, 42, ["alice"], {}];

for (const username of NON_STRING_USERNAMES) {
  Deno.test(`POST /register: username ${JSON.stringify(username)} -> 400, challenge kept`, async () => {
    const store = new MemoryStore();
    await REGISTER_FINISH.seed(store);
    const validated: unknown[] = [];
    const handler = build({
      store,
      validateUsername: (value) => {
        validated.push(value);
        return null;
      },
    });
    await assertJsonError(
      await handler(
        post(REGISTER_FINISH.path, { ...REGISTER_FINISH.body(), username }),
      ),
      400,
      REGISTER_FINISH.requiredMessage,
    );
    assertEquals(store.challenges.has("c1"), true);
    assertEquals(validated, []);
  });
}

const BAD_CHALLENGE_IDS: unknown[] = [5, {}, "", { toString: 1 }];

for (const endpoint of FINISH_ENDPOINTS) {
  for (const challengeId of BAD_CHALLENGE_IDS) {
    Deno.test(`POST /${endpoint.name}: challengeId ${JSON.stringify(challengeId)} -> 400, not reported`, async () => {
      const { reports, onError } = recorder();
      const handler = build({
        store: new MemoryStore(),
        userId: "u1",
        onError,
      });
      await assertJsonError(
        await handler(
          post(endpoint.path, { ...endpoint.body(), challengeId }),
        ),
        400,
        endpoint.requiredMessage,
      );
      assertEquals(reports, []);
    });
  }
}

// --- Finish-phase ceremony failures ------------------------------------------

const CREDENTIALS_WITHOUT_STRING_ID = [{}, { id: { $ne: null } }];

for (const credential of CREDENTIALS_WITHOUT_STRING_ID) {
  Deno.test(`POST /authenticate: credential ${JSON.stringify(credential)} -> 401 without a lookup`, async () => {
    const store = new MemoryStore();
    await AUTHENTICATE_FINISH.seed(store);
    const { reports, onError } = recorder();
    const handler = build({ store, onError });
    await assertJsonError(
      await handler(
        post(AUTHENTICATE_FINISH.path, { challengeId: "c1", credential }),
      ),
      401,
      "Missing credential id",
    );
    assertEquals(store.findPasskeyCalls, []);
    assertCeremonyReport(reports, 401);
  });
}

for (const endpoint of FINISH_ENDPOINTS) {
  Deno.test(`POST /${endpoint.name}: unknown challengeId is reported with status 400`, async () => {
    const { reports, onError } = recorder();
    const handler = build({ store: new MemoryStore(), userId: "u1", onError });
    await assertJsonError(
      await handler(
        post(endpoint.path, { ...endpoint.body(), challengeId: "absent" }),
      ),
      400,
      "Invalid challenge",
    );
    assertCeremonyReport(reports, 400);
  });

  Deno.test(`POST /${endpoint.name}: library error -> fixed 401, reported as cause`, async () => {
    const libraryText =
      'Unexpected authentication response origin "https://x", expected "https://example.com"';
    const store = new MemoryStore();
    await endpoint.seed(store);
    const { reports, onError } = recorder();
    const handler = build({ store, userId: "u1", onError });
    serverMock.verifyThrows = libraryText;
    const response = await handler(post(endpoint.path, endpoint.body()));
    assertEquals(response.status, 401);
    assertEquals(
      await response.text(),
      JSON.stringify({ error: endpoint.verificationMessage }),
    );
    const error = assertCeremonyReport(reports, 401);
    assertInstanceOf(error.cause, Error);
    assertEquals(error.cause.message, libraryText);
  });

  Deno.test(`POST /${endpoint.name}: unverified result -> fixed 401 without a cause`, async () => {
    const store = new MemoryStore();
    await endpoint.seed(store);
    const { reports, onError } = recorder();
    const handler = build({ store, userId: "u1", onError });
    serverMock.registrationVerified = false;
    serverMock.authenticationVerified = false;
    await assertJsonError(
      await handler(post(endpoint.path, endpoint.body())),
      401,
      endpoint.verificationMessage,
    );
    assertEquals(assertCeremonyReport(reports, 401).cause, undefined);
  });
}

Deno.test("POST /authenticate: unstored credential id is reported with status 404", async () => {
  const store = new MemoryStore();
  await AUTHENTICATE_FINISH.seed(store);
  const { reports, onError } = recorder();
  const handler = build({ store, onError });
  await assertJsonError(
    await handler(
      post(AUTHENTICATE_FINISH.path, {
        challengeId: "c1",
        credential: credentialResponse("not-stored"),
      }),
    ),
    404,
    "Unknown credential",
  );
  assertCeremonyReport(reports, 404);
});

// --- Finish-phase server faults ----------------------------------------------

interface ServerFault {
  name: string;
  endpoint: FinishEndpoint;
  options: (error: Error) => Partial<BuildOptions>;
}

const SERVER_FAULTS: ServerFault[] = [
  ...FINISH_ENDPOINTS.map((endpoint): ServerFault => ({
    name: "takeChallenge",
    endpoint,
    options: (error) => ({ store: failingStore("takeChallenge", error) }),
  })),
  {
    name: "findPasskey",
    endpoint: AUTHENTICATE_FINISH,
    options: (error) => ({ store: failingStore("findPasskey", error) }),
  },
  {
    name: "setCounter",
    endpoint: AUTHENTICATE_FINISH,
    options: (error) => ({ store: failingStore("setCounter", error) }),
  },
  {
    name: "createPasskey",
    endpoint: ADD_PASSKEY_FINISH,
    options: (error) => ({ store: failingStore("createPasskey", error) }),
  },
  {
    name: "onRegistered",
    endpoint: REGISTER_FINISH,
    options: (error) => ({ onRegistered: () => Promise.reject(error) }),
  },
  {
    name: "onAuthenticated",
    endpoint: AUTHENTICATE_FINISH,
    options: (error) => ({
      onAuthenticated: () => {
        throw error;
      },
    }),
  },
];

const FAULT_TEXT =
  "Invalid challenge Unknown credential No passkeys MARKER-9f3";

for (const { name, endpoint, options } of SERVER_FAULTS) {
  Deno.test(`POST /${endpoint.name}: ${name} failure -> generic 500, reported`, async () => {
    const failure = new Error(FAULT_TEXT);
    const { reports, onError } = recorder();
    const overrides = options(failure);
    const store = overrides.store ?? new MemoryStore();
    await endpoint.seed(store);
    const handler = build({ ...overrides, store, userId: "u1", onError });
    await assertInternalError(
      await handler(post(endpoint.path, endpoint.body())),
    );
    assertReportedOnce(reports, failure, endpoint.path);
  });
}

for (const endpoint of FINISH_ENDPOINTS) {
  Deno.test(`POST /${endpoint.name}: throwing expectedOrigin -> generic 500, challenge kept`, async () => {
    const failure = new Error(FAULT_TEXT);
    const { reports, onError } = recorder();
    const store = new MemoryStore();
    await endpoint.seed(store);
    const handler = build({
      store,
      userId: "u1",
      expectedOrigin: () => {
        throw failure;
      },
      onError,
    });
    await assertInternalError(
      await handler(post(endpoint.path, endpoint.body())),
    );
    assertReportedOnce(reports, failure, endpoint.path);
    assertEquals(store.challenges.has("c1"), true);
  });
}

Deno.test("a thrown non-Error value is reported as it is", async () => {
  const thrown = { reason: "not an Error instance" };
  const { reports, onError } = recorder();
  const store = new MemoryStore();
  await AUTHENTICATE_FINISH.seed(store);
  const handler = build({
    store,
    onAuthenticated: () => Promise.reject(thrown),
    onError,
  });
  await assertInternalError(
    await handler(
      post(AUTHENTICATE_FINISH.path, AUTHENTICATE_FINISH.body()),
    ),
  );
  assertReportedOnce(reports, thrown, AUTHENTICATE_FINISH.path);
});

const HTTP_ERROR_HOOKS = [
  {
    hook: "onRegistered",
    endpoint: REGISTER_FINISH,
    options: {
      onRegistered: () => {
        throw new HttpError(409);
      },
    },
  },
  {
    hook: "onAuthenticated",
    endpoint: AUTHENTICATE_FINISH,
    options: {
      onAuthenticated: () => Promise.reject(new HttpError(409)),
    },
  },
];

for (const { hook, endpoint, options } of HTTP_ERROR_HOOKS) {
  Deno.test(`POST /${endpoint.name}: HttpError from ${hook} passes through`, async () => {
    const { reports, onError } = recorder();
    const store = new MemoryStore();
    await endpoint.seed(store);
    const handler = build({ ...options, store, onError });
    const response = await handler(post(endpoint.path, endpoint.body()));
    assertEquals(response.status, 409);
    await response.body?.cancel();
    assertEquals(reports, []);
  });
}

Deno.test("POST /authenticate: undecodable stored public key -> generic 500", async () => {
  const store = new MemoryStore();
  await AUTHENTICATE_FINISH.seed(store);
  store.createPasskey(storedPasskey("!!!"));
  const { reports, onError } = recorder();
  const handler = build({ store, onError });
  await assertInternalError(
    await handler(
      post(AUTHENTICATE_FINISH.path, AUTHENTICATE_FINISH.body()),
    ),
  );
  assertEquals(reports.length, 1);
  assertEquals(must(reports[0]).error instanceof CeremonyError, false);
});

// --- Reporter isolation ------------------------------------------------------

const MISBEHAVING_REPORTERS = [
  {
    label: "throws",
    report: (): void => {
      throw new Error("reporter threw");
    },
  },
  {
    label: "rejects",
    report: (): Promise<void> => Promise.reject(new Error("reporter rejected")),
  },
  {
    label: "never settles",
    report: (): Promise<void> => new Promise<void>(() => {}),
  },
];

for (const { label, report } of MISBEHAVING_REPORTERS) {
  Deno.test(`an onError that ${label} does not change the response`, async () => {
    let calls = 0;
    const handler = build({
      store: failingStore("saveChallenge"),
      onError: () => {
        calls++;
        return report();
      },
    });
    await assertInternalError(
      await handler(get("/api/auth/register?username=alice")),
    );
    // Give a stray rejection the chance to surface inside this test.
    await new Promise((resolve) => setTimeout(resolve, 0));
    assertEquals(calls, 1);
  });
}

// --- Default reporter --------------------------------------------------------

function stubConsole() {
  const error = stub(console, "error");
  const warn = stub(console, "warn");
  return {
    errors: () => error.calls.map((call) => call.args),
    warnings: () => warn.calls.map((call) => call.args),
    [Symbol.dispose]() {
      error.restore();
      warn.restore();
    },
  };
}

Deno.test("default reporter: a store failure is one console.error", async () => {
  const failure = new Error("store down");
  const handler = build({ store: failingStore("saveChallenge", failure) });
  using logs = stubConsole();
  await assertInternalError(
    await handler(get("/api/auth/register?username=alice")),
  );
  assertEquals(logs.errors().length, 1);
  assertEquals(must(logs.errors()[0]).length, 1);
  assertStrictEquals(must(logs.errors()[0])[0], failure);
  assertEquals(logs.warnings(), []);
});

for (const endpoint of FINISH_ENDPOINTS) {
  Deno.test(`default reporter: library failure on /${endpoint.name} is one console.warn`, async () => {
    const store = new MemoryStore();
    await endpoint.seed(store);
    const handler = build({ store, userId: "u1" });
    serverMock.verifyThrows = "Unexpected RP ID hash";
    using logs = stubConsole();
    await assertJsonError(
      await handler(post(endpoint.path, endpoint.body())),
      401,
      endpoint.verificationMessage,
    );
    assertEquals(logs.warnings(), [[
      `fresh-passkeys: 401 ${endpoint.verificationMessage}: Unexpected RP ID hash`,
    ]]);
    assertEquals(logs.errors(), []);
  });

  Deno.test(`default reporter: unverified result on /${endpoint.name} logs nothing`, async () => {
    const store = new MemoryStore();
    await endpoint.seed(store);
    const handler = build({ store, userId: "u1" });
    serverMock.registrationVerified = false;
    serverMock.authenticationVerified = false;
    using logs = stubConsole();
    await assertJsonError(
      await handler(post(endpoint.path, endpoint.body())),
      401,
      endpoint.verificationMessage,
    );
    assertEquals(logs.warnings(), []);
    assertEquals(logs.errors(), []);
  });
}

const SILENT_FAILURES = [
  {
    name: "unknown challenge",
    status: 400,
    request: () =>
      post(AUTHENTICATE_FINISH.path, {
        challengeId: "absent",
        credential: credentialResponse("cred-id"),
      }),
  },
  {
    name: "missing credential id",
    status: 401,
    request: () =>
      post(AUTHENTICATE_FINISH.path, { challengeId: "c1", credential: {} }),
  },
  {
    name: "unknown credential",
    status: 404,
    request: () =>
      post(AUTHENTICATE_FINISH.path, {
        challengeId: "c1",
        credential: credentialResponse("not-stored"),
      }),
  },
];

for (const { name, status, request } of SILENT_FAILURES) {
  Deno.test(`default reporter: ${name} logs nothing`, async () => {
    const store = new MemoryStore();
    await store.saveChallenge("c1", liveChallenge({}, "auth-challenge"));
    const handler = build({ store });
    using logs = stubConsole();
    const response = await handler(request());
    assertEquals(response.status, status);
    await response.body?.cancel();
    assertEquals(logs.warnings(), []);
    assertEquals(logs.errors(), []);
  });
}

Deno.test("default reporter: no registered passkeys logs nothing", async () => {
  const handler = build({ store: new MemoryStore() });
  using logs = stubConsole();
  const response = await handler(get("/api/auth/authenticate"));
  assertEquals(response.status, 404);
  await response.body?.cancel();
  assertEquals(logs.warnings(), []);
  assertEquals(logs.errors(), []);
});

Deno.test("default reporter: a foreign add-passkey challenge is one console.warn", async () => {
  const store = new MemoryStore();
  store.saveChallenge("c1", liveChallenge({ addPasskeyUserId: "someone" }));
  const handler = build({ store, userId: "u1" });
  using logs = stubConsole();
  await assertJsonError(
    await handler(
      post(ADD_PASSKEY_FINISH.path, ADD_PASSKEY_FINISH.body()),
    ),
    401,
    "Challenge does not belong to the signed-in user",
  );
  assertEquals(logs.warnings(), [[
    "fresh-passkeys: 401 Challenge does not belong to the signed-in user",
  ]]);
  assertEquals(logs.errors(), []);
});

/** Run a registration finish whose library error carries `libraryText`. */
async function warningFor(libraryText: string): Promise<string> {
  const store = new MemoryStore();
  await REGISTER_FINISH.seed(store);
  const handler = build({ store });
  serverMock.verifyThrows = libraryText;
  using logs = stubConsole();
  const response = await handler(
    post(REGISTER_FINISH.path, REGISTER_FINISH.body()),
  );
  assertEquals(response.status, 401);
  await response.body?.cancel();
  assertEquals(logs.warnings().length, 1);
  assertEquals(must(logs.warnings()[0]).length, 1);
  const warning = must(logs.warnings()[0])[0];
  assertEquals(typeof warning, "string");
  return warning as string;
}

const WARNING_PREFIX = "fresh-passkeys: 401 Registration verification failed: ";

Deno.test("default reporter: client-chosen text stays on one bounded line", async () => {
  const warning = await warningFor(
    "line one\nline two\u2028\u001b[31mred" + "x".repeat(1000),
  );
  assertEquals(warning.includes("\n"), false);
  assertEquals(warning.includes("\u2028"), false);
  assertEquals(warning.includes("\u001b"), false);
  assertEquals(
    warning.startsWith(`${WARNING_PREFIX}line one line two [31mred`),
    true,
    warning,
  );
  assertEquals(warning.length <= 360, true, `length ${warning.length}`);
});

Deno.test("default reporter: each run of control characters becomes one space", async () => {
  assertEquals(
    await warningFor("a\r\n\tb\u2029c\u0085d\u007fe"),
    `${WARNING_PREFIX}a b c d e`,
  );
});

Deno.test("default reporter: the cause message is cut to 300 characters", async () => {
  assertEquals(
    await warningFor("x".repeat(1000)),
    WARNING_PREFIX + "x".repeat(300),
  );
});

// --- Credential ID checks ----------------------------------------------------

const REGISTRATION_ENDPOINTS = [REGISTER_FINISH, ADD_PASSKEY_FINISH];

const TAKEN_BODY = { error: "Credential already registered" };

/** A row unlike anything the mocked registration would write. */
function existingPasskey(userId: string): StoredPasskey {
  return {
    userId,
    credentialId: "cred-id",
    publicKey: "b3JpZ2luYWw",
    counter: 3,
    transports: null,
  };
}

/** Seed `endpoint`'s challenge for user `u1` and record what reaches the host. */
async function prepareRegistration(
  endpoint: FinishEndpoint,
  store: PasskeyStore,
) {
  await endpoint.seed(store);
  const registered: VerifiedRegistration[] = [];
  const { reports, onError } = recorder();
  const handler = build({
    store,
    userId: "u1",
    onError,
    onRegistered: (verified) => {
      registered.push(verified);
      return Promise.resolve(Response.json({}, { status: 201 }));
    },
  });
  const send = (clientId = "cred-id"): Promise<Response> =>
    handler(
      post(endpoint.path, {
        ...endpoint.body(),
        credential: credentialResponse(clientId),
      }),
    );
  return { registered, reports, send };
}

const TAKEN_IDS = [
  { endpoint: REGISTER_FINISH, owner: "victim", whose: "another user's" },
  { endpoint: ADD_PASSKEY_FINISH, owner: "victim", whose: "another user's" },
  { endpoint: ADD_PASSKEY_FINISH, owner: "u1", whose: "the signed-in user's" },
];

for (const { endpoint, owner, whose } of TAKEN_IDS) {
  Deno.test(`POST /${endpoint.name}: ${whose} credential ID -> 409, row unchanged`, async () => {
    const store = new MemoryStore();
    store.passkeys.set("cred-id", existingPasskey(owner));
    const { registered, reports, send } = await prepareRegistration(
      endpoint,
      store,
    );

    await assertJsonError(await send(), 409, TAKEN_BODY.error);

    assertCeremonyReport(reports, 409);
    assertEquals(registered, []);
    assertEquals(store.createPasskeyCalls, []);
    assertEquals(store.passkeys.get("cred-id"), existingPasskey(owner));
    assertEquals(store.challenges.has("c1"), false);
  });
}

Deno.test("POST /authenticate: the owner still signs in after a refused takeover", async () => {
  const store = new MemoryStore();
  store.passkeys.set("cred-id", existingPasskey("victim"));
  store.saveChallenge(
    "c1",
    liveChallenge({ addPasskeyUserId: "attacker" }),
  );
  const signedIn: string[] = [];
  const handler = build({
    store,
    userId: "attacker",
    onAuthenticated: (userId) => {
      signedIn.push(userId);
      return Promise.resolve(Response.json({}));
    },
  });
  await assertJsonError(
    await handler(
      post(ADD_PASSKEY_FINISH.path, ADD_PASSKEY_FINISH.body()),
    ),
    409,
    TAKEN_BODY.error,
  );

  const begin = await (await handler(get("/api/auth/authenticate"))).json();
  const response = await handler(
    post(AUTHENTICATE_FINISH.path, {
      challengeId: begin.challengeId,
      credential: credentialResponse("cred-id"),
    }),
  );

  assertEquals(response.status, 200);
  await response.body?.cancel();
  assertEquals(signedIn, ["victim"]);
});

for (const endpoint of REGISTRATION_ENDPOINTS) {
  Deno.test(`POST /${endpoint.name}: 1024-byte credential ID -> 401 without a lookup`, async () => {
    const store = new MemoryStore();
    const { registered, reports, send } = await prepareRegistration(
      endpoint,
      store,
    );
    const credentialId = encodeBase64Url(new Uint8Array(1024).fill(7));
    serverMock.registrationCredential.id = credentialId;

    await assertJsonError(
      await send(credentialId),
      401,
      "Credential ID too long",
    );

    assertCeremonyReport(reports, 401);
    assertEquals(store.findPasskeyCalls, []);
    assertEquals(store.createPasskeyCalls, []);
    assertEquals(registered, []);
    assertEquals(store.challenges.has("c1"), false);
  });

  Deno.test(`POST /${endpoint.name}: 1023-byte credential ID -> 201`, async () => {
    const store = new MemoryStore();
    const { send } = await prepareRegistration(endpoint, store);
    const credentialId = encodeBase64Url(new Uint8Array(1023).fill(7));
    serverMock.registrationCredential.id = credentialId;

    const response = await send(credentialId);

    assertEquals(response.status, 201);
    await response.body?.cancel();
  });

  Deno.test(`POST /${endpoint.name}: lookup failure -> generic 500, nothing stored`, async () => {
    const failure = new Error(FAULT_TEXT);
    const store = failingStore("findPasskey", failure);
    const { registered, reports, send } = await prepareRegistration(
      endpoint,
      store,
    );

    await assertInternalError(await send());

    assertReportedOnce(reports, failure, endpoint.path);
    assertEquals(registered, []);
    assertEquals(store.createPasskeyCalls, []);
  });

  for (const owner of [null, "victim"]) {
    const state = owner === null ? "unused" : "taken";
    Deno.test(`POST /${endpoint.name}: client ID mismatch, verified ID ${state} -> 401`, async () => {
      const store = new MemoryStore();
      if (owner !== null) {
        store.passkeys.set("cred-id", existingPasskey(owner));
      }
      const { registered, reports, send } = await prepareRegistration(
        endpoint,
        store,
      );

      await assertJsonError(
        await send("other-id"),
        401,
        "Registration verification failed",
      );

      const error = assertCeremonyReport(reports, 401);
      assertInstanceOf(error.cause, Error);
      assertEquals(
        error.cause.message,
        "Credential ID does not match the authenticator data",
      );
      assertEquals(registered, []);
      assertEquals(store.findPasskeyCalls, []);
      assertEquals(store.createPasskeyCalls, []);
      assertEquals(
        [...store.passkeys.values()],
        owner === null ? [] : [existingPasskey(owner)],
      );
      assertEquals(store.challenges.has("c1"), false);
    });
  }
}

// --- Add-passkey write race --------------------------------------------------

Deno.test("POST /add-passkey: lost write race -> 409 without the store's text", async () => {
  const failure = new Error("duplicate key value MARKER-9f3");
  const store = new RacingStore(failure, () => existingPasskey("victim"));
  const { reports, send } = await prepareRegistration(
    ADD_PASSKEY_FINISH,
    store,
  );

  const response = await send();

  assertEquals(response.status, 409);
  assertEquals(await response.text(), JSON.stringify(TAKEN_BODY));
  assertStrictEquals(assertCeremonyReport(reports, 409).cause, failure);
});

const UNCONFIRMED_RACES = [
  { name: "no row is found afterwards", laterLookup: () => null },
  {
    name: "the second lookup fails too",
    laterLookup: (): never => {
      throw new Error("lookup down");
    },
  },
];

for (const { name, laterLookup } of UNCONFIRMED_RACES) {
  Deno.test(`POST /add-passkey: write error and ${name} -> generic 500`, async () => {
    const failure = new Error("duplicate key value MARKER-9f3");
    const store = new RacingStore(failure, laterLookup);
    const { reports, send } = await prepareRegistration(
      ADD_PASSKEY_FINISH,
      store,
    );

    await assertInternalError(await send());

    assertReportedOnce(reports, failure, ADD_PASSKEY_FINISH.path);
  });
}

// --- Origin resolution -------------------------------------------------------

const RP_ORIGIN = "https://example.com";
const OTHER_ORIGIN = "https://other.example.com";

/** Every header and URL part a caller controls names another origin. */
const OTHER_ORIGIN_URL = "http://other.example.com";
const OTHER_ORIGIN_HEADERS = {
  origin: OTHER_ORIGIN,
  host: "other.example.com",
};

const ORIGIN_FINISHES = [
  {
    endpoint: REGISTER_FINISH,
    successStatus: 201,
    libraryArgs: () => serverMock.lastVerifyRegistrationArgs,
  },
  {
    endpoint: ADD_PASSKEY_FINISH,
    successStatus: 201,
    libraryArgs: () => serverMock.lastVerifyRegistrationArgs,
  },
  {
    endpoint: AUTHENTICATE_FINISH,
    successStatus: 200,
    libraryArgs: () => serverMock.lastVerifyAuthenticationArgs,
  },
];

/** A finish request whose URL is under `urlOrigin`. */
function finishFrom(
  endpoint: FinishEndpoint,
  urlOrigin: string,
  headers: Record<string, string> = {},
): Request {
  return new Request(`${urlOrigin}${endpoint.path}`, {
    method: "POST",
    headers: { "Content-Type": "application/json", ...headers },
    body: JSON.stringify(endpoint.body()),
  });
}

async function assertStatus(response: Response, status: number): Promise<void> {
  assertEquals(response.status, status);
  await response.body?.cancel();
}

for (const { endpoint, successStatus, libraryArgs } of ORIGIN_FINISHES) {
  Deno.test(`POST /${endpoint.name}: default origin is https://<rpId>, whatever the request says`, async () => {
    const store = new MemoryStore();
    await endpoint.seed(store);
    const handler = build({ store, userId: "u1" });

    const response = await handler(
      finishFrom(endpoint, OTHER_ORIGIN_URL, OTHER_ORIGIN_HEADERS),
    );

    await assertStatus(response, successStatus);
    assertStrictEquals(must(libraryArgs()).expectedOrigin, RP_ORIGIN);
  });

  Deno.test(`POST /${endpoint.name}: response from the request's own foreign origin -> 401, nothing changed`, async () => {
    const store = new MemoryStore();
    await endpoint.seed(store);
    const rows = structuredClone([...store.passkeys.values()]);
    const seedWrites = store.createPasskeyCalls.length;
    const hookCalls: string[] = [];
    const handler = build({
      store,
      userId: "u1",
      onRegistered: () => {
        hookCalls.push("onRegistered");
        return Promise.resolve(Response.json({}, { status: 201 }));
      },
      onAuthenticated: () => {
        hookCalls.push("onAuthenticated");
        return Promise.resolve(Response.json({}));
      },
    });
    serverMock.responseOrigin = OTHER_ORIGIN;

    await assertJsonError(
      await handler(
        finishFrom(endpoint, OTHER_ORIGIN_URL, OTHER_ORIGIN_HEADERS),
      ),
      401,
      endpoint.verificationMessage,
    );

    assertEquals(hookCalls, []);
    assertEquals(store.createPasskeyCalls.length, seedWrites);
    assertEquals(store.setCounterCalls, []);
    assertEquals([...store.passkeys.values()], rows);
  });

  Deno.test(`POST /${endpoint.name}: an origin list allows a listed subdomain`, async () => {
    const store = new MemoryStore();
    await endpoint.seed(store);
    const handler = build({
      store,
      userId: "u1",
      expectedOrigin: [RP_ORIGIN, OTHER_ORIGIN],
    });
    serverMock.responseOrigin = OTHER_ORIGIN;

    const response = await handler(finishFrom(endpoint, URL_BASE));

    await assertStatus(response, successStatus);
    assertEquals(must(libraryArgs()).expectedOrigin, [RP_ORIGIN, OTHER_ORIGIN]);
  });

  Deno.test(`POST /${endpoint.name}: a configured origin string is forwarded as is`, async () => {
    const store = new MemoryStore();
    await endpoint.seed(store);
    const handler = build({
      store,
      userId: "u1",
      expectedOrigin: "https://app.example.com",
    });
    serverMock.responseOrigin = "https://app.example.com";

    const response = await handler(
      finishFrom(endpoint, OTHER_ORIGIN_URL, OTHER_ORIGIN_HEADERS),
    );

    await assertStatus(response, successStatus);
    assertStrictEquals(
      must(libraryArgs()).expectedOrigin,
      "https://app.example.com",
    );
  });

  Deno.test(`POST /${endpoint.name}: an origin function gets the finish request and its list is forwarded`, async () => {
    const store = new MemoryStore();
    await endpoint.seed(store);
    const requests: Request[] = [];
    const handler = build({
      store,
      userId: "u1",
      expectedOrigin: (request) => {
        requests.push(request);
        return ["https://a.example", "https://b.example"];
      },
    });
    serverMock.responseOrigin = "https://b.example";

    const response = await handler(finishFrom(endpoint, URL_BASE));

    await assertStatus(response, successStatus);
    assertEquals(must(libraryArgs()).expectedOrigin, [
      "https://a.example",
      "https://b.example",
    ]);
    assertEquals(requests.length, 1);
    assertEquals(must(requests[0]).method, "POST");
    assertEquals(must(requests[0]).url, `${URL_BASE}${endpoint.path}`);
  });
}

Deno.test("an origin function is evaluated again for every finish request", async () => {
  const store = new MemoryStore();
  const handler = build({
    store,
    expectedOrigin: (request) => must(request.headers.get("x-tenant-origin")),
  });

  for (const origin of ["https://a.example", "https://b.example"]) {
    await REGISTER_FINISH.seed(store);
    store.passkeys.clear();
    serverMock.responseOrigin = origin;

    const response = await handler(
      finishFrom(REGISTER_FINISH, URL_BASE, { "x-tenant-origin": origin }),
    );

    await assertStatus(response, 201);
    assertEquals(
      must(serverMock.lastVerifyRegistrationArgs).expectedOrigin,
      origin,
    );
  }
});

const DEFAULT_ORIGINS = [
  {
    label: "localhost follows the Origin header",
    rpId: "localhost",
    urlOrigin: "http://localhost",
    header: "http://localhost:5173",
    expected: "http://localhost:5173",
  },
  {
    label: "localhost without an Origin header follows the request URL",
    rpId: "localhost",
    urlOrigin: "http://localhost",
    header: undefined,
    expected: "http://localhost",
  },
  {
    label: "app.localhost follows the Origin header",
    rpId: "app.localhost",
    urlOrigin: "http://app.localhost",
    header: "http://app.localhost:5173",
    expected: "http://app.localhost:5173",
  },
  {
    label: "app.localhost without an Origin header follows the request URL",
    rpId: "app.localhost",
    urlOrigin: "http://app.localhost",
    header: undefined,
    expected: "http://app.localhost",
  },
  {
    label: "notlocalhost ignores the Origin header",
    rpId: "notlocalhost",
    urlOrigin: "http://notlocalhost",
    header: "http://notlocalhost:5173",
    expected: "https://notlocalhost",
  },
  {
    label: "notlocalhost ignores the request URL",
    rpId: "notlocalhost",
    urlOrigin: "http://localhost",
    header: undefined,
    expected: "https://notlocalhost",
  },
];

for (const { endpoint, successStatus, libraryArgs } of ORIGIN_FINISHES) {
  for (const { label, rpId, urlOrigin, header, expected } of DEFAULT_ORIGINS) {
    Deno.test(`POST /${endpoint.name}: rpId ${label}`, async () => {
      const store = new MemoryStore();
      await endpoint.seed(store);
      const handler = build({ store, userId: "u1", rpId });
      serverMock.responseOrigin = expected;
      const headers: Record<string, string> = header === undefined
        ? {}
        : { origin: header };

      const response = await handler(finishFrom(endpoint, urlOrigin, headers));

      await assertStatus(response, successStatus);
      assertStrictEquals(must(libraryArgs()).expectedOrigin, expected);
    });
  }
}

// --- Startup configuration checks --------------------------------------------

/** Mount the plugin on a fresh app, as a host does at startup. */
function mount(
  overrides: Partial<Pick<PasskeyConfig<State>, "rpId" | "expectedOrigin">>,
): void {
  passkeyAuth(new App<State>(), {
    rpId: "example.com",
    rpName: "Example",
    store: new MemoryStore(),
    getSessionUserId: (state) => state.userId,
    onRegistered: () => Promise.resolve(new Response(null, { status: 201 })),
    onAuthenticated: () => Promise.resolve(new Response()),
    ...overrides,
  });
}

const REFUSED_ORIGINS: Array<string | string[]> = [
  "",
  [],
  "https://example.com/",
  "https://example.com/login",
  "example.com",
  "https://EXAMPLE.com",
  "https://example.com:443",
  "example.com:8443",
  "https://*.example.com",
  ["https://example.com", "https://*.example.com"],
  "localhost:8000",
  "null",
  ["https://example.com", ""],
];

for (const expectedOrigin of REFUSED_ORIGINS) {
  Deno.test(`passkeyAuth refuses expectedOrigin ${JSON.stringify(expectedOrigin)}`, () => {
    assertThrows(
      () => mount({ expectedOrigin }),
      TypeError,
      "expectedOrigin",
    );
  });
}

const REFUSED_RP_IDS = [
  "",
  "https://example.com",
  "example.com:8443",
  "*.example.com",
  "example.com:443",
  "Example.com",
  "example.com.",
  "example.com/path",
];

for (const rpId of REFUSED_RP_IDS) {
  Deno.test(`passkeyAuth refuses rpId ${JSON.stringify(rpId)}`, () => {
    assertThrows(() => mount({ rpId }), TypeError, "rpId");
  });
}

const ACCEPTED_ORIGINS: Array<string | string[]> = [
  "https://example.com",
  "https://example.com:8443",
  "http://localhost:8000",
  ["https://example.com", "https://app.example.com"],
  ["https://example.com", "android:apk-key-hash:abc"],
  "https://unrelated.example",
];

for (const expectedOrigin of ACCEPTED_ORIGINS) {
  Deno.test(`passkeyAuth accepts expectedOrigin ${JSON.stringify(expectedOrigin)}`, () => {
    mount({ expectedOrigin });
  });
}

Deno.test("passkeyAuth does not call an origin function at startup", () => {
  mount({
    expectedOrigin: () => {
      throw new Error("called at startup");
    },
  });
});

const ACCEPTED_RP_IDS = [
  "example.com",
  "localhost",
  "app.localhost",
  "xn--mnchen-3ya.de",
];

for (const rpId of ACCEPTED_RP_IDS) {
  Deno.test(`passkeyAuth accepts rpId ${rpId}`, () => {
    mount({ rpId });
  });
}
