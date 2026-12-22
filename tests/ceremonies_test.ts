import {
  assertEquals,
  assertInstanceOf,
  assertRejects,
  assertStrictEquals,
  assertStringIncludes,
} from "@std/assert";
import { decodeBase64Url, encodeBase64Url } from "@std/encoding/base64url";

import {
  beginAddPasskey,
  beginAuthentication,
  beginRegistration,
  type CeremonyOptions,
  finishAuthentication,
  verifyAddPasskey,
  verifyRegistration,
} from "../src/server/ceremonies.ts";
import { CeremonyError } from "../src/server/errors.ts";
import type { StoredPasskey } from "../src/server/types.ts";
import {
  failingStore,
  MemoryStore,
  RacingStore,
} from "./support/memory_store.ts";
import { must } from "./support/must.ts";
import { credentialResponse } from "./support/fixtures.ts";
import { resetServerMock, serverMock } from "./mocks/simplewebauthn_server.ts";

function setup(): { store: MemoryStore; options: CeremonyOptions } {
  resetServerMock();
  const store = new MemoryStore();
  return {
    store,
    options: { rpId: "example.com", rpName: "Example", store },
  };
}

// Pull the single saved challenge entry (begin always stores exactly one).
function onlyChallenge(store: MemoryStore) {
  const entries = [...store.challenges.entries()];
  assertEquals(entries.length, 1);
  return must(entries[0]);
}

Deno.test("beginRegistration trims username and persists a tagged challenge", async () => {
  const { store, options } = setup();
  const before = Date.now();

  const { challengeId, options: opts } = await beginRegistration(
    options,
    "  alice  ",
  );

  assertEquals(typeof challengeId, "string");
  const options_ = opts as {
    challenge: string;
    rp: { id: string };
    excludeCredentials: unknown[];
  };
  assertEquals(options_.challenge, "reg-challenge");
  // Begin returns the full options the browser needs, not just the challenge.
  assertEquals(options_.rp.id, "example.com");
  assertEquals(options_.excludeCredentials, []);

  const [id, entry] = onlyChallenge(store);
  assertEquals(id, challengeId);
  assertEquals(entry.challenge, "reg-challenge");
  assertEquals(entry.username, "alice");
  assertEquals(typeof entry.pendingUserId, "string");
  assertEquals(entry.addPasskeyUserId, undefined);
  // Expiry is ~5 minutes out.
  const ttl = entry.expiresAt - before;
  assertEquals(ttl >= 5 * 60 * 1000 && ttl <= 5 * 60 * 1000 + 5000, true);

  const args = must(serverMock.lastGenerateRegistrationArgs);
  assertEquals(args.rpName, "Example");
  assertEquals(args.rpID, "example.com");
  assertEquals(args.userName, "alice");
  assertEquals(args.userDisplayName, "alice");
  assertEquals(args.excludeCredentials, []);
  // Fixed, non-configurable policy: no attestation, resident key required
  // (enables passwordless login), user verification preferred.
  assertEquals(args.attestationType, "none");
  assertEquals(args.authenticatorSelection, {
    residentKey: "required",
    userVerification: "preferred",
  });
});

Deno.test("verifyRegistration returns the verified credential on success", async () => {
  const { store, options } = setup();
  store.saveChallenge("c1", {
    challenge: "reg-challenge",
    expiresAt: Date.now() + 1000,
    pendingUserId: "pending-1",
    username: "alice",
  });

  const result = await verifyRegistration(
    options,
    "c1",
    credentialResponse("cred-id"),
    "https://example.com",
  );

  assertEquals(result, {
    pendingUserId: "pending-1",
    username: "alice",
    credentialId: "cred-id", // string id passes through toBase64Url
    publicKey: encodeBase64Url(new Uint8Array([1, 2, 3, 4])),
    counter: 0,
    transports: JSON.stringify(["internal", "hybrid"]),
  });

  const args = must(serverMock.lastVerifyRegistrationArgs);
  assertEquals(args.expectedChallenge, "reg-challenge");
  assertEquals(args.expectedOrigin, "https://example.com");
  assertEquals(args.expectedRPID, "example.com");
});

Deno.test("verifyRegistration encodes absent transports as null", async () => {
  const { store, options } = setup();
  serverMock.registrationCredential.transports = undefined;
  store.saveChallenge("c1", {
    challenge: "reg-challenge",
    expiresAt: Date.now() + 1000,
    pendingUserId: "pending-1",
    username: "alice",
  });

  const result = await verifyRegistration(
    options,
    "c1",
    credentialResponse("cred-id"),
    "https://example.com",
  );
  assertEquals(result.transports, null);
});

Deno.test("verifyRegistration rejects a missing or untagged challenge", async () => {
  const { store, options } = setup();
  // Missing entirely.
  await assertRejects(
    () => verifyRegistration(options, "absent", {}, "https://example.com"),
    Error,
    "Invalid challenge",
  );
  // Present but missing pendingUserId.
  store.saveChallenge("no-user", {
    challenge: "reg-challenge",
    expiresAt: Date.now() + 1000,
    username: "alice",
  });
  await assertRejects(
    () => verifyRegistration(options, "no-user", {}, "https://example.com"),
    Error,
    "Invalid challenge",
  );
  // Present but missing username.
  store.saveChallenge("no-name", {
    challenge: "reg-challenge",
    expiresAt: Date.now() + 1000,
    pendingUserId: "pending-1",
  });
  await assertRejects(
    () => verifyRegistration(options, "no-name", {}, "https://example.com"),
    Error,
    "Invalid challenge",
  );
});

Deno.test("verifyRegistration rejects when verification fails", async () => {
  const { store, options } = setup();
  const seed = () =>
    store.saveChallenge("c1", {
      challenge: "reg-challenge",
      expiresAt: Date.now() + 1000,
      pendingUserId: "pending-1",
      username: "alice",
    });

  serverMock.registrationVerified = false;
  seed();
  await assertRejects(
    () =>
      verifyRegistration(
        options,
        "c1",
        credentialResponse("c"),
        "https://example.com",
      ),
    Error,
    "Registration verification failed",
  );

  // verified: true but no registrationInfo.
  serverMock.registrationVerified = true;
  serverMock.registrationInfoPresent = false;
  seed();
  await assertRejects(
    () =>
      verifyRegistration(
        options,
        "c1",
        credentialResponse("c"),
        "https://example.com",
      ),
    Error,
    "Registration verification failed",
  );
});

Deno.test("verifyRegistration rejects a credential with no id (like the real lib)", async () => {
  const { store, options } = setup();
  store.saveChallenge("c1", {
    challenge: "reg-challenge",
    expiresAt: Date.now() + 1000,
    pendingUserId: "pending-1",
    username: "alice",
  });
  const error = await assertRejects(
    () => verifyRegistration(options, "c1", {}, "https://example.com"),
    CeremonyError,
    "Registration verification failed",
  );
  assertEquals(error.status, 401);
  assertInstanceOf(error.cause, Error);
  assertEquals(error.cause.message, "Missing credential ID");
});

Deno.test("verifyRegistration rejects an expired challenge", async () => {
  const { store, options } = setup();
  // Expiry enforcement lives in the store's takeChallenge (storage-port
  // contract), so an expired entry is returned as absent and the ceremony
  // fails as an invalid challenge.
  store.saveChallenge("stale", {
    challenge: "reg-challenge",
    expiresAt: Date.now() - 1000,
    pendingUserId: "pending-1",
    username: "alice",
  });
  await assertRejects(
    () =>
      verifyRegistration(
        options,
        "stale",
        credentialResponse("c"),
        "https://example.com",
      ),
    Error,
    "Invalid challenge",
  );
});

Deno.test("beginAddPasskey rejects when the user has no username", async () => {
  const { options } = setup();
  await assertRejects(
    () => beginAddPasskey(options, "ghost"),
    Error,
    "User not found",
  );
});

Deno.test("beginAddPasskey excludes existing credentials and tags the challenge", async () => {
  const { store, options } = setup();
  store.usernames.set("u1", "alice");
  store.createPasskey({
    userId: "u1",
    credentialId: "has-transports",
    publicKey: "pk1",
    counter: 0,
    transports: JSON.stringify(["usb"]),
  });
  store.createPasskey({
    userId: "u1",
    credentialId: "no-transports",
    publicKey: "pk2",
    counter: 0,
    transports: null,
  });

  const { challengeId, options: opts } = await beginAddPasskey(options, "u1");

  const args = must(serverMock.lastGenerateRegistrationArgs);
  // The username read back from storage populates account + display names, and
  // the real (not provisional) user id is the WebAuthn user handle.
  assertEquals(args.userName, "alice");
  assertEquals(args.userDisplayName, "alice");
  assertEquals(args.userID, new TextEncoder().encode("u1"));

  const exclude = args
    .excludeCredentials as Array<{ id: string; transports?: string[] }>;
  assertEquals(exclude.length, 2);
  const byId = Object.fromEntries(exclude.map((e) => [e.id, e.transports]));
  assertEquals(byId["has-transports"], ["usb"]); // parseTransports parses JSON
  assertEquals(byId["no-transports"], undefined); // null -> undefined branch

  // The exclude list also reaches the browser via the begin response options.
  assertEquals(
    (opts as { excludeCredentials: unknown[] }).excludeCredentials.length,
    2,
  );

  const [, entry] = onlyChallenge(store);
  assertEquals(entry.addPasskeyUserId, "u1");
  assertEquals(challengeId.length > 0, true);
});

Deno.test("beginAddPasskey treats malformed stored transports as none", async () => {
  const { store, options } = setup();
  store.usernames.set("u1", "alice");
  store.createPasskey({
    userId: "u1",
    credentialId: "bad-transports",
    publicKey: "pk",
    counter: 0,
    transports: "not-json", // corrupt/legacy value, not valid JSON
  });

  // parseTransports swallows the parse error rather than crashing the ceremony.
  await beginAddPasskey(options, "u1");

  const exclude = must(serverMock.lastGenerateRegistrationArgs)
    .excludeCredentials as Array<{ id: string; transports?: string[] }>;
  assertEquals(exclude.length, 1);
  assertEquals(must(exclude[0]).transports, undefined);
});

Deno.test("verifyAddPasskey rejects an untagged or foreign challenge", async () => {
  const { store, options } = setup();
  // No addPasskeyUserId.
  store.saveChallenge("c1", {
    challenge: "reg-challenge",
    expiresAt: Date.now() + 1000,
  });
  await assertRejects(
    () => verifyAddPasskey(options, "c1", {}, "https://example.com", "u1"),
    Error,
    "Invalid challenge",
  );
  // Tagged for a different user.
  store.saveChallenge("c2", {
    challenge: "reg-challenge",
    expiresAt: Date.now() + 1000,
    addPasskeyUserId: "someone-else",
  });
  await assertRejects(
    () => verifyAddPasskey(options, "c2", {}, "https://example.com", "u1"),
    Error,
    "Challenge does not belong to the signed-in user",
  );
});

Deno.test("verifyAddPasskey rejects when verification fails", async () => {
  const { store, options } = setup();
  serverMock.registrationVerified = false;
  store.saveChallenge("c1", {
    challenge: "reg-challenge",
    expiresAt: Date.now() + 1000,
    addPasskeyUserId: "u1",
  });
  await assertRejects(
    () =>
      verifyAddPasskey(
        options,
        "c1",
        credentialResponse("c"),
        "https://example.com",
        "u1",
      ),
    Error,
    "Registration verification failed",
  );
});

Deno.test("verifyAddPasskey persists the new credential on success", async () => {
  const { store, options } = setup();
  store.saveChallenge("c1", {
    challenge: "reg-challenge",
    expiresAt: Date.now() + 1000,
    addPasskeyUserId: "u1",
  });

  const { credentialId } = await verifyAddPasskey(
    options,
    "c1",
    credentialResponse("cred-id"),
    "https://example.com",
    "u1",
  );

  assertEquals(credentialId, "cred-id");
  assertEquals(store.passkeys.get("cred-id"), {
    userId: "u1",
    credentialId: "cred-id",
    publicKey: encodeBase64Url(new Uint8Array([1, 2, 3, 4])),
    counter: 0,
    transports: JSON.stringify(["internal", "hybrid"]),
  });
});

Deno.test("verifyAddPasskey stores null transports when none reported", async () => {
  const { store, options } = setup();
  serverMock.registrationCredential.transports = undefined;
  store.saveChallenge("c1", {
    challenge: "reg-challenge",
    expiresAt: Date.now() + 1000,
    addPasskeyUserId: "u1",
  });

  await verifyAddPasskey(
    options,
    "c1",
    credentialResponse("cred-id"),
    "https://example.com",
    "u1",
  );
  assertEquals(must(store.passkeys.get("cred-id")).transports, null);
});

Deno.test("beginAuthentication rejects when no passkeys exist", async () => {
  const { options } = setup();
  await assertRejects(
    () => beginAuthentication(options),
    Error,
    "No passkeys registered",
  );
});

Deno.test("beginAuthentication persists an identity-free challenge", async () => {
  const { store, options } = setup();
  store.createPasskey({
    userId: "u1",
    credentialId: "cred-id",
    publicKey: "pk",
    counter: 0,
    transports: null,
  });

  const { options: opts } = await beginAuthentication(options);
  const authOpts = opts as {
    challenge: string;
    rpId: string;
    allowCredentials: unknown[];
  };
  assertEquals(authOpts.challenge, "auth-challenge");
  assertEquals(authOpts.rpId, "example.com");
  assertEquals(authOpts.allowCredentials, []);

  const [, entry] = onlyChallenge(store);
  assertEquals(entry.challenge, "auth-challenge");
  assertEquals(entry.pendingUserId, undefined);
  assertEquals(entry.username, undefined);
  assertEquals(entry.addPasskeyUserId, undefined);
});

Deno.test("finishAuthentication rejects a missing challenge", async () => {
  const { options } = setup();
  await assertRejects(
    () =>
      finishAuthentication(
        options,
        "absent",
        { id: "x" },
        "https://example.com",
      ),
    Error,
    "Invalid challenge",
  );
});

Deno.test("finishAuthentication rejects a credential with no id", async () => {
  const { store, options } = setup();
  store.saveChallenge("c1", {
    challenge: "auth-challenge",
    expiresAt: Date.now() + 1000,
  });
  await assertRejects(
    () => finishAuthentication(options, "c1", {}, "https://example.com"),
    Error,
    "Missing credential id",
  );
});

Deno.test("finishAuthentication rejects an unknown credential", async () => {
  const { store, options } = setup();
  store.saveChallenge("c1", {
    challenge: "auth-challenge",
    expiresAt: Date.now() + 1000,
  });
  await assertRejects(
    () =>
      finishAuthentication(
        options,
        "c1",
        { id: "nope" },
        "https://example.com",
      ),
    Error,
    "Unknown credential",
  );
});

Deno.test("finishAuthentication rejects when verification fails", async () => {
  const { store, options } = setup();
  serverMock.authenticationVerified = false;
  store.createPasskey({
    userId: "u1",
    credentialId: "cred-id",
    publicKey: encodeBase64Url(new Uint8Array([9, 9])),
    counter: 3,
    transports: null,
  });
  store.saveChallenge("c1", {
    challenge: "auth-challenge",
    expiresAt: Date.now() + 1000,
  });
  await assertRejects(
    () =>
      finishAuthentication(
        options,
        "c1",
        { id: "cred-id" },
        "https://example.com",
      ),
    Error,
    "Auth verification failed",
  );
});

Deno.test("finishAuthentication advances the counter and returns the owner", async () => {
  const { store, options } = setup();
  serverMock.newCounter = 42;
  store.createPasskey({
    userId: "owner-1",
    credentialId: "cred-id",
    publicKey: encodeBase64Url(new Uint8Array([9, 9])),
    counter: 3,
    transports: null,
  });
  store.saveChallenge("c1", {
    challenge: "auth-challenge",
    expiresAt: Date.now() + 1000,
  });

  const result = await finishAuthentication(
    options,
    "c1",
    { id: "cred-id" },
    "https://example.com",
  );

  assertEquals(result, { userId: "owner-1" });
  assertEquals(store.setCounterCalls, [{
    credentialId: "cred-id",
    counter: 42,
  }]);
  assertEquals(must(store.passkeys.get("cred-id")).counter, 42);

  // The stored public key is base64url-decoded before verification.
  const args = must(serverMock.lastVerifyAuthenticationArgs);
  const cred = args.credential as { publicKey: Uint8Array; counter: number };
  assertEquals(
    cred.publicKey,
    decodeBase64Url(encodeBase64Url(new Uint8Array([9, 9]))),
  );
  assertEquals(cred.counter, 3);
  assertEquals(args.expectedRPID, "example.com");
});

Deno.test("finishAuthentication checks only the presented credential's counter", async () => {
  const { store, options } = setup();
  serverMock.newCounter = 5;
  // Two credentials with independent counters. The new assertion reports 5,
  // which advances "b" (stored 1) but would regress "a" (stored 10), proving
  // each credential is checked against its own counter, never another's.
  store.createPasskey({
    userId: "owner-a",
    credentialId: "a",
    publicKey: encodeBase64Url(new Uint8Array([1])),
    counter: 10,
    transports: null,
  });
  store.createPasskey({
    userId: "owner-b",
    credentialId: "b",
    publicKey: encodeBase64Url(new Uint8Array([2])),
    counter: 1,
    transports: null,
  });
  store.saveChallenge("c1", {
    challenge: "auth-challenge",
    expiresAt: Date.now() + 1000,
  });

  const result = await finishAuthentication(
    options,
    "c1",
    credentialResponse("b"),
    "https://example.com",
  );

  assertEquals(result, { userId: "owner-b" });
  assertEquals(must(store.passkeys.get("b")).counter, 5); // advanced
  assertEquals(must(store.passkeys.get("a")).counter, 10); // untouched
});

Deno.test("finishAuthentication rejects a counter that fails to advance (replay)", async () => {
  const { store, options } = setup();
  // Stored counter 5; the new assertion reports 3, a non-advancing counter
  // signals a cloned authenticator and must be rejected.
  serverMock.newCounter = 3;
  store.createPasskey({
    userId: "owner-1",
    credentialId: "cred-id",
    publicKey: encodeBase64Url(new Uint8Array([9, 9])),
    counter: 5,
    transports: null,
  });
  store.saveChallenge("c1", {
    challenge: "auth-challenge",
    expiresAt: Date.now() + 1000,
  });

  const error = await assertRejects(
    () =>
      finishAuthentication(
        options,
        "c1",
        credentialResponse("cred-id"),
        "https://example.com",
      ),
    CeremonyError,
    "Auth verification failed",
  );
  assertEquals(error.status, 401);
  assertInstanceOf(error.cause, Error);
  assertStringIncludes(error.cause.message, "counter value");
  // Counter was NOT advanced on a failed verification.
  assertEquals(store.setCounterCalls, []);
});

// --- Typed errors ------------------------------------------------------------

/** Store one live challenge `c1` that every finish accepts from `u1`. */
function saveLiveChallenge(store: CeremonyOptions["store"]): void {
  store.saveChallenge("c1", {
    challenge: "reg-challenge",
    expiresAt: Date.now() + 60000,
    pendingUserId: "pending-1",
    username: "alice",
    addPasskeyUserId: "u1",
  });
}

/** Store one live challenge `c1` and one passkey `cred-id` owned by `u1`. */
function seed(
  store: CeremonyOptions["store"],
  publicKey = encodeBase64Url(new Uint8Array([9, 9])),
): void {
  saveLiveChallenge(store);
  store.createPasskey({
    userId: "u1",
    credentialId: "cred-id",
    publicKey,
    counter: 0,
    transports: null,
  });
}

interface Finish {
  name: string;
  run: (options: CeremonyOptions, challengeId: string) => Promise<unknown>;
}

const REGISTRATION: Finish = {
  name: "verifyRegistration",
  run: (options, challengeId) =>
    verifyRegistration(
      options,
      challengeId,
      credentialResponse("cred-id"),
      "https://example.com",
    ),
};

const ADD_PASSKEY: Finish = {
  name: "verifyAddPasskey",
  run: (options, challengeId) =>
    verifyAddPasskey(
      options,
      challengeId,
      credentialResponse("cred-id"),
      "https://example.com",
      "u1",
    ),
};

const AUTHENTICATION: Finish = {
  name: "finishAuthentication",
  run: (options, challengeId) =>
    finishAuthentication(
      options,
      challengeId,
      credentialResponse("cred-id"),
      "https://example.com",
    ),
};

const VERIFICATIONS = [
  { finish: REGISTRATION, message: "Registration verification failed" },
  { finish: ADD_PASSKEY, message: "Registration verification failed" },
  { finish: AUTHENTICATION, message: "Auth verification failed" },
];

interface Failure {
  name: string;
  message: string;
  status: number;
  run: (options: CeremonyOptions, store: MemoryStore) => Promise<unknown>;
}

const FAILURES: Failure[] = [
  ...[REGISTRATION, ADD_PASSKEY, AUTHENTICATION].map((finish): Failure => ({
    name: `${finish.name} with an unknown challenge`,
    message: "Invalid challenge",
    status: 400,
    run: (options) => finish.run(options, "absent"),
  })),
  {
    name: "verifyAddPasskey with another user's challenge",
    message: "Challenge does not belong to the signed-in user",
    status: 401,
    run: (options, store) => {
      seed(store);
      return verifyAddPasskey(options, "c1", {}, "https://example.com", "u2");
    },
  },
  {
    name: "finishAuthentication without a credential id",
    message: "Missing credential id",
    status: 401,
    run: (options, store) => {
      seed(store);
      return finishAuthentication(options, "c1", {}, "https://example.com");
    },
  },
  {
    name: "finishAuthentication with an unstored credential",
    message: "Unknown credential",
    status: 404,
    run: (options, store) => {
      seed(store);
      return finishAuthentication(
        options,
        "c1",
        { id: "nope" },
        "https://example.com",
      );
    },
  },
  {
    name: "beginAuthentication with an empty store",
    message: "No passkeys registered",
    status: 404,
    run: (options) => beginAuthentication(options),
  },
];

for (const { name, message, status, run } of FAILURES) {
  Deno.test(`${name} -> CeremonyError ${status}`, async () => {
    const { store, options } = setup();
    const error = await assertRejects(
      () => run(options, store),
      CeremonyError,
      message,
    );
    assertEquals(error.message, message);
    assertEquals(error.status, status);
    assertEquals(error.name, "CeremonyError");
  });
}

for (const { finish, message } of VERIFICATIONS) {
  Deno.test(`${finish.name} wraps a library error as the cause`, async () => {
    const { store, options } = setup();
    seed(store);
    serverMock.verifyThrows = "library detail";
    const error = await assertRejects(
      () => finish.run(options, "c1"),
      CeremonyError,
      message,
    );
    assertEquals(error.message, message);
    assertEquals(error.status, 401);
    assertInstanceOf(error.cause, Error);
    assertEquals(error.cause.message, "library detail");
  });

  Deno.test(`${finish.name} gives an unverified result no cause`, async () => {
    const { store, options } = setup();
    seed(store);
    serverMock.registrationVerified = false;
    serverMock.authenticationVerified = false;
    const error = await assertRejects(
      () => finish.run(options, "c1"),
      CeremonyError,
      message,
    );
    assertEquals(error.message, message);
    assertEquals(error.status, 401);
    assertEquals(error.cause, undefined);
  });
}

const STORE_FAILURES = [
  { method: "takeChallenge", finish: REGISTRATION },
  { method: "takeChallenge", finish: ADD_PASSKEY },
  { method: "takeChallenge", finish: AUTHENTICATION },
  { method: "findPasskey", finish: REGISTRATION },
  { method: "findPasskey", finish: ADD_PASSKEY },
  { method: "findPasskey", finish: AUTHENTICATION },
  { method: "setCounter", finish: AUTHENTICATION },
  { method: "createPasskey", finish: ADD_PASSKEY },
] as const;

for (const { method, finish } of STORE_FAILURES) {
  Deno.test(`${finish.name} passes a ${method} failure through unwrapped`, async () => {
    const { options } = setup();
    const failure = new Error("store down");
    const store = failingStore(method, failure);
    // `createPasskey` is the failing method in one row and also seeds the store.
    if (method === "createPasskey") {
      store.saveChallenge("c1", {
        challenge: "reg-challenge",
        expiresAt: Date.now() + 60000,
        addPasskeyUserId: "u1",
      });
    } else {
      seed(store);
    }
    const error = await assertRejects(
      () => finish.run({ ...options, store }, "c1"),
    );
    assertStrictEquals(error, failure);
  });
}

Deno.test("finishAuthentication: an undecodable public key is not a CeremonyError", async () => {
  const { store, options } = setup();
  seed(store, "!!!");
  const error = await assertRejects(() => AUTHENTICATION.run(options, "c1"));
  assertEquals(error instanceof CeremonyError, false);
});

Deno.test("beginAddPasskey: a missing username is a plain Error", async () => {
  const { options } = setup();
  const error = await assertRejects(
    () => beginAddPasskey(options, "ghost"),
    Error,
    "User not found",
  );
  assertEquals(error instanceof CeremonyError, false);
});

// --- Origin lists ------------------------------------------------------------

const ORIGIN_LIST = ["https://example.com", "https://app.example.com"];

const ORIGIN_LIST_FINISHES = [
  {
    name: "verifyRegistration",
    run: (options: CeremonyOptions) =>
      verifyRegistration(
        options,
        "c1",
        credentialResponse("cred-id"),
        ORIGIN_LIST,
      ),
    libraryArgs: () => serverMock.lastVerifyRegistrationArgs,
  },
  {
    name: "verifyAddPasskey",
    run: (options: CeremonyOptions) =>
      verifyAddPasskey(
        options,
        "c1",
        credentialResponse("cred-id"),
        ORIGIN_LIST,
        "u1",
      ),
    libraryArgs: () => serverMock.lastVerifyRegistrationArgs,
  },
  {
    name: "finishAuthentication",
    run: (options: CeremonyOptions) =>
      finishAuthentication(
        options,
        "c1",
        credentialResponse("cred-id"),
        ORIGIN_LIST,
      ),
    libraryArgs: () => serverMock.lastVerifyAuthenticationArgs,
  },
];

for (const { name, run, libraryArgs } of ORIGIN_LIST_FINISHES) {
  Deno.test(`${name} accepts any origin in a list`, async () => {
    const { store, options } = setup();
    // Authentication needs a stored passkey, a registration needs the ID free.
    if (name === "finishAuthentication") {
      seed(store);
    } else {
      saveLiveChallenge(store);
    }
    serverMock.responseOrigin = "https://app.example.com";

    await run(options);

    assertEquals(must(libraryArgs()).expectedOrigin, ORIGIN_LIST);
  });
}

// --- Credential ID checks ----------------------------------------------------

/** A canonical base64url credential ID that decodes to `size` bytes. */
function credentialIdOfSize(size: number): string {
  return encodeBase64Url(new Uint8Array(size).fill(7));
}

const LONGEST_ID = credentialIdOfSize(1023);
const OVERLONG_ID = credentialIdOfSize(1024);

/** A row unlike anything the mocked registration would write. */
function existingPasskey(userId: string, credentialId: string): StoredPasskey {
  return {
    userId,
    credentialId,
    publicKey: "b3JpZ2luYWw",
    counter: 3,
    transports: null,
  };
}

interface RegistrationFinish {
  name: string;
  run: (
    options: CeremonyOptions,
    clientId: string,
  ) => Promise<{ credentialId: string }>;
}

const REGISTRATION_FINISHES: RegistrationFinish[] = [
  {
    name: "verifyRegistration",
    run: (options, clientId) =>
      verifyRegistration(
        options,
        "c1",
        credentialResponse(clientId),
        "https://example.com",
      ),
  },
  {
    name: "verifyAddPasskey",
    run: (options, clientId) =>
      verifyAddPasskey(
        options,
        "c1",
        credentialResponse(clientId),
        "https://example.com",
        "u1",
      ),
  },
];

interface Refusal {
  name: string;
  clientId: string;
  verifiedId: string;
  /** Who already has `verifiedId` stored, or null when it is unused. */
  owner: string | null;
  status: number;
  message: string;
  lookups: string[];
}

const TAKEN = {
  clientId: "cred-id",
  verifiedId: "cred-id",
  status: 409,
  message: "Credential already registered",
  lookups: ["cred-id"],
};

const MISMATCH = {
  verifiedId: "cred-id",
  owner: null,
  status: 401,
  message: "Registration verification failed",
  lookups: [],
};

const REFUSALS: Refusal[] = [
  { ...TAKEN, name: "an ID stored for another user", owner: "victim" },
  { ...TAKEN, name: "an ID already stored for the same user", owner: "u1" },
  { ...MISMATCH, name: "another unused client ID", clientId: "other-id" },
  {
    ...MISMATCH,
    name: "another client ID while the verified one is taken",
    clientId: "other-id",
    owner: "victim",
  },
  {
    ...MISMATCH,
    name: "a client ID differing only in case",
    clientId: "CRED-ID",
  },
  {
    ...MISMATCH,
    name: "a padded spelling of the verified ID",
    clientId: "cred-id=",
  },
  {
    ...MISMATCH,
    name: "another client ID beside an overlong verified ID",
    clientId: "other-id",
    verifiedId: OVERLONG_ID,
  },
  {
    name: "a 1024-byte ID",
    clientId: OVERLONG_ID,
    verifiedId: OVERLONG_ID,
    owner: null,
    status: 401,
    message: "Credential ID too long",
    lookups: [],
  },
];

for (const finish of REGISTRATION_FINISHES) {
  for (const refusal of REFUSALS) {
    Deno.test(`${finish.name} refuses ${refusal.name}`, async () => {
      const { store, options } = setup();
      const { clientId, verifiedId, owner } = refusal;
      const rows = new Map(
        owner === null
          ? []
          : [[verifiedId, existingPasskey(owner, verifiedId)]],
      );
      if (owner !== null) {
        // Set directly, so that `createPasskeyCalls` records only the plugin.
        store.passkeys.set(verifiedId, existingPasskey(owner, verifiedId));
      }
      saveLiveChallenge(store);
      serverMock.registrationCredential.id = verifiedId;

      const error = await assertRejects(
        () => finish.run(options, clientId),
        CeremonyError,
        refusal.message,
      );

      assertEquals(error.message, refusal.message);
      assertEquals(error.status, refusal.status);
      if (clientId !== verifiedId) {
        assertInstanceOf(error.cause, Error);
        assertEquals(
          error.cause.message,
          "Credential ID does not match the authenticator data",
        );
      }
      assertEquals(store.findPasskeyCalls, refusal.lookups);
      assertEquals(store.createPasskeyCalls, []);
      assertEquals(store.passkeys, rows);
      assertEquals(store.challenges.has("c1"), false);
    });
  }

  Deno.test(`${finish.name} accepts a 1023-byte ID`, async () => {
    const { store, options } = setup();
    saveLiveChallenge(store);
    serverMock.registrationCredential.id = LONGEST_ID;

    const { credentialId } = await finish.run(options, LONGEST_ID);

    assertEquals(credentialId, LONGEST_ID);
    assertEquals(store.findPasskeyCalls, [LONGEST_ID]);
  });
}

// --- Add-passkey write race --------------------------------------------------

/** Run an add-passkey finish for `cred-id` against a store that loses a race. */
async function loseRace(store: RacingStore): Promise<unknown> {
  resetServerMock();
  saveLiveChallenge(store);
  const error = await assertRejects(() =>
    verifyAddPasskey(
      { rpId: "example.com", rpName: "Example", store },
      "c1",
      credentialResponse("cred-id"),
      "https://example.com",
      "u1",
    )
  );
  assertEquals(store.findPasskeyCalls, ["cred-id", "cred-id"]);
  assertEquals(store.createPasskeyCalls.length, 1);
  return error;
}

Deno.test("verifyAddPasskey reports a lost write race as already registered", async () => {
  const failure = new Error("duplicate key value MARKER-9f3");
  const error = await loseRace(
    new RacingStore(failure, () => existingPasskey("victim", "cred-id")),
  );
  assertInstanceOf(error, CeremonyError);
  assertEquals(error.message, "Credential already registered");
  assertEquals(error.status, 409);
  assertStrictEquals(error.cause, failure);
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
  Deno.test(`verifyAddPasskey rethrows the write error when ${name}`, async () => {
    const failure = new Error("duplicate key value MARKER-9f3");
    const error = await loseRace(new RacingStore(failure, laterLookup));
    assertStrictEquals(error, failure);
  });
}
