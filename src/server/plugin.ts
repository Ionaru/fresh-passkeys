import { type App, createDefine, HttpError, type Middleware } from "fresh";

import {
  beginAddPasskey,
  beginAuthentication,
  beginRegistration,
  type CeremonyOptions,
  finishAuthentication,
  verifyAddPasskey,
  verifyRegistration,
} from "./ceremonies.ts";
import { CeremonyError, FOREIGN_CHALLENGE_MESSAGE } from "./errors.ts";
import { resolvePaths } from "../shared/constants.ts";
import type { PasskeyConfig } from "./types.ts";

function json(data: unknown, status = 200): Response {
  return Response.json(data, { status });
}

const MAX_LOGGED_CAUSE_LENGTH = 300;

/** The cause can quote the client's input, so keep it short and on one line. */
function describeCause(cause: unknown): string {
  const text = cause instanceof Error ? cause.message : String(cause);
  return text
    .slice(0, MAX_LOGGED_CAUSE_LENGTH)
    .replace(/[\p{Cc}\p{Zl}\p{Zp}]+/gu, " ");
}

/** Default `onError`: server faults in full, rejected credentials in a line. */
function logError(error: unknown): void {
  if (!(error instanceof CeremonyError)) {
    console.error(error);
    return;
  }
  const summary = `fresh-passkeys: ${error.status} ${error.message}`;
  if (error.cause !== undefined) {
    console.warn(`${summary}: ${describeCause(error.cause)}`);
  } else if (error.message === FOREIGN_CHALLENGE_MESSAGE) {
    console.warn(summary);
  }
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isNonEmptyString(value: unknown): value is string {
  return typeof value === "string" && value !== "";
}

/** An entry like `localhost:8000`, which parses as a URL with that scheme. */
const HOST_AND_PORT = /^[^:/]+:\d+(?:\/|$)/;

/**
 * Whether a browser or app can report this exact string as its origin. Web
 * origins must be in serialized form; native apps use other schemes, such as
 * `android:apk-key-hash:...`, which are compared as they are. A wildcard parses
 * as a host name, but would never match.
 */
function isOrigin(entry: string): boolean {
  if (
    !URL.canParse(entry) || HOST_AND_PORT.test(entry) || entry.includes("*")
  ) {
    return false;
  }
  const { protocol, origin } = new URL(entry);
  return protocol !== "http:" && protocol !== "https:" || origin === entry;
}

function isBareHostName(rpId: string): boolean {
  const url = `https://${rpId}`;
  return URL.canParse(url) && new URL(url).hostname === rpId &&
    !rpId.endsWith(".") && !rpId.includes("*");
}

/**
 * A wrong `rpId` or `expectedOrigin` fails every ceremony with a 401 that does
 * not say why, so refuse it at startup.
 */
function assertValidConfig<State>(config: PasskeyConfig<State>): void {
  const { rpId, expectedOrigin } = config;
  if (!isBareHostName(rpId)) {
    throw new TypeError(
      `passkeyAuth: rpId must be a bare lower-case host name such as "example.com", got "${rpId}"`,
    );
  }
  if (expectedOrigin === undefined || typeof expectedOrigin === "function") {
    return;
  }
  const entries = [expectedOrigin].flat();
  if (entries.length === 0) {
    throw new TypeError("passkeyAuth: expectedOrigin must not be empty");
  }
  for (const entry of entries) {
    if (!isOrigin(entry)) {
      throw new TypeError(
        `passkeyAuth: expectedOrigin must be an origin such as "https://example.com", got "${entry}"`,
      );
    }
  }
}

/** Only pages on the developer's own machine can use such an `rpId`. */
function isLocalhost(rpId: string): boolean {
  return rpId === "localhost" || rpId.endsWith(".localhost");
}

async function readJson(
  request: Request,
): Promise<Record<string, unknown> | null> {
  try {
    return await request.json() as Record<string, unknown>;
  } catch {
    return null;
  }
}

/**
 * Registers the passkey ceremony endpoints on a Fresh 2.x app via per-verb
 * routing (`app.get`/`app.post`). Call before `app.fsRoutes()`, and after
 * whatever middleware populates the session the hooks read. Identity and
 * sessions are delegated to the config hooks.
 */
export function passkeyAuth<State>(
  app: App<State>,
  config: PasskeyConfig<State>,
): App<State> {
  assertValidConfig(config);
  const define = createDefine<State>();
  const paths = resolvePaths(config.basePath, config.paths);
  const ceremonyOptions: CeremonyOptions = {
    rpId: config.rpId,
    rpName: config.rpName,
    store: config.store,
  };
  // Outside localhost the default never comes from the request: the caller
  // chooses its `Origin` and `Host` headers, so comparing against those would
  // accept a ceremony that ran on any page allowed to use this `rpId`.
  const originOf = (request: Request): string | string[] => {
    const { expectedOrigin, rpId } = config;
    if (typeof expectedOrigin === "function") return expectedOrigin(request);
    if (expectedOrigin !== undefined) return expectedOrigin;
    if (isLocalhost(rpId)) {
      return request.headers.get("origin") ?? new URL(request.url).origin;
    }
    return `https://${rpId}`;
  };

  const onError = config.onError ?? logError;
  const report = (error: unknown, request: Request): void => {
    try {
      Promise.resolve(onError(error, request)).catch(() => {});
    } catch {
      // A failing reporter must not change the response.
    }
  };

  /**
   * Every endpoint runs inside this guard. Only a `CeremonyError` decides what
   * the client reads; a store, hook or runtime error becomes a generic 500. A
   * Fresh `HttpError` is the host choosing a response, so Fresh handles it.
   */
  const guard = (handler: Middleware<State>): Middleware<State> =>
    define.middleware(async (context) => {
      try {
        return await handler(context);
      } catch (error) {
        if (error instanceof HttpError) throw error;
        report(error, context.req);
        if (error instanceof CeremonyError) {
          return json({ error: error.message }, error.status);
        }
        return json({ error: "Internal server error" }, 500);
      }
    });

  const beginRegister = guard(async (context) => {
    const username = context.url.searchParams.get("username") ?? "";
    if (!username.trim()) return json({ error: "Username is required" }, 400);
    const validationError = config.validateUsername?.(username);
    if (validationError) return json({ error: validationError }, 400);
    return json(await beginRegistration(ceremonyOptions, username));
  });

  const finishRegister = guard(async (context) => {
    const body = await readJson(context.req);
    if (!body) return json({ error: "Invalid JSON body" }, 400);
    const { challengeId, username, credential } = body;
    if (
      !isNonEmptyString(challengeId) || !isPlainObject(credential) ||
      typeof username !== "string"
    ) {
      return json(
        { error: "challengeId, username, and credential are required" },
        400,
      );
    }
    const usernameError = config.validateUsername?.(username);
    if (usernameError) return json({ error: usernameError }, 400);
    const verified = await verifyRegistration(
      ceremonyOptions,
      challengeId,
      credential,
      originOf(context.req),
    );
    if (verified.username !== username.trim()) {
      return json({ error: "Username does not match registration" }, 400);
    }
    return await config.onRegistered(verified, context.state);
  });

  const beginAdd = guard(async (context) => {
    const userId = config.getSessionUserId(context.state);
    if (!userId) return json({ error: "Unauthorized" }, 401);
    return json(await beginAddPasskey(ceremonyOptions, userId));
  });

  const finishAdd = guard(async (context) => {
    const userId = config.getSessionUserId(context.state);
    if (!userId) return json({ error: "Unauthorized" }, 401);
    const body = await readJson(context.req);
    if (!body) return json({ error: "Invalid JSON body" }, 400);
    const { challengeId, credential } = body;
    if (!isNonEmptyString(challengeId) || !isPlainObject(credential)) {
      return json({ error: "challengeId and credential are required" }, 400);
    }
    const { credentialId } = await verifyAddPasskey(
      ceremonyOptions,
      challengeId,
      credential,
      originOf(context.req),
      userId,
    );
    return json({ ok: true, credentialId }, 201);
  });

  const beginAuth = guard(async () =>
    json(await beginAuthentication(ceremonyOptions))
  );

  const finishAuth = guard(async (context) => {
    const body = await readJson(context.req);
    if (!body) return json({ error: "Invalid JSON body" }, 400);
    const { challengeId, credential } = body;
    if (!isNonEmptyString(challengeId) || !isPlainObject(credential)) {
      return json({ error: "challengeId and credential are required" }, 400);
    }
    const { userId } = await finishAuthentication(
      ceremonyOptions,
      challengeId,
      credential,
      originOf(context.req),
    );
    return await config.onAuthenticated(userId, context.state);
  });

  app.get(paths.register, beginRegister);
  app.post(paths.register, finishRegister);
  app.get(paths.addPasskey, beginAdd);
  app.post(paths.addPasskey, finishAdd);
  app.get(paths.authenticate, beginAuth);
  app.post(paths.authenticate, finishAuth);

  return app;
}
