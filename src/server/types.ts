// The plugin owns the WebAuthn ceremonies, challenge lifecycle and counter
// updates, and reaches the host app only through the `PasskeyStore` port and
// the `onRegistered` / `onAuthenticated` hooks.

import type { PasskeyEndpointConfig } from "../shared/constants.ts";

/** Single-use challenge record kept between a ceremony's begin and finish. */
export type ChallengeEntry = {
  challenge: string;
  expiresAt: number;
  /** Registration: provisional user id encoded into WebAuthn `user.id`. */
  pendingUserId?: string;
  username?: string;
  /** Add-passkey ceremony: the already-authenticated user id. */
  addPasskeyUserId?: string;
};

/** A persisted credential, as the host stores it. `publicKey` is base64url. */
export type StoredPasskey = {
  userId: string;
  credentialId: string;
  publicKey: string;
  counter: number;
  transports: string | null;
};

/**
 * Result of a verified registration. The host persists the user and this
 * credential atomically, with a create that never overwrites an existing
 * credential ID (see `PasskeyStore.createPasskey`).
 */
export type VerifiedRegistration = {
  pendingUserId: string;
  username: string;
  credentialId: string;
  publicKey: string;
  counter: number;
  transports: string | null;
};

/**
 * Storage port. Every method sits on the request critical path and returns a
 * value, so this is a plain async interface rather than an event emitter. The
 * host supplies one implementation (Drizzle, in-memory, Redis, ...).
 */
export interface PasskeyStore {
  saveChallenge(
    challengeId: string,
    entry: ChallengeEntry,
  ): Promise<void> | void;
  /** Read-and-delete: returns the entry once, then forgets it. */
  takeChallenge(
    challengeId: string,
  ): Promise<ChallengeEntry | null> | ChallengeEntry | null;
  /**
   * Looks up a credential by its exact, case-sensitive ID, for login and to
   * refuse a registration whose ID is already taken. Must see the latest
   * writes: a stale read lets a duplicate through or fails a valid login.
   */
  findPasskey(
    credentialId: string,
  ): Promise<StoredPasskey | null> | StoredPasskey | null;
  /**
   * Used to build `excludeCredentials` for the add-passkey ceremony, which is
   * only a hint to the authenticator.
   */
  listPasskeys(userId: string): Promise<StoredPasskey[]> | StoredPasskey[];
  /**
   * Persists a new credential. Must throw, and never overwrite, when the
   * credential ID already exists for any user: the client chooses the ID, so
   * overwriting would replace another user's passkey. The plugin checks first,
   * but only the store can decide between two concurrent registrations.
   */
  createPasskey(passkey: StoredPasskey): Promise<void> | void;
  setCounter(credentialId: string, counter: number): Promise<void> | void;
  /** Whether any credential exists at all (drives the login "no passkeys" case). */
  hasAnyPasskeys(): Promise<boolean> | boolean;
  /** Display name for the add-passkey ceremony. */
  findUsername(userId: string): Promise<string | null> | string | null;
}

/**
 * Plugin configuration. The plugin owns ceremonies + challenge lifecycle +
 * counter updates; identity, the user model and sessions stay host-side and are
 * reached through the hooks below. The hooks receive the host's request state
 * (`context.state`) so the plugin never forces a context shape on the host.
 */
export interface PasskeyConfig<State> extends PasskeyEndpointConfig {
  /**
   * Relying Party ID: the bare host name the passkeys are scoped to, such as
   * `app.example.com`. Changing it orphans every registered passkey.
   */
  rpId: string;
  rpName: string;
  store: PasskeyStore;
  /**
   * The origin, or origins, a passkey ceremony may run on. Defaults to
   * `https://<rpId>`, so set it when the app is served from a subdomain of
   * `rpId` or from another port. With an `rpId` of `localhost` or
   * `*.localhost` the default follows the request.
   *
   * A function must not read the `Origin`, `Host` or `X-Forwarded-*` headers:
   * the caller controls them. List several origins in an array instead.
   */
  expectedOrigin?:
    | string
    | string[]
    | ((request: Request) => string | string[]);
  /** Host-owned username policy; runs before registration begins. */
  validateUsername?: (username: string) => string | null;
  /** Identity hook: the current user id, or null when unauthenticated. */
  getSessionUserId: (state: State) => string | null;
  /** Host persists user + passkey + session and returns the HTTP response. */
  onRegistered: (
    verified: VerifiedRegistration,
    state: State,
  ) => Promise<Response>;
  /** Host creates its session for `userId` and returns the HTTP response. */
  onAuthenticated: (
    userId: string,
    state: State,
  ) => Promise<Response>;
  /**
   * Receives the error behind a failed ceremony, whose detail the client never
   * sees: store and hook errors, and ceremony failures with the underlying
   * error, if any, as `cause`. Not called for a request rejected for its input
   * or missing session, nor for a Fresh `HttpError`, which passes through to
   * Fresh. Not awaited, and its own failures are ignored. Defaults to logging
   * server faults with `console.error`, and verification failures that have an
   * underlying error with a one-line `console.warn`.
   */
  onError?: (error: unknown, request: Request) => void | Promise<void>;
}
