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

/** Result of a verified registration; the host persists this atomically. */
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
  findPasskey(
    credentialId: string,
  ): Promise<StoredPasskey | null> | StoredPasskey | null;
  /** Used to build `excludeCredentials` for the add-passkey ceremony. */
  listPasskeys(userId: string): Promise<StoredPasskey[]> | StoredPasskey[];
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
  rpId: string;
  rpName: string;
  store: PasskeyStore;
  /** Override expected WebAuthn origin; defaults to the request origin. */
  expectedOrigin?: (request: Request) => string;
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
   * server faults with `console.error`, and credentials the library refused
   * with a one-line `console.warn`.
   */
  onError?: (error: unknown, request: Request) => void | Promise<void>;
}
