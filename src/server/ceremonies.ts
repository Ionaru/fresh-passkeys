import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
} from "@simplewebauthn/server";
import { decodeBase64Url, encodeBase64Url } from "@std/encoding/base64url";

import { CeremonyError, FOREIGN_CHALLENGE_MESSAGE } from "./errors.ts";
import type {
  PasskeyStore,
  StoredPasskey,
  VerifiedRegistration,
} from "./types.ts";

const CHALLENGE_TTL_MS = 5 * 60 * 1000;

type AuthenticatorTransport = "usb" | "nfc" | "ble" | "internal" | "hybrid";

/** Inputs shared by every ceremony, supplied by the plugin from its config. */
export type CeremonyOptions = {
  rpId: string;
  rpName: string;
  store: PasskeyStore;
};

function toBase64Url(value: string | Uint8Array): string {
  return typeof value === "string" ? value : encodeBase64Url(value);
}

function parseTransports(
  raw: string | null,
): AuthenticatorTransport[] | undefined {
  if (!raw) return undefined;
  try {
    return JSON.parse(raw) as AuthenticatorTransport[];
  } catch {
    return undefined;
  }
}

/**
 * Verifies a registration response for both ceremonies that create a
 * credential. Whatever the library throws is kept as the `cause`, because its
 * text can describe the server's configuration.
 */
async function verifyNewCredential(
  ceremonyOptions: CeremonyOptions,
  credential: unknown,
  expectedChallenge: string,
  expectedOrigin: string,
): Promise<Omit<StoredPasskey, "userId">> {
  let verification: Awaited<ReturnType<typeof verifyRegistrationResponse>>;
  try {
    verification = await verifyRegistrationResponse({
      response: credential as Parameters<
        typeof verifyRegistrationResponse
      >[0]["response"],
      expectedChallenge,
      expectedOrigin,
      expectedRPID: ceremonyOptions.rpId,
    });
  } catch (error) {
    throw new CeremonyError("Registration verification failed", 401, {
      cause: error,
    });
  }
  if (!verification.verified || !verification.registrationInfo) {
    throw new CeremonyError("Registration verification failed", 401);
  }

  const verifiedCredential = verification.registrationInfo.credential;
  return {
    credentialId: toBase64Url(verifiedCredential.id),
    publicKey: toBase64Url(verifiedCredential.publicKey),
    counter: verifiedCredential.counter,
    transports: verifiedCredential.transports
      ? JSON.stringify(verifiedCredential.transports)
      : null,
  };
}

export async function beginRegistration(
  ceremonyOptions: CeremonyOptions,
  username: string,
): Promise<{ challengeId: string; options: unknown }> {
  const pendingUserId = crypto.randomUUID();
  const userName = username.trim();

  const options = await generateRegistrationOptions({
    rpName: ceremonyOptions.rpName,
    rpID: ceremonyOptions.rpId,
    userName,
    userDisplayName: userName,
    userID: new TextEncoder().encode(pendingUserId),
    attestationType: "none",
    authenticatorSelection: {
      residentKey: "required",
      userVerification: "preferred",
    },
    excludeCredentials: [],
  });

  const challengeId = crypto.randomUUID();
  await ceremonyOptions.store.saveChallenge(challengeId, {
    challenge: options.challenge,
    expiresAt: Date.now() + CHALLENGE_TTL_MS,
    pendingUserId,
    username: userName,
  });
  return { challengeId, options };
}

export async function verifyRegistration(
  ceremonyOptions: CeremonyOptions,
  challengeId: string,
  credential: unknown,
  expectedOrigin: string,
): Promise<VerifiedRegistration> {
  const entry = await ceremonyOptions.store.takeChallenge(challengeId);
  if (!entry?.pendingUserId || !entry.username) {
    throw new CeremonyError("Invalid challenge", 400);
  }

  const passkey = await verifyNewCredential(
    ceremonyOptions,
    credential,
    entry.challenge,
    expectedOrigin,
  );
  return {
    pendingUserId: entry.pendingUserId,
    username: entry.username,
    ...passkey,
  };
}

export async function beginAddPasskey(
  ceremonyOptions: CeremonyOptions,
  userId: string,
): Promise<{ challengeId: string; options: unknown }> {
  const username = await ceremonyOptions.store.findUsername(userId);
  if (!username) throw new Error("User not found");

  const existing = await ceremonyOptions.store.listPasskeys(userId);

  const options = await generateRegistrationOptions({
    rpName: ceremonyOptions.rpName,
    rpID: ceremonyOptions.rpId,
    userName: username,
    userDisplayName: username,
    userID: new TextEncoder().encode(userId),
    attestationType: "none",
    authenticatorSelection: {
      residentKey: "required",
      userVerification: "preferred",
    },
    excludeCredentials: existing.map((passkey) => ({
      id: passkey.credentialId,
      transports: parseTransports(passkey.transports),
    })),
  });

  const challengeId = crypto.randomUUID();
  await ceremonyOptions.store.saveChallenge(challengeId, {
    challenge: options.challenge,
    expiresAt: Date.now() + CHALLENGE_TTL_MS,
    addPasskeyUserId: userId,
  });
  return { challengeId, options };
}

export async function verifyAddPasskey(
  ceremonyOptions: CeremonyOptions,
  challengeId: string,
  credential: unknown,
  expectedOrigin: string,
  expectedUserId: string,
): Promise<{ credentialId: string }> {
  const entry = await ceremonyOptions.store.takeChallenge(challengeId);
  if (!entry?.addPasskeyUserId) {
    throw new CeremonyError("Invalid challenge", 400);
  }
  if (entry.addPasskeyUserId !== expectedUserId) {
    throw new CeremonyError(FOREIGN_CHALLENGE_MESSAGE, 401);
  }

  const passkey = await verifyNewCredential(
    ceremonyOptions,
    credential,
    entry.challenge,
    expectedOrigin,
  );
  await ceremonyOptions.store.createPasskey({
    userId: expectedUserId,
    ...passkey,
  });
  return { credentialId: passkey.credentialId };
}

export async function beginAuthentication(
  ceremonyOptions: CeremonyOptions,
): Promise<{ challengeId: string; options: unknown }> {
  if (!(await ceremonyOptions.store.hasAnyPasskeys())) {
    throw new CeremonyError("No passkeys registered", 404);
  }

  const options = await generateAuthenticationOptions({
    rpID: ceremonyOptions.rpId,
    userVerification: "preferred",
  });

  const challengeId = crypto.randomUUID();
  await ceremonyOptions.store.saveChallenge(challengeId, {
    challenge: options.challenge,
    expiresAt: Date.now() + CHALLENGE_TTL_MS,
  });
  return { challengeId, options };
}

export async function finishAuthentication(
  ceremonyOptions: CeremonyOptions,
  challengeId: string,
  credential: unknown,
  expectedOrigin: string,
): Promise<{ userId: string }> {
  const entry = await ceremonyOptions.store.takeChallenge(challengeId);
  if (!entry) throw new CeremonyError("Invalid challenge", 400);

  const credentialId = (credential as { id?: unknown }).id;
  if (typeof credentialId !== "string" || !credentialId) {
    throw new CeremonyError("Missing credential id", 401);
  }

  const stored = await ceremonyOptions.store.findPasskey(credentialId);
  if (!stored) throw new CeremonyError("Unknown credential", 404);
  // Outside the `try` below: a corrupt stored key is a server fault, not a
  // failed login.
  const publicKey = decodeBase64Url(stored.publicKey);

  let verification: Awaited<ReturnType<typeof verifyAuthenticationResponse>>;
  try {
    verification = await verifyAuthenticationResponse({
      response: credential as Parameters<
        typeof verifyAuthenticationResponse
      >[0]["response"],
      expectedChallenge: entry.challenge,
      expectedOrigin,
      expectedRPID: ceremonyOptions.rpId,
      credential: {
        id: stored.credentialId,
        publicKey,
        counter: stored.counter,
      },
    });
  } catch (error) {
    throw new CeremonyError("Auth verification failed", 401, { cause: error });
  }
  if (!verification.verified) {
    throw new CeremonyError("Auth verification failed", 401);
  }

  await ceremonyOptions.store.setCounter(
    stored.credentialId,
    verification.authenticationInfo.newCounter,
  );
  return { userId: stored.userId };
}
