# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.1.0] - 2026-12-22

Security release. Every earlier version, including the `next` prereleases, is
affected. Read "Upgrading" first if your app is not served from
`https://<rpId>`.

### Security

- Registration no longer accepts a credential ID that is already registered, for
  any user. With a store that overwrites, an attacker could replace another
  user's passkey
  ([GHSA-mjc9-92hv-w66j](https://github.com/Ionaru/fresh-passkeys/security/advisories/GHSA-mjc9-92hv-w66j)).
- The default expected origin is `https://<rpId>` and no longer comes from the
  request, so another site under the same domain can no longer relay a login
  ([GHSA-j54w-fw6r-mcf4](https://github.com/Ionaru/fresh-passkeys/security/advisories/GHSA-j54w-fw6r-mcf4)).
- Error messages from the store, the hooks and the runtime no longer reach the
  client
  ([GHSA-c5g5-v67x-v27x](https://github.com/Ionaru/fresh-passkeys/security/advisories/GHSA-c5g5-v67x-v27x)).

### Upgrading

- **Set `expectedOrigin` if the app is served from anywhere other than
  `https://<rpId>`: a subdomain, another domain (related origins), another port,
  or plain HTTP on a host other than localhost.** Otherwise every ceremony fails
  with a 401. For example: `expectedOrigin: "https://app.example.com"`. With
  several origins, list them all:
  `expectedOrigin: ["https://example.com", "https://app.example.com"]`. Do not
  change `rpId` instead: that orphans every registered passkey.
- If you already have an `expectedOrigin` function that reads the `Origin`,
  `Host` or `X-Forwarded-*` headers, replace it with the fixed origins. The
  caller controls those headers, so such a function is still vulnerable.
- If `onRegistered` or `onAuthenticated` throws to reject a user, return a
  response instead, for example
  `Response.json({ error: "Username is taken" }, { status: 409 })`. A thrown
  error is now a generic 500, and the client no longer shows the message of an
  `HttpError`.
- Make sure your `createPasskey` never overwrites an existing credential ID. The
  plugin checks first, but only the store can decide between two concurrent
  registrations. The examples in `docs/storage-port.md` show how, and the Deno
  KV example has changed.
- If your store could overwrite, check for passkeys that were replaced. See the
  advisory.

### Changed

- `passkeyAuth` throws at startup when `rpId` is not a bare lower-case host
  name, or when a string or array `expectedOrigin` is not a valid origin. A
  function is not checked.
- A failure in the store or in a hook is a 500 with
  `{"error":"Internal server error"}` on every endpoint. On the finish endpoints
  it used to be a 401, 400 or 404 with the original message. Hook errors no
  longer reach your `app.onError`. Fresh's `HttpError` is the exception: from
  any hook or the store it goes to Fresh with its own status. From
  `onRegistered`, `onAuthenticated` and the store it used to become a JSON error
  with its message.
- Verification failures always answer `Registration verification failed` or
  `Auth verification failed`. The reason goes to `onError`, or to the server
  log.
- Registering a credential ID that is already known is a 409. An ID longer than
  1023 bytes, or one that differs from the ID in the authenticator data, is
  a 401.
- A `credential` that is not an object, and a `challengeId` or `username` that
  is not a string, are a 400 and no longer consume the challenge.

### Added

- `onError`, an optional hook that receives the error behind a failed ceremony.
  By default server faults go to `console.error`, and verification failures that
  have an underlying error to a one-line `console.warn`. A signature that does
  not verify reaches only `onError`.
- `expectedOrigin` also accepts a string or an array of strings. Code that calls
  `config.expectedOrigin` itself must check that it is a function first.

### Fixed

- `credential: null` and other malformed input no longer cause a `TypeError`
  ([#4](https://github.com/Ionaru/fresh-passkeys/issues/4)).
- Credential IDs longer than WebAuthn allows are refused
  ([#6](https://github.com/Ionaru/fresh-passkeys/issues/6)).
- Errors from `validateUsername` and `getSessionUserId` get the same JSON answer
  as every other error
  ([#9](https://github.com/Ionaru/fresh-passkeys/issues/9)).
- A `username` that is not a string is refused instead of being converted to one
  ([#11](https://github.com/Ionaru/fresh-passkeys/issues/11)).
- The Deno KV example could hand one challenge to two concurrent requests, and
  the getting-started example could store a passkey for a username that was
  taken ([#12](https://github.com/Ionaru/fresh-passkeys/issues/12)).
- The README imports the package by its full name.

## [1.0.0] - 2026-05-27

First stable release. The public API of the `./server` and `./client` exports is
now covered by Semantic Versioning.

### Added

- WebAuthn passkey plugin for Fresh 2.x, published to JSR as
  `@ionaru/fresh-passkeys`.
- `./server` export: `passkeyAuth` plugin factory, plus the `PasskeyConfig`,
  `PasskeyStore`, `StoredPasskey`, `ChallengeEntry`, and `VerifiedRegistration`
  types.
- `./client` export: `createPasskeyClient` factory, the `PasskeyClient`,
  `PasskeyClientConfig`, and `WebAuthnErrorCode` types, and a re-exported
  `WebAuthnError` class for typed, island-safe error handling.
- Three ceremonies, each mounting a GET (begin) and POST (finish) endpoint:
  registration, authentication, and add-a-passkey for a signed-in user.
- Dependency-inverted design: the plugin owns ceremony crypto but persists
  nothing. The host implements the `PasskeyStore` port and a
  `getSessionUserId()` hook.
- Single-use challenge handling with a 5-minute TTL enforced by the store's
  `takeChallenge()` (read-and-delete); expired entries are treated as absent.
- Configurable endpoint locations via `basePath` (default `/api/auth`) and
  per-ceremony `paths` overrides, shared by server and client through
  `resolvePaths`.
- Configurable `expectedOrigin`, falling back to the `Origin` header and then
  the request URL origin.
- Replay protection: authentication rejects a non-advancing signature counter.

[Unreleased]: https://github.com/Ionaru/fresh-passkeys/compare/1.1.0...HEAD
[1.1.0]: https://github.com/Ionaru/fresh-passkeys/compare/1.0.0...1.1.0
[1.0.0]: https://github.com/Ionaru/fresh-passkeys/releases/tag/1.0.0
