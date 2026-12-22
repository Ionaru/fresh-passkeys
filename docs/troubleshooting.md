# Troubleshooting

Most WebAuthn failures trace back to a handful of causes. Find your symptom
below, or use the status-code reference to decode a response.

## <a id="http-status-reference"></a>HTTP status reference

What each ceremony endpoint returns, and what it means:

| Status | Condition                                                                                                                                              |
| ------ | ------------------------------------------------------------------------------------------------------------------------------------------------------ |
| 400    | Malformed JSON body, missing or wrongly typed field, username mismatch, or `validateUsername` rejection                                                |
| 400    | Challenge missing, expired, or malformed (the `"Invalid challenge"` branch)                                                                            |
| 401    | Not signed in, on a session-gated endpoint (add-passkey)                                                                                               |
| 401    | Any other verification failure: signature invalid, origin/rpId mismatch, counter didn't advance, add-passkey challenge not bound to the signed-in user |
| 404    | Presented credential is unknown (no stored passkey with that id)                                                                                       |
| 404    | No passkeys registered anywhere (on authenticate begin)                                                                                                |
| 409    | Credential already registered, on registration or add-passkey finish                                                                                   |
| 201    | Success: registration finish (your `onRegistered` status) / add-passkey finish                                                                         |
| 500    | The store or a hook threw, on begin or finish: look at the server log                                                                                  |

Per endpoint:

- **GET /register**: 400 username missing/rejected · 500 store or hook error.
- **POST /register**: your `onRegistered` status on success · 400 bad body /
  missing field / username mismatch / rejection / invalid challenge · 401 any
  other verification failure · 409 credential already registered · 500 store or
  hook error.
- **GET /add-passkey**: 401 not signed in · 500 store or hook error.
- **POST /add-passkey**: 201 success · 401 not signed in / challenge not bound
  to the signed-in user / verification failure · 400 missing field / invalid
  challenge · 409 credential already registered · 500 store or hook error.
- **GET /authenticate**: 404 no passkeys registered · 500 other store error.
- **POST /authenticate**: your `onAuthenticated` status on success · 404 unknown
  credential · 400 missing field / invalid challenge · 401 any other
  verification failure (including counter not advancing) · 500 store or hook
  error.

## Symptom → cause → fix

### Register/login finish returns 401 "verification failed"

**Cause:** most often the origin the browser reports is not the expected one.
Since 1.1.0 `expectedOrigin` defaults to `https://<rpId>`, so an app on a
subdomain of `rpId`, on another domain or port, or on plain http (other than
localhost) must set it. The response body is fixed, so read the server log or
your `onError`. The default log line shows both origins:

```
fresh-passkeys: 401 Auth verification failed: Unexpected authentication response origin "https://app.example.com", expected "https://example.com"
```

**Fix:**

- Set `expectedOrigin` to the origin the browser reports, once you have checked
  that it is yours:
  ```ts
  expectedOrigin: "https://app.example.com",
  ```
- Never change `rpId` on a live deployment: every registered passkey is
  orphaned, because a credential cannot be used under another `rpId`.
- For a new deployment, `rpId` is the bare host name the app is served from, or
  a parent domain if subdomains must share passkeys. In dev it's `localhost`.

### `passkeyAuth` throws at startup

**Cause:** a `TypeError` naming `rpId` or `expectedOrigin`. `rpId` must be a
bare lower-case host name (`example.com`, not `https://example.com`,
`example.com:8000` or `Example.com`). `expectedOrigin` must not be an empty
array, and each string must be a bare origin (`https://example.com`, not
`example.com`, `https://example.com/` or `https://example.com:443`).

**Fix:** correct the value named in the message.

### The browser prompt never appears

**Cause:** not a secure context. WebAuthn requires HTTPS, or `localhost` in dev.

**Fix:** serve over HTTPS with a valid certificate in production; use
`http://localhost` (not a LAN IP like `192.168.x.x`) for local development.
Self-signed certs are rejected by most browsers.

### 400 "Invalid challenge" after the user paused

**Cause:** challenges live **5 minutes**, then expire. They are also
**single-use**: the finish phase consumes the challenge, so retrying a finish
request finds nothing.

**Fix:** start the ceremony over from the begin call (the client `register` /
`login` / `addPasskey` methods do this for you). Don't retry a finish POST on
its own. If users routinely hit this, surface a "session expired, try again"
message and re-trigger the client method.

### Login begin returns 404 "No passkeys registered"

**Cause:** no credentials exist anywhere yet: `hasAnyPasskeys()` returned false.
This is a distinct, expected state, not an error.

**Fix:** surface it as "no passkeys yet, register first" rather than a generic
failure. It commonly means your store's `hasAnyPasskeys`/`createPasskey` aren't
agreeing. Confirm `onRegistered` actually persisted the first credential.

### Login fails 401 and logs mention the counter

**Cause:** the signature counter didn't advance past the stored value. The
protocol requires it to strictly increase; a stalled counter can indicate a
cloned authenticator. **This is replay protection working**: the rejection is
correct. By default the log line is
`fresh-passkeys: 401 Auth verification failed: Response counter value ...`.

**Fix:** if it happens legitimately (some authenticators always report 0),
verify your store's `setCounter` actually persists and `findPasskey` returns the
latest value. A counter that never updates because `setCounter` is a no-op will
eventually wedge logins.

### Client requests all 404

**Cause:** the client's `basePath`/`paths` don't match the server's, so it POSTs
to URLs the plugin never mounted.

**Fix:** pass identical `basePath`/`paths` to both `passkeyAuth` and
`createPasskeyClient`. With defaults, pass nothing to either.

### Ceremony succeeds but the client throws reading the result

**Cause:** your hook response is missing the field the client reads.

**Fix:**

- `onRegistered` response body must include `userId`.
- `onAuthenticated` response body must include `user` (any shape).

```ts
return Response.json({ userId }, { status: 201, headers });
// and
return Response.json({ user: { id, username } }, { headers });
```

### add-passkey returns 401 for a signed-in-looking user

**Cause:** `getSessionUserId(state)` returned `null`. The ceremony is
session-gated on **both** begin and finish.

**Fix:**

- Ensure `passkeyAuth` is registered **after** the session middleware, so
  `context.state` is populated when the hook runs (see
  [configuration.md](./configuration.md#wiring-order)).
- The client sends `credentials: "same-origin"`; confirm the session cookie is
  same-origin and not blocked (e.g. by `SameSite`/secure flags on a mismatched
  origin).

### Registration finish returns 400 "Username does not match"

**Cause:** the username sent on finish differs (after trim) from the one sent on
begin, or `validateUsername` rejected it on the second pass. The plugin
validates the username in **both** phases and compares them exactly
(case-sensitive, after trimming).

**Fix:** send the same username string for both client calls, and keep
`validateUsername` deterministic: it must accept at finish whatever it accepted
at begin.

### Registration finish returns 409 "Credential already registered"

**Cause:** the authenticator's credential is already registered for an account.
This applies to both `register` and add-passkey.

**Fix:** sign in with it, or remove the stored passkey first.

## Still stuck?

- The response body `{ "error": "<message>" }` carries a fixed message. For the
  reason, check the server log, or what your
  [`onError`](./configuration.md#onerror) received.
- A 401 "verification failed" without a log line from the default reporter means
  the signature itself did not verify. `onError` receives every ceremony
  failure.
- Re-read the wiring order and hook contracts in
  [configuration.md](./configuration.md).
- Verify your store against the checklist in
  [storage-port.md](./storage-port.md#checklist-for-any-store).
