# Configuration

`passkeyAuth(app, config)` registers the ceremony endpoints. This page documents
every field of `config` (a `PasskeyConfig<State>`), the endpoint URLs it mounts,
and the order in which it must be called.

```ts
import { passkeyAuth } from "@ionaru/fresh-passkeys/server";

passkeyAuth(app, config);
```

`State` is your Fresh app's context state type; the plugin treats it as opaque
and only ever passes it to your hooks.

## Wiring order

```
app.use(sessionMiddleware)   // 1. populate state your hooks read
passkeyAuth(app, config)     // 2. mount ceremony endpoints
app.fsRoutes()               // 3. file-based routes
```

- **After** session middleware: `getSessionUserId`, `onRegistered`, and
  `onAuthenticated` receive `context.state`. If `passkeyAuth` runs first, that
  state is empty and `getSessionUserId` always sees "signed out".
- **Before** `fsRoutes`: the ceremony routes are registered with `app.get` /
  `app.post` and need to take priority over your file routes.

## Required fields

| Field              | Type                                                                  | Purpose                                                                                                                                                                                                                                        |
| ------------------ | --------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `rpId`             | `string`                                                              | Relying-Party ID that scopes credentials: the host the app is served from (`app.example.com`, `localhost` in dev), or a registrable parent domain if subdomains must share passkeys. Bare lower-case host name. Never change it on a live app. |
| `rpName`           | `string`                                                              | Human-readable service name shown in the OS/browser passkey dialog and stored in the authenticator.                                                                                                                                            |
| `store`            | `PasskeyStore`                                                        | Storage port. The plugin persists challenges and credentials, and reads back the little user data it needs, only through this. See [storage-port.md](./storage-port.md).                                                                       |
| `getSessionUserId` | `(state: State) => string \| null`                                    | Returns the signed-in user's id, or `null` when nobody is signed in. Gates the add-passkey ceremony (both phases) and is read on authenticate finish.                                                                                          |
| `onRegistered`     | `(verified: VerifiedRegistration, state: State) => Promise<Response>` | Runs after a registration is cryptographically verified. **You** create the account, persist the first credential, start the session, and return the HTTP `Response`. Body **must** include `userId`.                                          |
| `onAuthenticated`  | `(userId: string, state: State) => Promise<Response>`                 | Runs after a login is verified. **You** start the session and return the `Response`. Body **must** include `user`.                                                                                                                             |

### `VerifiedRegistration` (passed to `onRegistered`)

```ts
type VerifiedRegistration = {
  pendingUserId: string; // temporary WebAuthn user handle from the begin phase
  username: string; //      validated username
  credentialId: string; //  base64url
  publicKey: string; //     base64url
  counter: number; //       initial signature counter
  transports: string | null; // JSON-stringified array, or null
};
```

`pendingUserId` is **not** an account id: no account exists until your
`onRegistered` commits one. Persist the credential with whatever real user id
you mint (or reuse `pendingUserId` if that suits your model). The plugin has
already refused known credential IDs; still persist with a create that does not
overwrite.

### Hook response contracts

The browser client parses these fields back out of your responses:

- `onRegistered` → JSON body with `userId` → client `register()` resolves to
  `{ userId }`.
- `onAuthenticated` → JSON body with `user` (any shape you like) → client
  `login()` resolves to `{ user }`.

Status codes and extra headers (e.g. `Set-Cookie`) are yours to set.

## Optional fields

| Field              | Type                                                               | Default                                                                                | Purpose                                                                                                                                                                  |
| ------------------ | ------------------------------------------------------------------ | -------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `basePath`         | `string`                                                           | `/api/auth`                                                                            | Prefix under which all ceremony endpoints are mounted.                                                                                                                   |
| `paths`            | `Partial<PasskeyPaths>`                                            | `{ register: "/register", addPasskey: "/add-passkey", authenticate: "/authenticate" }` | Override individual endpoint segments. Unspecified segments keep defaults; each is appended to `basePath`.                                                               |
| `expectedOrigin`   | `string \| string[] \| ((request: Request) => string \| string[])` | `https://<rpId>` (request-derived for `localhost` and `*.localhost`)                   | The origin, or origins, a ceremony may run on. See below.                                                                                                                |
| `validateUsername` | `(username: string) => string \| null`                             | none                                                                                   | Username policy. Return `null` to accept, or an error message to reject (surfaced to the client as a 400). Runs on **both** the begin and finish phases of registration. |
| `onError`          | `(error: unknown, request: Request) => void \| Promise<void>`      | logs to the console                                                                    | Receives the error behind a failed request. See below.                                                                                                                   |

### `expectedOrigin`

WebAuthn verification checks the origin embedded in the signed credential
against an expected value. By default that is `https://<rpId>`, whatever the
request says. Only with an `rpId` of `localhost` or `*.localhost` is it taken
from the request (`Origin` header, then request URL).

```ts
expectedOrigin: "https://app.example.com",
```

```ts
expectedOrigin: ["https://example.com", "https://app.example.com"],
```

You must set it when the app is served from a subdomain of `rpId`, from another
domain (related origins), from a port other than 443, or over plain http on a
host other than localhost. List every origin: wildcards are refused. Behind a
proxy there is nothing to do when the public origin is `https://<rpId>`: what
the proxy forwards no longer matters. For native apps, add their
`android:apk-key-hash:...` origin to an array, next to your web origin.

A function form, `(request) => string | string[]`, runs on every finish request.
It must never read the `Origin`, `Host` or `X-Forwarded-*` headers, because the
caller controls them. List several domains in an array instead.

`passkeyAuth` throws a `TypeError` for an empty array, or for a string or array
entry that is not a bare origin: a missing scheme, a trailing slash or path,
upper case or an explicit default port in an `http(s)` origin. It also throws
for an `rpId` that is not a bare lower-case host name. A function is not called
at startup, and the origins are not checked against `rpId`.

### `validateUsername`

```ts
validateUsername: (username) => {
  const trimmed = username.trim();
  if (trimmed.length < 3) return "Username must be at least 3 characters";
  if (!/^[a-z0-9_]+$/i.test(trimmed)) return "Letters, digits, underscore only";
  return null; // accept
},
```

Because it runs in both phases, keep it pure and deterministic: a username that
passes the begin phase must still pass at finish, or the ceremony fails.

### `onError`

The client only gets a fixed message. The reason reaches `onError`:

```ts
onError: (error, request) => {
  console.error(request.method, new URL(request.url).pathname, error);
},
```

It receives store and hook errors, and ceremony failures as an `Error` named
`CeremonyError` with a `status` and, where there is one, the underlying error as
`cause` (which can quote client input). Requests rejected for their input or a
missing session are not reported. It is not awaited, and its own failures are
ignored.

By default, server faults are logged with `console.error`. A one-line
`console.warn` is written only when verification failed with an underlying error
(for example origin, RP ID, counter, or a malformed response), for foreign
add-passkey challenges, and when an add-passkey write failed because the
credential ID had just been registered (409, with the store's error). Other
ceremony failures, including a signature that does not verify, are not logged
and reach only a configured `onError`.

A hook can throw Fresh's `HttpError` to choose a status: it passes through to
Fresh and is not reported. Any other thrown error becomes a generic 500, so it
no longer reaches your `app.onError`.

## Endpoint paths

With defaults, these six routes are mounted:

| Ceremony     | Begin (GET)                          | Finish (POST)            |
| ------------ | ------------------------------------ | ------------------------ |
| Register     | `/api/auth/register?username=<name>` | `/api/auth/register`     |
| Add passkey  | `/api/auth/add-passkey`              | `/api/auth/add-passkey`  |
| Authenticate | `/api/auth/authenticate`             | `/api/auth/authenticate` |

Customizing them:

```ts
passkeyAuth(app, {
  // ...
  basePath: "/auth",
  paths: { register: "/signup" }, // -> /auth/signup ; others keep defaults
});
```

> **The browser client must use the same `basePath`/`paths`.** Pass identical
> values to `createPasskeyClient`, or the client will POST to URLs that don't
> exist and get a 404. See [client-usage.md](./client-usage.md).

### Request / response bodies

| Endpoint     | Method | Request                                      | Success response                       |
| ------------ | ------ | -------------------------------------------- | -------------------------------------- |
| register     | GET    | `?username=<name>`                           | `{ challengeId, options }` (200)       |
| register     | POST   | `{ challengeId, username, credential }`      | your `onRegistered` body (e.g. 201)    |
| add-passkey  | GET    | none (session required)                      | `{ challengeId, options }` (200)       |
| add-passkey  | POST   | `{ challengeId, credential }` (session req.) | `{ ok: true, credentialId }` (201)     |
| authenticate | GET    | none                                         | `{ challengeId, options }` (200)       |
| authenticate | POST   | `{ challengeId, credential }`                | your `onAuthenticated` body (e.g. 200) |

You normally never build these by hand: the browser client does. They're listed
for debugging and for non-JS clients. Full error-status mapping is in
[troubleshooting.md](./troubleshooting.md#http-status-reference).
