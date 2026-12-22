# Configuration

This document specifies what the host supplies when it mounts the plugin: the
required and optional configuration, and the hooks through which the plugin
hands control back to the host. See also [Overview](./overview.md),
[Storage Port](./storage-port.md), and [HTTP API](./http-api.md).

The host mounts the plugin by registering it against its Fresh application and
passing a single configuration object. Registration must happen **after** the
middleware that populates session state (so the session hooks can read it) and
**before** the application's file-based routes are added, so the ceremony
endpoints take priority.

## Required configuration

### Relying-party identifier

The domain that scopes the credentials: the host the application is served from,
or a registrable parent domain of it. It must be a bare lower-case host name
without a scheme, port, path or trailing dot, which is checked at startup. It is
supplied to every ceremony. A new deployment uses the exact host unless
subdomains must share passkeys. An existing deployment never changes it, because
that orphans every registered passkey.

### Relying-party name

A human-readable name for the service. It appears in the credential the
authenticator stores, so users recognize it when choosing a passkey.

### Store

The storage-port implementation. This is how the plugin persists challenges and
credentials and reads back the small amounts of user data the ceremonies need.
See [Storage Port](./storage-port.md).

### Session-user-id reader

A function that, given the current request's session state, returns the
signed-in user's identifier, or nothing when no one is signed in. It gates the
add-passkey ceremony and is read during the authentication finish. The plugin
treats the session state as opaque and learns the current user only through this
function.

### Registered hook

Called after a registration is verified, receiving the verified registration
result and the session state. The host owns everything that happens next: it
creates the user account, persists the first credential, establishes a session,
and returns the HTTP response that the plugin sends back to the browser. Until
this hook runs, no account exists: registration is not complete until the host
commits it here.

The response body this hook returns must carry the new user's identifier under a
`userId` field. The browser client reads that field back and returns it from its
register operation, so a hook that omits it breaks the client contract.

### Authenticated hook

Called after a login is verified, receiving the authenticated user's identifier
and the session state. The host establishes a session for that user and returns
the HTTP response. As with registration, the plugin issues no session itself; it
delegates entirely to this hook.

The response body this hook returns must carry the signed-in user under a `user`
field. The browser client reads that field back and returns it from its log-in
operation; the user's shape is entirely the host's choice, but the field must be
present or the client contract breaks.

## Optional configuration

### Base path

The prefix under which the ceremony endpoints are mounted. When omitted it
defaults to `/api/auth`. See [HTTP API](./http-api.md) for the full set of
paths.

### Endpoint path overrides

The segment for each ceremony (registration, add-passkey, and authentication)
may be overridden individually. Any segment left unspecified keeps its default.
Each override is appended to the base path, so they compose: changing both the
base path and a single segment is allowed. The same overrides must be given to
the browser client so its requests target the same paths the server mounts.

### Expected origin

The origin, or origins, that credential verification accepts. It may be given as
a single origin, a list of origins, or a function that receives the finish
request and returns either. When omitted, it is the secure origin of the
relying-party identifier on the default port, and nothing in the request
influences it. Only when the identifier is `localhost`, or ends in `.localhost`,
is it taken from the request: its origin header, or else its URL.

It must be set when the application is served from any other origin. A function
must never derive it from the origin, host or forwarded headers, because the
caller controls them. Several domains are listed instead.

Startup is refused for an empty list, or for a fixed entry that is not a bare
origin. Schemes used by native applications are accepted as they are. A function
is not called at startup, and origins are not required to fall under the
relying-party identifier.

### Username validator

A function that checks a username before registration proceeds. It returns
nothing when the username is acceptable, or a message describing why it is not.
The message is surfaced to the caller as a client error. The validator runs in
both phases of registration.

### Error reporter

A function that receives the thrown value and the request whenever a ceremony
fails or the store or a hook throws. It is not called for input the endpoint
rejects itself (a malformed body, a missing or wrongly typed field, a rejected
or mismatched username) or for a missing session. When omitted, server faults
are logged in full. A one-line warning is written only when verification failed
with an underlying error, for foreign add-passkey challenges, and when an
add-passkey write lost a race for the same credential identifier. Other ceremony
failures, including a signature that does not verify, are not logged and reach
only a configured reporter.

The reporter does not shape the response: a store or hook failure always gives a
generic server error. The exception is Fresh's HTTP error, which passes through
to Fresh unreported. The reporter is not awaited, and its own failures are
ignored.

## Ownership implications

The hooks are the only points where the plugin touches identity, and at each one
control passes fully to the host. The host decides what a user record looks
like, when an account truly exists, and how sessions are represented and issued.
The plugin commits nothing about identity on its own: it verifies the
cryptography and then asks the host to take over.
