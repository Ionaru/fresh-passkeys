# HTTP API

This document specifies the HTTP endpoints the plugin mounts and the status
codes it returns. See also [Ceremonies](./ceremonies.md) for the behavior behind
each endpoint and [Configuration](./configuration.md) for how the base path is
set.

All endpoints live under a configurable base path, which defaults to
`/api/auth`. Each ceremony's segment can also be overridden individually; the
paths below are the defaults, written relative to that base. Each ceremony
exposes a pair: a GET that begins it and a POST that finishes it. Begin
responses carry a challenge identifier and the options the browser needs; the
matching finish request must echo that challenge identifier back.

An error body the plugin produces carries either one of a fixed set of messages
or the text the host's username validator returned.

## Registration

### GET `/register`

Begins account creation. Takes the desired username as a query input. The
username is required and, if a validator is configured, must pass it.

- **Success: 200.** Returns the challenge identifier and the registration
  options.
- **Bad request: 400.** Username missing or rejected by the validator.
- **Server error: 500.** Unexpected failure while beginning.

### POST `/register`

Finishes account creation. Takes the challenge identifier, the username, and the
signed credential.

- **Success.** The status and body are produced by the host's registered hook,
  which creates the account and session. See
  [Configuration](./configuration.md).
- **Bad request: 400.** Malformed request body, a missing field, a `credential`
  that is not an object, a challenge identifier or username that is not a
  string, a username rejected by the validator, a username that does not match
  the one from the begin phase, or a challenge that is missing, expired, or
  malformed.
- **Unauthorized: 401.** Any other verification failure (for example an invalid
  signature or an origin mismatch).
- **Conflict: 409.** The credential identifier is already registered. This
  answer tells a caller whether an identifier is registered, which is acceptable
  because identifiers are high-entropy and not secret.
- **Server error: 500.** The store or a hook failed.

## Add passkey

These endpoints require an active session throughout.

### GET `/add-passkey`

Begins enrolling an additional credential for the signed-in user.

- **Success: 200.** Returns the challenge identifier and the registration
  options.
- **Unauthorized: 401.** No signed-in user.
- **Server error: 500.** Unexpected failure while beginning.

### POST `/add-passkey`

Finishes enrolling the additional credential. Takes the challenge identifier and
the signed credential.

- **Success: 201.** Confirms the enrollment and returns the new credential
  identifier.
- **Bad request: 400.** A missing field, a `credential` that is not an object, a
  challenge identifier that is not a string, or a challenge that is missing,
  expired, or malformed.
- **Unauthorized: 401.** No signed-in user, a challenge not bound to the
  signed-in user, or any other verification failure.
- **Conflict: 409.** The credential identifier is already registered.
- **Server error: 500.** The store or a hook failed.

## Authentication

### GET `/authenticate`

Begins a login. Takes no inputs.

- **Success: 200.** Returns the challenge identifier and the authentication
  options.
- **Not found: 404.** No passkeys are registered anywhere, so there is nothing
  to authenticate against.
- **Server error: 500.** Any other unexpected failure while beginning.

### POST `/authenticate`

Finishes the login. Takes the challenge identifier and the signed credential.

- **Success.** The status and body are produced by the host's authenticated
  hook, which establishes the session. See [Configuration](./configuration.md).
- **Bad request: 400.** A missing field, a `credential` that is not an object, a
  challenge identifier that is not a string, or a challenge that is missing,
  expired, or malformed.
- **Not found: 404.** The presented credential matches no stored credential.
- **Unauthorized: 401.** Any other verification failure, including a signature
  counter that fails to advance.
- **Server error: 500.** The store or a hook failed.

## Status-code summary

The finish phases map outcomes to status codes consistently:

| Condition                                                                                     | Status |
| --------------------------------------------------------------------------------------------- | ------ |
| Malformed body, missing or wrongly typed field, username mismatch, or username policy failure | 400    |
| Challenge missing, expired, or malformed                                                      | 400    |
| Presented credential is unknown                                                               | 404    |
| No passkeys registered, on authentication begin                                               | 404    |
| Not signed in, on a session-gated endpoint                                                    | 401    |
| Any other verification failure                                                                | 401    |
| Credential identifier already registered, on a registration finish                            | 409    |
| Store or hook failure, or other unexpected failure, in any phase                              | 500    |
