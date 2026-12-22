/** Statuses a ceremony can fail with. */
export type CeremonyErrorStatus = 400 | 401 | 404 | 409;

/**
 * An expected ceremony failure. Its message is written for the client and sent
 * as is, together with `status`. Internal detail belongs in `cause`, which only
 * reaches `onError`. Every other error is internal and becomes a generic 500.
 */
export class CeremonyError extends Error {
  readonly status: CeremonyErrorStatus;

  constructor(
    message: string,
    status: CeremonyErrorStatus,
    options?: ErrorOptions,
  ) {
    super(message, options);
    this.name = "CeremonyError";
    this.status = status;
  }
}

/** Has no cause, but the default error reporter logs it all the same. */
export const FOREIGN_CHALLENGE_MESSAGE =
  "Challenge does not belong to the signed-in user";
