/** The identifier violates the did:cimd grammar or canonical form (spec 2, 2.1). */
export class InvalidDidError extends Error {
  name = 'InvalidDidError';
}

/** The server answered, but not with a document that meets the profile (spec 3.1, 3.2). */
export class NotFoundError extends Error {
  name = 'NotFoundError';
}

/**
 * No HTTP response was obtained: the name did not resolve to an address the
 * driver may connect to, the connection failed, or the deadline passed. This is
 * a transient failure and says nothing about the DID (spec 3.2 step 2).
 */
export class FetchError extends Error {
  name = 'FetchError';
}
