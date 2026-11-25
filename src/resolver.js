import { parseDid } from './did.js';
import { FetchError, InvalidDidError, NotFoundError } from './errors.js';
import { selectVerificationKeys } from './jwk.js';

const DID_CONTEXT = 'https://www.w3.org/ns/did/v1';
/** Defines the JsonWebKey verification method type; added only when a key is listed. */
const JWK_CONTEXT = 'https://w3id.org/security/jwk/v1';
const DID_DOCUMENT_MEDIA_TYPE = 'application/did+ld+json';
const JWK_SET_ACCEPT = 'application/jwk-set+json, application/json';
const PRIVATE_KEY_JWT = 'private_key_jwt';
const HTTPS_DEFAULT_PORT = 443;
const MAX_QUOTED_LENGTH = 200;

/** Error types of DID Resolution, with the titles the Universal Resolver uses. */
const ERRORS = {
  INVALID_DID: 'Invalid DID.',
  NOT_FOUND: 'The DID or DID document was not found.',
  INTERNAL_ERROR: 'An internal error has occurred.',
};

/**
 * @typedef {object} ResolutionResult
 * @property {object|null} didDocument
 * @property {Record<string, unknown>} didResolutionMetadata
 * @property {Record<string, unknown>} didDocumentMetadata
 */

/**
 * Creates the did:cimd Read operation (spec 3.2).
 *
 * The method has no deactivation (spec 3.4): every outcome is a DID document
 * or an error, and didDocumentMetadata is always empty.
 *
 * @param {object} dependencies
 * @param {(target: import('./fetcher.js').FetchTarget) => Promise<import('./fetcher.js').FetchResponse>} dependencies.fetchJson
 * @returns {(did: string) => Promise<ResolutionResult>}
 */
export function createResolver({ fetchJson }) {
  return async function resolve(did) {
    try {
      const parsed = parseDid(did);
      const metadata = await fetchMetadataDocument(parsed, fetchJson);
      const keys = await readVerificationKeys(parsed, metadata, fetchJson);
      const authenticates = declaresPrivateKeyJwt(metadata);
      if (authenticates && keys.length === 0) {
        throw new NotFoundError(
          `the document declares ${PRIVATE_KEY_JWT} but publishes no key usable for verifying signatures`
        );
      }
      return {
        didDocument: buildDidDocument(parsed, keys, authenticates),
        didResolutionMetadata: { contentType: DID_DOCUMENT_MEDIA_TYPE },
        didDocumentMetadata: {},
      };
    } catch (error) {
      if (error instanceof InvalidDidError) {
        return errorResult('INVALID_DID', error.message);
      }
      if (error instanceof NotFoundError) {
        return errorResult('NOT_FOUND', error.message);
      }
      if (error instanceof FetchError) {
        return errorResult('INTERNAL_ERROR', error.message);
      }
      throw error;
    }
  };
}

/** Renders a value taken from a remote document for an error detail, bounded in length. */
function quote(value) {
  const text = JSON.stringify(value) ?? String(value);
  return text.length > MAX_QUOTED_LENGTH ? `${text.slice(0, MAX_QUOTED_LENGTH)}...` : text;
}

function errorResult(type, detail) {
  return {
    didDocument: null,
    didResolutionMetadata: { error: { type, title: ERRORS[type], detail } },
    didDocumentMetadata: {},
  };
}

/**
 * Spec 3.2 step 2 and the document checks of 3.1. Every status code other than
 * 200 is the same outcome; none of them carries a further meaning.
 */
async function fetchMetadataDocument({ host, port, path, baseUrl }, fetchJson) {
  const response = await fetchJson({ host, port, path });
  if (response.status >= 300 && response.status < 400) {
    throw new NotFoundError(
      `${baseUrl} answered ${response.status}; redirects are not followed`
    );
  }
  if (response.status !== 200) {
    throw new NotFoundError(`${baseUrl} answered ${response.status}`);
  }
  const metadata = response.json;
  if (!isObject(metadata)) {
    throw new NotFoundError(`${baseUrl} did not return a JSON object`);
  }
  if (metadata.client_id !== baseUrl) {
    throw new NotFoundError(
      `client_id ${quote(metadata.client_id)} does not equal the document URL ${baseUrl}`
    );
  }
  return metadata;
}

/**
 * Spec 3.2 steps 3 and 4. A document that carries neither jwks nor jwks_uri
 * publishes no key, which is the ordinary case for a public client.
 */
async function readVerificationKeys(parsed, metadata, fetchJson) {
  const hasJwks = Object.hasOwn(metadata, 'jwks');
  const hasJwksUri = Object.hasOwn(metadata, 'jwks_uri');
  if (hasJwks && hasJwksUri) {
    throw new NotFoundError('the document carries both jwks and jwks_uri; at most one is allowed');
  }
  if (!hasJwks && !hasJwksUri) {
    return [];
  }
  const jwkSet = hasJwks ? metadata.jwks : await fetchJwkSet(parsed, metadata.jwks_uri, fetchJson);
  if (!isObject(jwkSet) || !Array.isArray(jwkSet.keys)) {
    throw new NotFoundError('the JWK Set is not an object with a "keys" array');
  }
  return selectVerificationKeys(jwkSet.keys);
}

async function fetchJwkSet({ host, port }, jwksUri, fetchJson) {
  const target = sameOriginTarget(host, port, jwksUri);
  const response = await fetchJson({ ...target, accept: JWK_SET_ACCEPT });
  if (response.status !== 200) {
    throw new NotFoundError(`jwks_uri ${quote(jwksUri)} answered ${response.status}`);
  }
  return response.json;
}

/**
 * Spec 3.1 item 4: jwks_uri must be on the HTTPS origin of the base URL.
 * Origins are compared as RFC 6454 defines them, so an explicit 443 and an
 * absent port name the same origin.
 */
function sameOriginTarget(host, port, jwksUri) {
  let url;
  try {
    url = new URL(typeof jwksUri === 'string' ? jwksUri : '');
  } catch {
    throw new NotFoundError(`jwks_uri ${quote(jwksUri)} is not an absolute URL`);
  }
  if (url.protocol !== 'https:' || url.username !== '' || url.password !== '') {
    throw new NotFoundError(`jwks_uri ${quote(jwksUri)} is not a plain https URL`);
  }
  const jwksPort = url.port === '' ? HTTPS_DEFAULT_PORT : Number(url.port);
  if (url.hostname !== host || jwksPort !== (port ?? HTTPS_DEFAULT_PORT)) {
    throw new NotFoundError(`jwks_uri ${quote(jwksUri)} is not on the origin of the metadata document`);
  }
  return { host, port: url.port === '' ? null : jwksPort, path: `${url.pathname}${url.search}` };
}

/**
 * Spec 3.2 step 5: the client authentication methods the document declares are
 * token_endpoint_auth_methods_supported if present, otherwise the single
 * token_endpoint_auth_method if present, otherwise "none".
 *
 * @returns {boolean} whether private_key_jwt is among them
 * @throws {NotFoundError} when the property that is read has the wrong type
 */
function declaresPrivateKeyJwt(metadata) {
  if (Object.hasOwn(metadata, 'token_endpoint_auth_methods_supported')) {
    const methods = metadata.token_endpoint_auth_methods_supported;
    if (!Array.isArray(methods) || methods.some((method) => typeof method !== 'string')) {
      throw new NotFoundError('token_endpoint_auth_methods_supported is not an array of strings');
    }
    return methods.includes(PRIVATE_KEY_JWT);
  }
  if (Object.hasOwn(metadata, 'token_endpoint_auth_method')) {
    const method = metadata.token_endpoint_auth_method;
    if (typeof method !== 'string') {
      throw new NotFoundError('token_endpoint_auth_method is not a string');
    }
    return method === PRIVATE_KEY_JWT;
  }
  return false;
}

/**
 * Spec 3.2 steps 5 and 6. Keys are referenced from authentication only when the
 * document declares private_key_jwt; otherwise they are listed and referenced
 * from no relationship. The document has no service entry.
 */
function buildDidDocument({ did, baseUrl }, keys, authenticates) {
  const verificationMethod = keys.map(({ jwk, thumbprint }) => ({
    id: `${did}#${thumbprint}`,
    type: 'JsonWebKey',
    controller: did,
    publicKeyJwk: jwk,
  }));
  return {
    '@context': keys.length === 0 ? [DID_CONTEXT] : [DID_CONTEXT, JWK_CONTEXT],
    id: did,
    alsoKnownAs: [baseUrl],
    verificationMethod,
    authentication: authenticates ? verificationMethod.map(({ id }) => id) : [],
  };
}

function isObject(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}
