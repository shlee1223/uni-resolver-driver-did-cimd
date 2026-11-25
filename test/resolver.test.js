import assert from 'node:assert/strict';
import { test } from 'node:test';
import { FetchError } from '../src/errors.js';
import { computeThumbprint } from '../src/jwk.js';
import { createResolver } from '../src/resolver.js';

const DID = 'did:cimd:example.com:clients:billing';
const BASE_URL = 'https://example.com/clients/billing';
const JWKS_URI = 'https://example.com/clients/billing/jwks.json';
const DID_CONTEXT = 'https://www.w3.org/ns/did/v1';
const JWK_CONTEXT = 'https://w3id.org/security/jwk/v1';
const PRIVATE_KEY_JWT = { token_endpoint_auth_methods_supported: ['private_key_jwt'] };
const KEY = { kty: 'EC', crv: 'P-256', kid: 'key-1', use: 'sig', x: 'f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU', y: 'x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0' };
const OTHER_KEY = { kty: 'OKP', crv: 'Ed25519', x: '11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo' };
const KEY_ID = `${DID}#${computeThumbprint(KEY)}`;

/**
 * Stands in for the network. Keys are "host[:port]path"; a value is a response
 * or an Error to throw. Every request is recorded, with its Accept header.
 */
function network(responses) {
  const requests = [];
  const accepts = [];
  const fetchJson = async ({ host, port, path, accept }) => {
    const key = `${host}${port === null ? '' : `:${port}`}${path}`;
    requests.push(key);
    accepts.push(accept);
    const response = responses[key];
    if (response === undefined) {
      return { status: 404 };
    }
    if (response instanceof Error) {
      throw response;
    }
    return response;
  };
  return { fetchJson, requests, accepts };
}

const ok = (json) => ({ status: 200, json });
const document = (members) => ok({ client_id: BASE_URL, client_name: 'Billing App', ...members });

async function resolveWith(responses, did = DID) {
  const { fetchJson, requests, accepts } = network(responses);
  const result = await createResolver({ fetchJson })(did);
  return { result, requests, accepts };
}

const resolveDocument = async (members) =>
  (await resolveWith({ 'example.com/clients/billing': document(members) })).result;

function assertError(result, type) {
  assert.equal(result.didDocument, null);
  assert.equal(result.didResolutionMetadata.error.type, type);
  assert.equal(typeof result.didResolutionMetadata.error.title, 'string');
  assert.equal(typeof result.didResolutionMetadata.error.detail, 'string');
  assert.deepEqual(result.didDocumentMetadata, {});
}

test('resolves the private_key_jwt example of the specification (section 6.1)', async () => {
  const { result, requests, accepts } = await resolveWith({
    'example.com/clients/billing': document({ jwks_uri: JWKS_URI, ...PRIVATE_KEY_JWT }),
    'example.com/clients/billing/jwks.json': ok({ keys: [KEY] }),
  });
  assert.deepEqual(result, {
    didDocument: {
      '@context': [DID_CONTEXT, JWK_CONTEXT],
      id: DID,
      alsoKnownAs: [BASE_URL],
      verificationMethod: [{ id: KEY_ID, type: 'JsonWebKey', controller: DID, publicKeyJwk: KEY }],
      authentication: [KEY_ID],
    },
    didResolutionMetadata: { contentType: 'application/did+ld+json' },
    didDocumentMetadata: {},
  });
  assert.deepEqual(requests, ['example.com/clients/billing', 'example.com/clients/billing/jwks.json']);
  assert.deepEqual(accepts, [undefined, 'application/jwk-set+json, application/json']);
});

test('resolves the public client example of the specification (section 6.2)', async () => {
  const { result, requests } = await resolveWith({
    'example.com/clients/desktop': ok({
      client_id: 'https://example.com/clients/desktop',
      client_name: 'Desktop App',
      redirect_uris: ['http://127.0.0.1/callback'],
      token_endpoint_auth_methods_supported: ['none'],
    }),
  }, 'did:cimd:example.com:clients:desktop');
  assert.deepEqual(result, {
    didDocument: {
      '@context': [DID_CONTEXT],
      id: 'did:cimd:example.com:clients:desktop',
      alsoKnownAs: ['https://example.com/clients/desktop'],
      verificationMethod: [],
      authentication: [],
    },
    didResolutionMetadata: { contentType: 'application/did+ld+json' },
    didDocumentMetadata: {},
  });
  assert.deepEqual(requests, ['example.com/clients/desktop']);
});

test('resolves keys published inline in jwks without a second fetch', async () => {
  const { result, requests } = await resolveWith({
    'example.com/clients/billing': document({ jwks: { keys: [KEY, OTHER_KEY] }, ...PRIVATE_KEY_JWT }),
  });
  assert.equal(result.didDocument.verificationMethod.length, 2);
  assert.deepEqual(result.didDocument.authentication, result.didDocument.verificationMethod.map(({ id }) => id));
  assert.deepEqual(requests, ['example.com/clients/billing']);
});

const AUTHENTICATING = [
  ['token_endpoint_auth_methods_supported lists private_key_jwt', PRIVATE_KEY_JWT],
  ['private_key_jwt is declared beside none', { token_endpoint_auth_methods_supported: ['none', 'private_key_jwt'] }],
  ['only the singular token_endpoint_auth_method declares it', { token_endpoint_auth_method: 'private_key_jwt' }],
];

for (const [name, members] of AUTHENTICATING) {
  test(`references the keys from authentication when ${name}`, async () => {
    const { didDocument } = await resolveDocument({ jwks: { keys: [KEY] }, ...members });
    assert.deepEqual(didDocument.authentication, [KEY_ID]);
  });
}

const NOT_AUTHENTICATING = [
  ['no client authentication method is declared', {}],
  ['the declared method is none', { token_endpoint_auth_methods_supported: ['none'] }],
  ['only another method is declared', { token_endpoint_auth_methods_supported: ['tls_client_auth'] }],
  ['no method is listed', { token_endpoint_auth_methods_supported: [] }],
  ['the singular property declares none', { token_endpoint_auth_method: 'none' }],
  [
    'the plural property omits private_key_jwt although the singular one names it',
    { token_endpoint_auth_methods_supported: ['none'], token_endpoint_auth_method: 'private_key_jwt' },
  ],
];

for (const [name, members] of NOT_AUTHENTICATING) {
  test(`lists the keys but references them from no relationship when ${name}`, async () => {
    const { didDocument } = await resolveDocument({ jwks: { keys: [KEY] }, ...members });
    assert.deepEqual(didDocument.verificationMethod.map(({ id }) => id), [KEY_ID]);
    assert.deepEqual(didDocument.authentication, []);
  });
}

test('resolves a document that publishes no signature key and does not declare private_key_jwt', async () => {
  for (const members of [{}, { jwks: { keys: [] } }, { jwks: { keys: [{ ...KEY, use: 'enc' }] } }]) {
    const { didDocument } = await resolveDocument(members);
    assert.deepEqual(didDocument['@context'], [DID_CONTEXT]);
    assert.deepEqual(didDocument.verificationMethod, []);
    assert.deepEqual(didDocument.authentication, []);
  }
});

test('assigns no verification relationship other than authentication, and no service', async () => {
  const { didDocument } = await resolveDocument({ jwks: { keys: [KEY] }, ...PRIVATE_KEY_JWT });
  assert.deepEqual(Object.keys(didDocument), ['@context', 'id', 'alsoKnownAs', 'verificationMethod', 'authentication']);
});

test('lists a key published twice once', async () => {
  const { didDocument } = await resolveDocument({
    jwks: { keys: [KEY, { ...KEY, kid: 'key-2' }] },
    ...PRIVATE_KEY_JWT,
  });
  assert.deepEqual(didDocument.verificationMethod.map(({ id }) => id), [KEY_ID]);
  assert.equal(didDocument.verificationMethod[0].publicKeyJwk.kid, 'key-1');
});

test('fetches the port the identifier carries, and compares client_id with it', async () => {
  const did = 'did:cimd:example.com%3A8443:clients:billing';
  const url = 'https://example.com:8443/clients/billing';
  const { result, requests } = await resolveWith(
    { 'example.com:8443/clients/billing': ok({ client_id: url, jwks: { keys: [KEY] } }) },
    did
  );
  assert.equal(result.didDocument.id, did);
  assert.deepEqual(result.didDocument.alsoKnownAs, [url]);
  assert.deepEqual(requests, ['example.com:8443/clients/billing']);
});

test('treats an explicit port 443 as a different client from no port', async () => {
  const { result } = await resolveWith(
    { 'example.com:443/c': ok({ client_id: 'https://example.com/c', jwks: { keys: [KEY] } }) },
    'did:cimd:example.com%3A443:c'
  );
  assertError(result, 'NOT_FOUND');
});

test('passes percent-encoded path segments through unchanged', async () => {
  const { result, requests } = await resolveWith(
    { 'example.com/a%3Ab': ok({ client_id: 'https://example.com/a%3Ab' }) },
    'did:cimd:example.com:a%3Ab'
  );
  assert.deepEqual(result.didDocument.alsoKnownAs, ['https://example.com/a%3Ab']);
  assert.deepEqual(requests, ['example.com/a%3Ab']);
});

test('reports INVALID_DID without touching the network', async () => {
  const { result, requests } = await resolveWith({}, 'did:cimd:Example.com:a');
  assertError(result, 'INVALID_DID');
  assert.deepEqual(requests, []);
});

for (const status of [301, 302, 307, 308, 404, 410, 401, 403, 500, 503, 204]) {
  test(`reports NOT_FOUND, and never a deactivation, when the document URL answers ${status}`, async () => {
    const { result, requests } = await resolveWith({ 'example.com/clients/billing': { status } });
    assertError(result, 'NOT_FOUND');
    assert.deepEqual(requests, ['example.com/clients/billing']);
  });
}

test('reports INTERNAL_ERROR when no HTTP response is obtained', async () => {
  const { result } = await resolveWith({
    'example.com/clients/billing': new FetchError('no complete response within 8000 ms'),
  });
  assertError(result, 'INTERNAL_ERROR');
  assert.match(result.didResolutionMetadata.error.detail, /no complete response/);
});

test('bounds how much of a remote value an error detail repeats', async () => {
  const { result } = await resolveWith({
    'example.com/clients/billing': ok({ client_id: 'x'.repeat(100000), jwks: { keys: [KEY] } }),
  });
  assertError(result, 'NOT_FOUND');
  assert.ok(result.didResolutionMetadata.error.detail.length < 400);
});

const PROFILE_VIOLATIONS = [
  ['the body is not an object', ok(['not', 'an', 'object'])],
  ['client_id is missing', ok({ jwks: { keys: [KEY] } })],
  ['client_id differs from the URL', ok({ client_id: `${BASE_URL}/`, jwks: { keys: [KEY] } })],
  ['client_id differs only in case', ok({ client_id: 'https://EXAMPLE.com/clients/billing', jwks: { keys: [KEY] } })],
  ['both jwks and jwks_uri are present', document({ jwks: { keys: [KEY] }, jwks_uri: JWKS_URI })],
  ['jwks_uri is present next to a null jwks', document({ jwks: null, jwks_uri: JWKS_URI })],
  ['jwks is not a JWK Set', document({ jwks: [KEY] })],
  ['jwks has no keys array', document({ jwks: { keys: KEY } })],
  ['a key carries private key material', document({ jwks: { keys: [{ ...KEY, d: 'private' }] } })],
  ['a key is symmetric', document({ jwks: { keys: [KEY, { kty: 'oct', k: 'c2VjcmV0' }] } })],
  ['private_key_jwt is declared without jwks or jwks_uri', document(PRIVATE_KEY_JWT)],
  ['private_key_jwt is declared and jwks is empty', document({ jwks: { keys: [] }, ...PRIVATE_KEY_JWT })],
  [
    'private_key_jwt is declared and every key is for encryption',
    document({ jwks: { keys: [{ ...KEY, use: 'enc' }] }, ...PRIVATE_KEY_JWT }),
  ],
  [
    'token_endpoint_auth_methods_supported is not an array',
    document({ token_endpoint_auth_methods_supported: 'private_key_jwt' }),
  ],
  [
    'token_endpoint_auth_methods_supported holds something other than strings',
    document({ token_endpoint_auth_methods_supported: ['none', 7] }),
  ],
  ['token_endpoint_auth_method is not a string', document({ token_endpoint_auth_method: ['private_key_jwt'] })],
  ['jwks_uri is on another host', document({ jwks_uri: 'https://keys.example.com/jwks.json' })],
  ['jwks_uri is on a parent domain', document({ jwks_uri: 'https://com/jwks.json' })],
  ['jwks_uri is on another port', document({ jwks_uri: 'https://example.com:8443/jwks.json' })],
  ['jwks_uri is not https', document({ jwks_uri: 'http://example.com/clients/billing/jwks.json' })],
  ['jwks_uri carries credentials', document({ jwks_uri: 'https://user:pw@example.com/jwks.json' })],
  ['jwks_uri is relative', document({ jwks_uri: '/clients/billing/jwks.json' })],
  ['jwks_uri is not a string', document({ jwks_uri: [JWKS_URI] })],
];

for (const [name, response] of PROFILE_VIOLATIONS) {
  test(`reports NOT_FOUND when ${name}`, async () => {
    const { result, requests } = await resolveWith({
      'example.com/clients/billing': response,
      'example.com/clients/billing/jwks.json': ok({ keys: [KEY] }),
    });
    assertError(result, 'NOT_FOUND');
    assert.deepEqual(requests, ['example.com/clients/billing']);
  });
}

test('accepts a jwks_uri that names the default port explicitly', async () => {
  const { result, requests } = await resolveWith({
    'example.com/clients/billing': document({ jwks_uri: 'https://example.com:443/keys?set=1' }),
    'example.com/keys?set=1': ok({ keys: [KEY] }),
  });
  assert.equal(result.didDocument.verificationMethod.length, 1);
  assert.equal(requests[1], 'example.com/keys?set=1');
});

test('fetches jwks_uri on the port of the document', async () => {
  const url = 'https://example.com:8443/c';
  const { result, requests } = await resolveWith(
    {
      'example.com:8443/c': ok({ client_id: url, jwks_uri: 'https://example.com:8443/jwks' }),
      'example.com:8443/jwks': ok({ keys: [KEY] }),
    },
    'did:cimd:example.com%3A8443:c'
  );
  assert.equal(result.didDocument.verificationMethod.length, 1);
  assert.deepEqual(requests, ['example.com:8443/c', 'example.com:8443/jwks']);
});

for (const [name, response] of [
  ['answers 404', { status: 404 }],
  ['redirects', { status: 302 }],
  ['answers 410', { status: 410 }],
  ['is not a JWK Set', ok({ notKeys: [] })],
  ['carries private key material', ok({ keys: [{ ...KEY, d: 'private' }] })],
]) {
  test(`reports NOT_FOUND when jwks_uri ${name}`, async () => {
    const { result } = await resolveWith({
      'example.com/clients/billing': document({ jwks_uri: JWKS_URI }),
      'example.com/clients/billing/jwks.json': response,
    });
    assertError(result, 'NOT_FOUND');
  });
}

test('reports INTERNAL_ERROR, as for the document, when jwks_uri gives no HTTP response', async () => {
  const { result } = await resolveWith({
    'example.com/clients/billing': document({ jwks_uri: JWKS_URI }),
    'example.com/clients/billing/jwks.json': new FetchError('no complete response within 8000 ms'),
  });
  assertError(result, 'INTERNAL_ERROR');
});

test('lets an unexpected failure propagate instead of calling it an error of the DID', async () => {
  await assert.rejects(resolveWith({ 'example.com/clients/billing': new TypeError('bug') }), TypeError);
});
