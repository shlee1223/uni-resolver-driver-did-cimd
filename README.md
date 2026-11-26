# Universal Resolver driver: did:cimd

A [Universal Resolver](https://github.com/decentralized-identity/universal-resolver) driver for the
[`did:cimd` method](https://github.com/shlee1223/did-method-cimd/blob/main/did-method-cimd.md).

> `did:cimd` is an independent work. It is not part of, affiliated with, or endorsed by the OAuth
> Client ID Metadata Document Internet-Draft, its authors, or the IETF OAuth Working Group.

A `did:cimd` identifier names an OAuth client by its Client ID Metadata Document (CIMD). The driver
fetches that document over HTTPS, checks it against the method's profile, and derives the DID
document from it. It keeps no state and needs no configuration.

This version implements version 0.3 of the method specification, which profiles
[draft-ietf-oauth-client-id-metadata-document-03](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-client-id-metadata-document-03).

## Run

```bash
docker run --rm -p 8080:8080 ghcr.io/shlee1223/uni-resolver-driver-did-cimd:0.2.0
```

or from source, with Node.js 22 or later:

```bash
npm start
```

To build the image yourself:

```bash
docker build -t uni-resolver-driver-did-cimd .
docker run --rm -p 8080:8080 uni-resolver-driver-did-cimd
```

`PORT` selects the listening port (default 8080). There are no other settings.

## Resolve

```bash
curl -H 'Accept: application/did-resolution' \
  http://localhost:8080/1.0/identifiers/did:cimd:shlee1223.github.io:did-cimd-examples:client.json
```

Test identifiers, as registered in the Universal Resolver:

| DID | Keys |
|---|---|
| `did:cimd:shlee1223.github.io:did-cimd-examples:client.json` | referenced through `jwks_uri` |
| `did:cimd:shlee1223.github.io:did-cimd-examples:client-inline.json` | inline in `jwks` |

The documents are published from [shlee1223/shlee1223.github.io](https://github.com/shlee1223/shlee1223.github.io).
A weekly workflow resolves both and fails when one stops resolving; `npm run check:live` does the
same locally.

## Interface

`GET /1.0/identifiers/<did>` is the only route.

| `Accept` | Response body |
|---|---|
| `application/did-resolution` | DID resolution result |
| `application/did+ld+json`, `application/ld+json`, `application/did+json`, `application/did`, `application/json`, `*/*`, or absent | the DID document; the resolution result when there is none |
| anything else | `406` |

| Outcome | Status | `didResolutionMetadata.error.type` |
|---|---|---|
| Resolved | 200 | |
| Identifier violates the grammar or canonical form | 400 | `INVALID_DID` |
| The server answered with anything other than `200`, or with a document outside the profile | 404 | `NOT_FOUND` |
| No acceptable representation | 406 | `REPRESENTATION_NOT_SUPPORTED` |
| No HTTP response (no usable address, connection failure, timeout), or a driver failure | 500 | `INTERNAL_ERROR` |

The method has no deactivation. A `410` from the document URL is `NOT_FOUND` like any other status,
and `didDocumentMetadata` is always empty.

`error.detail` states the specific reason, for example
`client_id "https://a.example/x" does not equal the document URL https://b.example/x`.

A port is written as `%3A`, as in `did:cimd:example.com%3A8443:clients:billing`, and must reach the
driver undecoded.

## How the method's rules are applied

- **Fetching.** Requests go to DNS names over HTTPS only. Every address a name resolves to must be
  a public one, and the connection is made to the addresses that were checked, so a second DNS
  answer cannot redirect it. Private, loopback, link-local and other special-purpose ranges are
  refused. Redirects are never followed, for the document and for `jwks_uri` alike.
- **Limits.** One fetch has 8 seconds and 256 KiB. Nothing is cached.
- **Profile.** `client_id` must equal the document URL character for character. At most one of
  `jwks` and `jwks_uri` may be present. `jwks_uri` must be on the document's HTTPS origin, and is
  requested with `Accept: application/jwk-set+json, application/json`.
- **Keys.** A key set that carries private or symmetric key material in any key does not resolve.
  A key is kept unless `use` is something other than `sig`, `key_ops` lacks `verify`, or a member
  its `kty` requires is missing. `EC`, `OKP` and `RSA` keys are supported; other key types are
  discarded. A key published twice is listed once.
- **Client authentication method.** The declared methods are `token_endpoint_auth_methods_supported`
  if present, otherwise `token_endpoint_auth_method` if present, otherwise `none`.
- **DID document.** `id`, `alsoKnownAs` (the Client Identifier URL), `verificationMethod` and
  `authentication`, with no `service`. Each key becomes a `JsonWebKey` verification method whose
  fragment is the key's RFC 7638 thumbprint. The keys are referenced from `authentication` only when
  the document declares `private_key_jwt`; a document that declares it and yields no key does not
  resolve. A client that publishes no key resolves to a document with both arrays empty.

## Troubleshooting

| Symptom | Cause |
|---|---|
| `INTERNAL_ERROR`, detail `... does not resolve to a public address` | The host does not exist, or is internal or loopback. The driver log says which. |
| `INTERNAL_ERROR`, detail `no complete response within ...` | The origin did not answer in time. The failure is transient and says nothing about the DID. |
| `NOT_FOUND`, detail `... answered 301; redirects are not followed` | The document moved. Use the DID of the URL that serves it directly. |
| `NOT_FOUND`, detail `client_id ... does not equal the document URL` | The DID was derived from a URL other than the document's `client_id`. |
| `NOT_FOUND`, detail `the document declares private_key_jwt but publishes no key ...` | The client declares key-based authentication without a usable signature key. |
| `NOT_FOUND`, detail `the JWK Set carries private or symmetric key material` | The key set publishes something it should not. The driver does not strip it and continue. |
| Resolved, with empty `verificationMethod` and `authentication` | A public client. The document names the client and authenticates nothing. |
| Resolved, with keys listed but an empty `authentication` | The document does not declare `private_key_jwt`. |
| `INVALID_DID` for an identifier with a port | The port separator must be `%3A`, uppercase, and must reach the driver undecoded. |

The driver logs one line per request to standard output, with the reason when resolution fails.

## Develop

```bash
npm test
```

The tests use Node's built-in test runner. They need no network access and no dependencies.

## Release

1. Update `version` in `package.json`, the version in this file, and `CHANGELOG.md`.
2. Tag the commit `v<version>` and push the tag. The workflow tests, builds for `linux/amd64` and
   `linux/arm64`, and publishes `ghcr.io/<owner>/uni-resolver-driver-did-cimd:<version>`.
3. Open a pull request on the Universal Resolver that raises the image version.

## License

[Apache License 2.0](./LICENSE)
