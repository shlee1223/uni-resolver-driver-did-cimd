# Changelog

## 0.2.0 (2026-11-26)

Implements version 0.3 of the `did:cimd` method specification, which profiles CIMD draft-03.
Resolution results change for existing identifiers.

- A `410` from the document URL is `NOT_FOUND`. The method has no deactivation, and
  `didDocumentMetadata.deactivated` is never set.
- The DID document has no `service` entry.
- Keys are referenced from `authentication` only when the document declares `private_key_jwt`, read
  from `token_endpoint_auth_methods_supported`, then `token_endpoint_auth_method`, then `none`.
  Otherwise they are listed in `verificationMethod` and referenced from no relationship.
- A key set that yields no signature key resolves to a document with empty `verificationMethod`
  and `authentication`, as a document that carries neither `jwks` nor `jwks_uri` already did.
  Version 0.1.0 answered `NOT_FOUND` for it. A document that declares `private_key_jwt` and yields
  no key is `NOT_FOUND`, whether or not it carries a key set.
- A key set that carries private or symmetric key material is `NOT_FOUND`. Version 0.1.0 stripped
  the material and continued.
- Verification methods have the type `JsonWebKey`, with the context
  `https://w3id.org/security/jwk/v1`, in place of `JsonWebKey2020`.
- A fetch that obtains no HTTP response is `INTERNAL_ERROR` (HTTP 500), for the document and for
  `jwks_uri` alike. Version 0.1.0 answered `NOT_FOUND`. A `200` response that is not JSON or exceeds
  the size limit remains `NOT_FOUND`.
- `jwks_uri` is requested with `Accept: application/jwk-set+json, application/json`.

## 0.1.0 (2026-10-13)

First version. Implements the Read operation of the `did:cimd` method specification.
