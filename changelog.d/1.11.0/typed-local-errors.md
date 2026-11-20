### Changed

- **An argument refused in this process is an `InvalidArgumentError`**, a
  `GenesisMeshError` with the code `invalid_argument` and status 0. It
  replaces the `RangeError` thrown since 1.9.0 for a page size or position
  out of range and by `naRecordRefusal` for a kind without a vouching
  horizon, and the plain `Error` of these refusals: an evaluation without
  exactly one basis, a waiver's end without the waiver, `resource_id` without
  `resource_action` (or the reverse) in a record, a break-glass or rotation
  request missing or contradicting its resource, a `GrantHolder` without its
  grant, a time token request without the bearer's signer, a data access
  intent without a positive lifetime, anchors that are not anchors, a client
  without a URL, an admin call without a key, and a signer that answers with
  something other than 64 bytes. Code that tests for `RangeError` must test
  for `InvalidArgumentError`.
- **A refusal of a method that returns a promise is a rejection.** For a bad
  identifier, `attestation.get`, `getStatus` and `revoke`, `grants.getGrant`,
  `listGrantUses`, `revokeGrant` and `issueGrant`, `policy.history`, and
  `evidenceStore.review`, `decideReview`, `vendorHistory` and
  `judgeObservation` threw before returning a promise, which `.catch()` does
  not see.
- **A header value with a line break, a NUL or another control character
  inside is refused by the constructor.** So is a `headers` that is not a
  plain object (text, a `Map`, a `Headers`), which sent wrong headers or
  none. Whitespace around a value, a trailing line break included, is still
  taken: `fetch` strips it.

### Fixed

- **More arguments are refused with a typed error, before anything is sent.**
  An identifier with a lone surrogate threw `URIError`; a `Date` that holds
  no time threw `RangeError: Invalid time value`; a value that holds itself
  or nests past the stack threw `RangeError: Maximum call stack size
  exceeded` from `canonicalJson`, `canonicalJsonUnescaped` and
  `jsonUtf8Size`; `evidenceStore.submit(null)` threw `TypeError`. Each is
  now an `InvalidArgumentError`. (A recorder still reports metadata that
  holds itself as `StrictJsonError` `invalid_json`.)
- **Client options are checked when the client is built.** A `timeout` of
  `0` failed every request at once as a timeout, `-1`, `NaN` or `'300'`
  threw from the timer at the first request, and one of 2^31 or more fired
  after 1 ms: a timeout is now a whole number of milliseconds from 1 to
  2147483647. A header or key ID that HTTP cannot carry was reported as a
  `NetworkError` at every request, retried and counted against the endpoint,
  with nothing sent: it is now refused. A seed that is not 32 bytes was found
  at the first signature: it is now refused by the constructor and by
  `seedSigner`, and so is a seed that is not standard, padded base64 (trim
  what you read from a file). The client keeps its own copy of `headers`.
- **A signature or key is read as the reference reads it.** `Buffer.from`
  took the URL-safe alphabet and base64 without its padding, which the
  reference refuses, so such a signature verified here and not there.
  `verifyBytes`, and so every verifier, now reads base64 as Python's
  `b64decode` does: characters outside the standard alphabet are skipped,
  reading ends at complete padding, and data without its padding is refused.
  A record the NA admitted with whitespace in its signature still verifies.
  Nothing could be forged either way: the bytes had to be a valid signature.
