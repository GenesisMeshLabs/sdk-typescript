### Changed

- **An argument refused in this process is an `InvalidArgumentError`.** A
  page size or position out of range (a `RangeError` since 1.9.0), an
  evaluation without exactly one basis, a waiver's end without the waiver,
  a client without a URL, an admin call without a key and a signer that
  answers with something other than 64 bytes (each a plain `Error`) now throw
  `InvalidArgumentError`, a `GenesisMeshError` with the code
  `invalid_argument` and status 0. Code that tests for `RangeError` must test
  for `InvalidArgumentError`.

### Fixed

- **More arguments are refused with a typed error, before anything is sent.**
  An identifier with a lone surrogate threw `URIError`; a `Date` that holds
  no time threw `RangeError: Invalid time value`; a value that holds itself
  or nests past the stack threw `RangeError: Maximum call stack size
  exceeded`; `evidenceStore.submit(null)` threw `TypeError`. Each is now an
  `InvalidArgumentError`.
- **Client options are checked when the client is built.** A `timeout` of
  `0` failed every request at once as a timeout, and `-1`, `NaN` or `'300'`
  threw from the timer at the first request: a timeout is now a whole number
  of milliseconds, 1 or more. A header whose name or value HTTP cannot carry
  (a line break, a NUL) was reported as a `NetworkError` at every request,
  retried and counted against the endpoint: it is now refused. A seed that is
  not 32 bytes was found at the first signature: it is now refused by the
  constructor and by `seedSigner`. The client keeps its own copy of
  `headers`.
- **Base64 is read as the reference reads it: standard alphabet, padded.** A
  signature or key in the URL-safe alphabet, without padding, or with
  whitespace or other characters around it verified here and not in the
  reference; `verifyBytes` (and so every verifier) now returns false for it.
  A `signingKeyBase64` in such a form signed; it is now refused. Nothing
  could be forged this way: the bytes had to be a valid signature.
