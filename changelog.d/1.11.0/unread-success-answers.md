### Added

- **`health.readiness({ signed: true })`** signs the read with the client's
  operator key (the read tier is enough). From core 1.11.2 the NA names its
  `instance` and `db_path` only to a signed read.

### Fixed

- **A success answer that is not what the route returns is an error, not a
  result.** When something answered 200 in the NA's place with `null`, a
  list, a string or the NA's error envelope, calls threw `TypeError` from
  inside the SDK; with `{}`, list calls returned `undefined` where a list is
  promised and `resourceHead` an empty object. Such an answer now throws
  `NetworkError` with the code `response_body_unreadable`: an answer that is
  not a JSON object, or an error envelope under a success status, on every
  call; an answer without its list, on every call that answers a list or a
  page (and the pagers over them); a resource head without a position and
  digest; a time token answer without a token; an evaluation answer without
  a decision. Other calls still read an object that merely lacks the route's
  fields (`{}`) as it is.
- **`health.readiness()` is ready only on the NA's own answer.** Any 200 body
  was reported as ready; one without the `database` and `signing_key` checks
  is now an unreadable answer, and `health.endpoints()` reports such an
  endpoint as reachable and not ready.

### Upgrading

- **A test double for `/readyz` needs the checks.** `readiness()` throws on a
  200 that lacks `database` and `signing_key`, such as a stub answering
  `{ "status": "ready" }` (or an NA older than v0.60).
