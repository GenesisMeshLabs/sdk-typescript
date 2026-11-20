### Added

- **`health.readiness({ signed: true })`** signs the read with the client's
  operator key (the read tier is enough). From core 1.11.2 the NA names its
  `instance` and `db_path` only to a signed read.

### Fixed

- **A success answer that is not what the route returns is an error, not a
  result.** When something answered 200 in the NA's place with `null`, a
  list, a string, `{}` or the NA's error envelope, calls threw `TypeError`
  from inside the SDK, or returned `undefined` where a list is promised, or
  an empty object as a resource head. Such an answer now throws
  `NetworkError` with the code `response_body_unreadable`: an answer that is
  not a JSON object, an error envelope under a success status, an answer
  without the list the route returns, a resource head without a position and
  digest, or a time token answer without a token.
- **`health.readiness()` is ready only on the NA's own answer.** Any 200 body
  was reported as ready; one without the `database` and `signing_key` checks
  is now an unreadable answer, and `health.endpoints()` reports such an
  endpoint as not ready.
