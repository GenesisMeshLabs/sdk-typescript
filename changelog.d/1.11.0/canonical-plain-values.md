### Fixed

- **A `Date`, `Map`, `Set` or class instance in a signed value is refused,
  not written as `{}`.** The canonical form wrote an object by its own keys,
  so a `Date` in a free-form field (an attestation's `claims`, execution
  `execution_parameters`, a policy's `valid_from`) was sent and signed as
  `{}`: the NA issued the attestation and admitted the evidence with the
  value lost. Such a value now throws `StrictJsonError` (`invalid_json`)
  before anything is signed.

### Upgrading

- **Pass dates as strings in free-form fields.** Code that put a `Date` (or a
  `Map`, a `Set`, a typed array, a class instance) into claims, parameters,
  metadata or a context now gets a `StrictJsonError` where the value was
  silently dropped before. Use `date.toISOString()`, and plain objects and
  arrays for the rest. Fields the SDK documents as taking a `Date`
  (`valid_until` of a grant, `executed_at`, `now`) are unchanged.
