### Fixed

- **A `Date`, `Map`, `Set` or other built-in object in a request or record is
  refused, not written as `{}`.** The canonical form writes an object by its
  own keys. A built-in that keeps its content elsewhere came out as `{}` (a
  `Date`, `Map`, `Set`, `RegExp`, `Error`, boxed number) or as a map of
  indexes (a typed array, a `Buffer`, a boxed string), in the body and in the
  signature alike: the NA issued an attestation whose claims held `{}` and
  admitted evidence whose `execution_parameters` held `{}`. Such a value now
  throws `StrictJsonError` (`invalid_json`) before anything is signed or
  sent, on signed and unsigned requests. Plain objects and class instances
  with their own fields are written as before.
- **A governed action that reports such a value keeps its record.** The
  field is dropped by name (`MetadataRefusedError.dropped`), as a field the
  secret guard refuses is, also for a non-finite number or a function.

### Upgrading

- **Pass dates as strings in free-form fields.** Code that put a `Date`, a
  `Map`, a `Set`, a typed array or a `Buffer` into claims, parameters,
  metadata or a context now gets a `StrictJsonError` where the value went out
  as `{}` or an index map before. Use `date.toISOString()`, and plain objects
  and arrays for the rest. Fields the SDK documents as taking a `Date`
  (a grant's `valid_until`, `executed_at`, `now`) are unchanged.
- **`checkMetadataOnly` and `withoutRefusedMetadata` throw `StrictJsonError`
  for such a value**, where they sized or passed it as `{}`. The signature
  verifiers (`verifyPolicySignature` and the like) still answer `false` for a
  hand-built record that holds one.
