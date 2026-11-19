### Fixed

- **Three fields the NA sends are typed.** `Readiness.reissue` (records due
  to be signed again by the current NA key), `HealthStatus.contract_bundle`
  (the bundle the NA was built with) and `ExecutorKeyState.role`.
- **`VerifyConsensusParams.validator_public_keys` is required.** It was typed
  optional, and without it the NA answers `400
  missing_validator_public_keys`.

### Upgrading

- **`consensus.verify` needs `validator_public_keys` to compile.** A call
  without it never worked: the NA refuses it. Pass each validator's public
  key by sovereign ID.
