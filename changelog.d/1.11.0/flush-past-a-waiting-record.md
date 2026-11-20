### Fixed

- **One record the NA does not admit yet no longer holds back the evidence
  outbox.** `flushPending` ended its run at the first record that was neither
  admitted nor a dead letter, whatever the failure. A record the NA answered
  with `resource_chain_gap`, `evidence_chain_gap` or
  `evidence_unknown_executor` was tried again whenever it was due, and no
  record behind it, of any resource, was sent by that run. The run now ends
  only when the NA cannot take records now: no answer, an answer that cannot
  be read, a failure in this process, a status that is not a 4xx, or a 4xx
  about the caller or the store rather than the record (`401`, `403`, `404`,
  `408`, `429`). A record the NA answered but did not admit waits with its
  own backoff and holds back only the records that chain from it.
