### Fixed

- **Retries wait for the NA's `Retry-After`.** With `retry: { attempts }`, an
  idempotent request answered `429` or `503` was sent again after the backoff
  alone, so each retry of a rate-limited read was another refused request
  (core 1.11.2 limits public reads to 120 a minute and answers
  `Retry-After: 60`). A retry now waits for the backoff or `Retry-After`,
  whichever is longer. When the NA asks for more than 60 seconds, the request
  is not retried and the error carries `retryAfterSeconds`.
