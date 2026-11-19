### Fixed

- **Retries wait for the NA's `Retry-After`.** With `retry: { attempts }`, an
  idempotent request answered `429`, `502`, `503` or `504` was sent again
  after the backoff alone, so each retry of a rate-limited read was another
  refused request (core 1.11.2 limits public reads to 120 a minute and
  answers `Retry-After: 60`). A retry now waits for the backoff or
  `Retry-After`, whichever is longer; so does the read of the NA's key behind
  an admin request, and with several `baseUrls` the wait is the one asked by
  the endpoint the retry goes to. When that endpoint asks for more than 60
  seconds, the request is not retried and the error arrives at once with
  `retryAfterSeconds`. A call with retries can therefore take up to 60
  seconds per attempt.
