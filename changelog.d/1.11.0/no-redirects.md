### Fixed

- **Redirects are not followed.** `fetch` followed a `301`, `302`, `303`,
  `307` or `308`, so a signed admin request (its signature and nonce, and on
  a `307` or `308` its body too) was sent on to the origin the answer named,
  and that origin's answer was returned as the NA's. The NA itself redirects
  a doubled slash, so an ID starting with `/` ended as `401 Invalid admin
  signature`. A redirect now throws `GenesisMeshError` with the code
  `unexpected_redirect`, the status and where it pointed (in a browser the
  status is 0 and the location unknown). It is not retried, and a record an
  outbox was submitting stays pending. `health.endpoints()` reports such an
  endpoint as reachable and not ready.

### Upgrading

- **A base URL that redirects stops working.** If your `baseUrl` relied on a
  redirect (`http` to `https`, a trailing path), set it to the final address.
- **A `fetch` you pass in `ClientOptions.fetch` is called with
  `redirect: 'manual'` and must honour it.** An answer it followed a redirect
  for is refused too.
