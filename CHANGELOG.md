# Changelog

Notable changes to this action, newest first. The entry for a version is
used as its GitHub release notes.

## 1.1.0

### Action required for some workflows

- **The default `audience` is now the origin of `api-url`** rather than
  always `https://eu.threatdetectivehq.com`. With the default `api-url`
  nothing changes. With another `api-url` the token is requested for that
  server, which is the audience Threat Detective expects (#19).
- **The `audience` input is deprecated** and will be removed in `v2`.
  Workflows that set it keep working, with one exception: a Threat
  Detective audience is refused when `api-url` is not a
  `threatdetectivehq.com` host.
- **`project-id` must be a number**, which every Threat Detective project
  ID is. Other values are rejected before a token is requested.
- **`poll-timeout` must be a whole number of seconds from 1 to 21600.**
  Values such as `120s` were previously read as `120` and are now rejected.
- **`api-url` may not contain credentials, a query string or a fragment.**

### Security

- Redirects are no longer followed, so the SBOM cannot be forwarded to
  another host or to plain HTTP.
- Text returned by the API is stripped of control characters and legacy
  `##[command]` markers before it is logged, so a response cannot inject
  workflow commands.
- API responses are validated before use.
- The SBOM file must be a regular file and is validated through a single
  open file descriptor.
- Updated the bundled `undici` to 6.29.2.

### Fixed

- A response that stalled after its headers could hang the step until the
  job timed out. Request deadlines now cover the whole response.
- A successful upload could be reported as a failure when the response
  had `null` optional fields, or when the job summary could not be
  written.
- A response without a status was logged as "queued" before the step
  crashed; it is now a clear error.
- While waiting for completion, authorisation and not-found errors were
  retried until the timeout and reported as a timeout. They now fail
  immediately with the real reason.
- A single network error while waiting for completion failed the step.
  Network errors and 5xx responses are now retried until the timeout.
- An unknown error code such as `constructor` printed a JavaScript
  function instead of the error.
- A token request that stalled could hang the step. Token requests now
  have a deadline, and a refresh made while waiting for completion is
  cancelled when `poll-timeout` runs out.

### Added

- Proxy support: the upload honours `HTTPS_PROXY` and `NO_PROXY`.
- Uploads the server was too busy to accept (HTTP 429 or 503) are retried
  up to twice.
- When waiting for completion outlasts the OIDC token, a fresh token is
  requested.
- Error messages include the server's explanation (for example which part
  of an SBOM is invalid) and the underlying cause of network failures.
- When the CI integration refuses a run from a trusted repository (for
  example a pull request run, or a branch that is not protected), the
  reason the API gives is printed with its code (#19).
- The message for a rejected token (HTTP 401) lists what to check,
  starting with the audience, and settings paths use the new
  **Project → Settings → CI integrations** name.
- An empty `api-url`, `audience` or `poll-timeout` falls back to its
  default, so an unset `vars.*` expression no longer fails the step.
- `dist/licenses.txt` lists the licences of bundled dependencies.

### Changed

- The upload timeout is now 120 seconds (was 30).

## 1.0.2

- Updated the action description for medical device SBOM compliance.

## 1.0.1

- Documentation and marketplace description changes only.

## 1.0.0

- Initial release.
