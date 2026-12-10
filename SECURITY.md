# Security Policy

## Supported Versions

Only the latest release of this action is supported. Pin to the `v1`
major tag to receive security fixes automatically, or pin to a commit
SHA and update it when new releases are published.

## Reporting a Vulnerability

Please report vulnerabilities privately via
[GitHub private vulnerability reporting](https://github.com/threatdetective/upload-sbom-action/security/advisories/new)
— do **not** open a public issue for security reports.

We will acknowledge reports within 3 business days.

## Security Design Notes

### What the action trusts

- **Workflow inputs are validated, not trusted.** `project-id` must
  be a number because it becomes a URL path segment; `api-url` must be HTTPS without credentials or a query string.
- **The API response is untrusted.** It is validated before use, and
  server-supplied text is stripped of control characters before it is
  logged so it cannot inject workflow commands. This matters because
  names and versions originate in the SBOM, which may be derived from
  content the workflow author does not control.

### The OIDC token

- Authentication uses short-lived GitHub OIDC tokens only; the action
  stores no long-lived credentials.
- The token is masked from workflow logs and is only ever sent over
  HTTPS.
- Every token request has a deadline. A refresh made while waiting for
  an import is cancelled when `poll-timeout` runs out.
- The token is requested for the origin of `api-url`, so it is only
  valid at the server it is sent to. A Threat Detective audience set
  through the deprecated `audience` input is refused for any other host,
  so a third-party server never receives a token it could replay against
  Threat Detective.
- Redirects are never followed.

### The SBOM file

- The `sbom-file` path is confined to the workflow workspace (symlinks
  are resolved before the check). The file is opened once and validated
  through that descriptor, and must be a regular file of at most 50 MB.

### Availability

- Every API request has a deadline covering the whole exchange, including
  the response body, and response bodies are capped at 1 MB.

### Supply chain

- All third-party GitHub Actions used by this repository's workflows
  are pinned to commit SHAs, and npm dependencies are locked via
  `package-lock.json`.
- CI installs dependencies with `--ignore-scripts`, verifies registry
  signatures, and fails if the committed `dist/` differs from what the
  source builds to.
- The workflow that can mint OIDC tokens (the integration test) installs
  no dependencies; it runs only the committed bundle.
- Releases are cut by a workflow that re-runs CI on the exact commit
  being released; see [RELEASING.md](RELEASING.md).
