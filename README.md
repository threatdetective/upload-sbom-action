# Upload SBOM to Threat Detective

[![CI](https://github.com/threatdetective/upload-sbom-action/actions/workflows/test.yml/badge.svg)](https://github.com/threatdetective/upload-sbom-action/actions/workflows/test.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

A GitHub Action that uploads a [CycloneDX](https://cyclonedx.org/) SBOM to [Threat Detective](https://threatdetectivehq.com) — SBOM compliance and vulnerability monitoring for medical devices. Upload once from CI and Threat Detective handles validation, CVE matching, and regulatory-ready evidence for FDA and EU submissions.

## Prerequisites

1. **Set up a CI integration** in your Threat Detective project at **Project → Settings → CI integrations**. Select "GitHub Actions" as the provider and configure the subject filter to match your repository.

2. **Grant OIDC permissions** in your workflow:

   ```yaml
   permissions:
     id-token: write   # required — lets the action request an OIDC token
     contents: read    # needed by actions/checkout, not by this action
   ```

   > **Without `id-token: write`, the action will fail.** This permission tells GitHub's runner to issue a short-lived JWT (typically valid for 5 minutes) that Threat Detective verifies — no API keys or secrets are needed.

## Quick Start

```yaml
- name: Upload SBOM
  uses: threatdetective/upload-sbom-action@v1
  with:
    project-id: ${{ vars.TD_PROJECT_ID }}
    sbom-file: sbom.json
```

## Inputs

| Input | Required | Default | Description |
|-------|----------|---------|-------------|
| `project-id` | Yes | — | Numeric ID of your Threat Detective project |
| `sbom-file` | Yes | — | Path to CycloneDX JSON SBOM file, inside the workspace (max 50 MB) |
| `api-url` | No | `https://eu.threatdetectivehq.com` | Threat Detective API base URL (must be HTTPS) |
| `software-item-name` | No | _(from SBOM)_ | Override the target software item name |
| `version` | No | _(from SBOM)_ | Override the version label |
| `auto-create` | No | `true` | Create the software item if it does not exist |
| `audience` | No | _(origin of `api-url`)_ | **Deprecated; will be removed in `v2`.** OIDC audience claim. Threat Detective expects the origin of `api-url`, which is the default, so leave this unset |
| `wait-for-completion` | No | `false` | Poll the import status until processing completes |
| `poll-timeout` | No | `120` | Maximum seconds to wait for import completion (1–21600) |

## Outputs

| Output | Description |
|--------|-------------|
| `status` | Import status: `queued`, `existing`, `completed`, or `failed`. Stays `queued` if waiting timed out |
| `import-id` | Import job ID (when queued) |
| `software-item-version-id` | ID of the created or matched software item version |
| `software-item-name` | Name of the software item |
| `version` | Version created or matched |
| `component-count` | Number of components imported |

## Examples

### Minimal — upload on push to main

```yaml
name: SBOM Upload

on:
  push:
    branches: [main]

permissions:
  id-token: write
  contents: read

jobs:
  upload-sbom:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7

      - name: Generate SBOM
        uses: anchore/sbom-action@v0
        with:
          format: cyclonedx-json
          output-file: sbom.json

      - name: Upload SBOM
        uses: threatdetective/upload-sbom-action@v1
        with:
          project-id: ${{ vars.TD_PROJECT_ID }}
          sbom-file: sbom.json
```

### All options — wait for completion

```yaml
- name: Upload SBOM
  id: sbom
  uses: threatdetective/upload-sbom-action@v1
  with:
    project-id: ${{ vars.TD_PROJECT_ID }}
    sbom-file: sbom.json
    software-item-name: my-app
    version: ${{ github.ref_name }}
    auto-create: true
    wait-for-completion: true
    poll-timeout: 180

- name: Show results
  env:
    STATUS: ${{ steps.sbom.outputs.status }}
    COMPONENTS: ${{ steps.sbom.outputs.component-count }}
    VERSION_ID: ${{ steps.sbom.outputs.software-item-version-id }}
  run: |
    echo "Status: ${STATUS}"
    echo "Components: ${COMPONENTS}"
    echo "Version ID: ${VERSION_ID}"
```

### Docker build with SBOM

```yaml
name: Build and Upload SBOM

on:
  push:
    branches: [main]

permissions:
  id-token: write
  contents: read

jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7

      - name: Build Docker image
        run: docker build -t myapp:latest .

      - name: Generate SBOM from image
        uses: anchore/sbom-action@v0
        with:
          image: myapp:latest
          format: cyclonedx-json
          output-file: sbom.json

      - name: Upload SBOM
        uses: threatdetective/upload-sbom-action@v1
        with:
          project-id: ${{ vars.TD_PROJECT_ID }}
          sbom-file: sbom.json
          software-item-name: myapp
          version: ${{ github.sha }}
```

### Release workflow — upload on publish

```yaml
name: Release SBOM

on:
  release:
    types: [published]

permissions:
  id-token: write
  contents: read

jobs:
  upload-sbom:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7

      - name: Generate SBOM
        uses: anchore/sbom-action@v0
        with:
          format: cyclonedx-json
          output-file: sbom.json

      - name: Upload SBOM
        uses: threatdetective/upload-sbom-action@v1
        with:
          project-id: ${{ vars.TD_PROJECT_ID }}
          sbom-file: sbom.json
          version: ${{ github.event.release.tag_name }}
          wait-for-completion: true
```

## Troubleshooting

| Error | Cause | Fix |
|-------|-------|-----|
| Failed to acquire OIDC token | Missing workflow permission | Add `permissions: id-token: write` to your workflow or job |
| No trust policy matches this token | No matching trust policy | Create one at Project → Settings → CI integrations |
| The matching trust policy is disabled | Policy exists but is disabled | Enable it in your project settings |
| Repository not allowed | Subject filter mismatch | Update the subject filter to include your repository (e.g. `repo:org/repo:*`) |
| OIDC audience does not match | Audience mismatch | Remove the `audience` input so the action uses the origin of `api-url`, and check `api-url` points at your Threat Detective instance |
| OIDC token has expired | Token expired before upload | The token is requested when the action starts, so this usually means a clock or network problem; re-run the job |
| Invalid SBOM | Bad file format | Ensure the file is valid CycloneDX JSON with `bomFormat: "CycloneDX"`. The server's explanation is shown after the error |
| Rate limit exceeded | Too many uploads | The action retries twice before failing. Stagger your CI pipelines or reduce upload frequency |
| Refusing to send that token to another server | `audience` names Threat Detective but `api-url` is another host | Remove the `audience` input |
| Upload failed: … was redirected | `api-url` points at a URL that redirects | Use the final HTTPS URL; redirects are never followed |
| Upload failed: … fetch failed: … | Network, DNS, TLS or proxy problem | The text after `fetch failed:` is the cause. Behind a proxy, set `HTTPS_PROXY` on the runner |
| Could not check the import status | The upload worked but the status check was refused | Check the trust policy; the import result is in the Threat Detective dashboard |
| Threat Detective rejected the credentials (HTTP 401) | The token was not accepted. The API gives no further reason | Check in this order: the audience (remove the `audience` input and make sure `api-url` is your instance), then `project-id`, then that a CI integration exists for this repository at Project → Settings → CI integrations |
| Upload failed (HTTP 403), ending in a code such as `(pull_request_run)` or `(ref_not_protected)` | The CI integration trusts this repository but does not accept this run | The message says why and what to change: for example run the upload from a protected branch or tag, use the environment the integration names, or ask an organisation admin to change "Which runs may upload" |
| project-id must be the numeric ID | `project-id` is not a number | Use the project's numeric ID |

## How It Works

1. The action validates its inputs and reads the SBOM file. Nothing is requested from GitHub or sent anywhere until this passes.
2. It requests a short-lived OIDC JWT from the runner's token endpoint, for the origin of `api-url`. This is the request `@actions/core.getIDToken()` makes, made directly so that it can be given a deadline and cancelled.
3. It uploads the SBOM file to the Threat Detective API with the JWT as a Bearer token. An upload the server reports it was too busy to accept (HTTP 429 or 503) is retried up to twice.
4. Threat Detective verifies the JWT signature against GitHub's JWKS endpoint and checks it against your trust policy (audience, subject filter, claim conditions).
5. If `wait-for-completion` is enabled, the action polls the import status endpoint until processing completes or the timeout is reached. If the token expires during a long wait, a fresh one is requested.
6. A job summary table is written with the upload results.

No long-lived secrets are stored or configured — authentication relies on a short-lived GitHub OIDC token, which is transmitted to Threat Detective as a Bearer token over HTTPS and expires within minutes.

### Proxies and private certificate authorities

On self-hosted runners behind a proxy, the action honours `HTTPS_PROXY` and `NO_PROXY` for both the token request and the upload. To trust a private certificate authority, set `NODE_EXTRA_CA_CERTS` on the runner.

## Security

- **HTTPS only**: The `api-url` input must use HTTPS, and may not contain credentials or a query string. The action refuses to send OIDC tokens over plaintext HTTP.
- **Token bound to its destination**: The token is requested for the origin of `api-url`, so it is only valid at the server it is sent to. A Threat Detective audience set through the deprecated `audience` input is refused for any other host. Pointing `api-url` away from `threatdetectivehq.com` logs a warning.
- **No redirects**: Redirects are never followed, so neither the token nor the SBOM can be forwarded to another host.
- **Workspace confinement**: The `sbom-file` path is restricted to the GitHub Actions workspace directory (symlinks are resolved first), preventing path traversal on self-hosted runners. It must be a regular file.
- **Token masking**: The OIDC token is masked from workflow logs via `core.setSecret()`.
- **Untrusted responses**: API responses are validated before use, and any server-supplied text is stripped of control characters before it is logged, so a response cannot inject workflow commands.
- **Bounded requests**: Every API request has a deadline that covers the whole exchange including the response body (120 seconds for the upload, 30 seconds per status check), and response bodies are capped at 1 MB.
- **Pinning**: For production workflows, pin this action to the full commit SHA of a release rather than a mutable tag. The SHA of each release is shown on the [releases page](https://github.com/threatdetective/upload-sbom-action/releases):

  ```yaml
  - uses: threatdetective/upload-sbom-action@<full-commit-sha> # v1.1.0
  ```

See [SECURITY.md](SECURITY.md) for how to report a vulnerability.

## Development

Requires Node.js 24.

```bash
npm ci --ignore-scripts
npm run all        # format check, build dist/, type check and run every test
```

- `npm test` runs the unit tests and the end-to-end tests. The end-to-end tests execute the bundled `dist/index.js` against a local mock of GitHub's OIDC endpoint and the Threat Detective API (this needs `openssl` to create a throwaway certificate), so run `npm run build` first after changing `src/`.
- `dist/` is committed because GitHub runs it directly. CI fails if it does not match what the source builds to.
- The **Integration Test** workflow additionally uploads a test SBOM to the production API on every push and same-repository pull request.

Releases are described in [RELEASING.md](RELEASING.md).

## License

[MIT](LICENSE)
