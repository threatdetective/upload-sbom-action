import { HttpError, HttpResponse, RequestFn } from "./http";
import { SbomFile } from "./sbom";
import { ActionError, describeError, sanitizeForLog } from "./text";

export const UPLOAD_TIMEOUT_MS = 120_000;
export const POLL_REQUEST_TIMEOUT_MS = 30_000;
export const POLL_INTERVAL_MS = 5_000;
export const MAX_UPLOAD_ATTEMPTS = 3;
export const MAX_RETRY_AFTER_SECONDS = 60;

const IMPORT_ID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export interface UploadResult {
  status: "queued" | "existing";
  importId?: string;
  softwareItemName?: string;
  version?: string;
  componentCount?: number;
  softwareItemVersionId?: string;
  message?: string;
}

export interface ImportStatus {
  status: "queued" | "processing" | "completed" | "failed";
  componentCount?: number;
  softwareItemVersionId?: string;
  errorMessages: string[];
}

export type PollResult =
  { outcome: "finished"; status: ImportStatus } | { outcome: "timeout" };

/** Side effects of the API layer, injectable so the logic can be tested. */
export interface ApiDeps {
  request: RequestFn;
  sleep: (ms: number) => Promise<void>;
  now: () => number;
  info: (message: string) => void;
  warning: (message: string) => void;
}

// A Map rather than an object literal: an error code such as "constructor"
// must not resolve to something inherited from Object.prototype.
const ERROR_MESSAGES = new Map<string, string>([
  [
    "missing_token",
    "Internal error — OIDC token was not sent correctly. Please report this as a bug.",
  ],
  [
    "invalid_format",
    "Internal error — Authorization header was malformed. Please report this as a bug.",
  ],
  [
    "decode_error",
    "OIDC token could not be decoded. The token may be corrupted.",
  ],
  [
    "signature_invalid",
    "OIDC token signature verification failed. Ensure your trust policy issuer URL is correct.",
  ],
  [
    "token_expired",
    "OIDC token has expired. This may happen if earlier workflow steps took too long.",
  ],
  [
    "unauthorized",
    "Threat Detective rejected the credentials. Check, in this order: " +
      "(1) the audience: remove the audience input so it defaults to the " +
      "origin of api-url, and make sure api-url is your Threat Detective " +
      "instance; (2) the project-id input; (3) that a CI integration for " +
      "this repository exists at Project → Settings → CI integrations.",
  ],
  [
    "no_matching_policy",
    "No trust policy matches this token. Configure one at Project → Settings → CI integrations.",
  ],
  [
    "policy_disabled",
    "The matching trust policy is disabled. Enable it at Project → Settings → CI integrations.",
  ],
  [
    "insufficient_scope",
    'Trust policy does not allow SBOM uploads. Add "sbom:upload" to allowed scopes.',
  ],
  [
    "audience_mismatch",
    "OIDC audience does not match. Remove the audience input so it defaults to the origin of api-url, and make sure api-url is your Threat Detective instance.",
  ],
  [
    "subject_mismatch",
    "Repository not allowed by the trust policy subject filter. Update the filter at Project → Settings → CI integrations.",
  ],
  [
    "claims_mismatch",
    "Token claims do not satisfy the trust policy conditions. Check claim_conditions in your trust policy.",
  ],
  [
    "validation_error",
    "Invalid SBOM — ensure the file is valid CycloneDX JSON format.",
  ],
  [
    "rate_limited",
    "Rate limit exceeded. Re-run the workflow, or stagger your CI pipelines.",
  ],
  [
    "jwks_error",
    "Failed to fetch OIDC signing keys from the identity provider. This is usually a transient error — retry the workflow.",
  ],
  ["not_found", "Resource not found. Check your project-id input."],
]);

// Reasons the API gives for refusing a run from a repository it trusts
// (HTTP 403). The server's own sentence says what to do and is printed as
// it is; the text here is used only when the server sends none.
const REFUSAL_MESSAGES = new Map<string, string>([
  [
    "ref_not_protected",
    "This run is not on a protected branch or tag, and the CI integration accepts uploads only from those.",
  ],
  [
    "pull_request_run",
    "This run is for a pull request, and the CI integration accepts uploads only from runs on protected branches and tags.",
  ],
  [
    "environment_missing",
    "This job is not in an environment, and the CI integration accepts uploads only from jobs in the environment it names.",
  ],
  [
    "environment_mismatch",
    "This job is in a different environment from the one the CI integration names.",
  ],
  [
    "environment_not_protected",
    "This job's environment is not protected, and the CI integration accepts uploads only from a protected environment.",
  ],
  [
    "repository_owner_mismatch",
    "This repository's owner has changed since the CI integration pinned it. An organisation admin must reset the repository pin on the integration.",
  ],
  [
    "integration_disabled",
    "The CI integration for this repository is disabled. Ask an organisation admin to enable it.",
  ],
]);

function parseJson(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function optionalText(value: unknown): string | undefined {
  if (typeof value === "string") return value === "" ? undefined : value;
  if (typeof value === "number" && Number.isFinite(value)) return String(value);
  return undefined;
}

function optionalCount(value: unknown): number | undefined {
  return typeof value === "number" && Number.isFinite(value) && value >= 0
    ? value
    : undefined;
}

/**
 * Turns an API error response into a message for the user: the friendly
 * explanation for a known error code, plus whatever detail the server gave
 * (for a rejected SBOM that detail says which part is invalid).
 */
export function describeApiError(body: string): string {
  const parsed = parseJson(body);
  if (isRecord(parsed) && typeof parsed.error === "string" && parsed.error) {
    const detail =
      typeof parsed.message === "string" ? sanitizeForLog(parsed.message) : "";
    const refusal = REFUSAL_MESSAGES.get(parsed.error);
    if (refusal) return `${detail || refusal} (${parsed.error})`;
    const friendly = ERROR_MESSAGES.get(parsed.error);
    if (!friendly) {
      const code = sanitizeForLog(parsed.error, 100);
      return detail ? `${code}: ${detail}` : code;
    }
    return detail ? `${friendly} (Server message: ${detail})` : friendly;
  }
  return sanitizeForLog(body) || "(empty response body)";
}

/**
 * Validates a successful upload response. `status` is strict because the
 * action's result depends on it; the descriptive fields are lenient so that
 * an upload the server accepted is never reported as a failure over a
 * missing or oddly typed optional field.
 */
export function parseUploadResponse(body: string): UploadResult {
  const parsed = parseJson(body);
  if (!isRecord(parsed)) {
    throw new ActionError(
      `Unexpected response from API: ${sanitizeForLog(body) || "(empty response body)"}`,
    );
  }
  const status = parsed.status;
  if (status !== "queued" && status !== "existing") {
    throw new ActionError(
      "Unexpected response from API: missing or unknown status " +
        `(${sanitizeForLog(JSON.stringify(status) ?? "undefined", 100)}). ` +
        "The SBOM may not have been accepted.",
    );
  }

  let importId: string | undefined;
  if (parsed.import_id !== undefined && parsed.import_id !== null) {
    if (
      typeof parsed.import_id !== "string" ||
      !IMPORT_ID_PATTERN.test(parsed.import_id)
    ) {
      throw new ActionError(
        `Unexpected import_id format returned by API: ${sanitizeForLog(parsed.import_id, 100)}`,
      );
    }
    importId = parsed.import_id;
  }

  return {
    status,
    importId,
    softwareItemName: optionalText(parsed.software_item_name),
    version: optionalText(parsed.version),
    componentCount: optionalCount(parsed.component_count),
    softwareItemVersionId: optionalText(parsed.software_item_version_id),
    message: optionalText(parsed.message),
  };
}

/** Returns null when the body is not a recognisable import status. */
export function parseImportStatus(body: string): ImportStatus | null {
  const parsed = parseJson(body);
  if (!isRecord(parsed)) return null;
  const status = parsed.status;
  if (
    status !== "queued" &&
    status !== "processing" &&
    status !== "completed" &&
    status !== "failed"
  ) {
    return null;
  }
  const errorMessages = Array.isArray(parsed.error_messages)
    ? parsed.error_messages.filter((m): m is string => typeof m === "string")
    : [];
  return {
    status,
    componentCount: optionalCount(parsed.component_count),
    softwareItemVersionId: optionalText(parsed.software_item_version_id),
    errorMessages,
  };
}

/**
 * Seconds the server asked us to wait, from the JSON body or the
 * Retry-After header (delta-seconds or an HTTP-date), capped so a hostile
 * or confused server cannot stall the job.
 */
export function retryAfterSeconds(
  response: HttpResponse,
  fallback: number,
  now: number,
): number {
  let seconds: number | undefined;

  const parsed = parseJson(response.body);
  if (
    isRecord(parsed) &&
    typeof parsed.retry_after === "number" &&
    Number.isFinite(parsed.retry_after) &&
    parsed.retry_after >= 0
  ) {
    seconds = parsed.retry_after;
  }

  if (seconds === undefined) {
    const header = response.headers.get("retry-after")?.trim() ?? "";
    if (/^[0-9]+$/.test(header)) {
      seconds = Number(header);
    } else if (header) {
      const date = Date.parse(header);
      if (!Number.isNaN(date)) seconds = Math.ceil((date - now) / 1000);
    }
  }

  if (seconds === undefined || !Number.isFinite(seconds) || seconds < 0) {
    seconds = fallback;
  }
  return Math.min(Math.ceil(seconds), MAX_RETRY_AFTER_SECONDS);
}

function projectUrl(apiUrl: string, projectId: string): string {
  return `${apiUrl}/api/v1/projects/${encodeURIComponent(projectId)}/sbom`;
}

function authHeaders(token: string): Record<string, string> {
  return { Authorization: `Bearer ${token}`, Accept: "application/json" };
}

export interface UploadOptions {
  apiUrl: string;
  projectId: string;
  token: string;
  sbom: SbomFile;
  autoCreate: boolean;
  softwareItemName: string;
  version: string;
}

export async function uploadSbom(
  options: UploadOptions,
  deps: ApiDeps,
): Promise<UploadResult> {
  const url = projectUrl(options.apiUrl, options.projectId);
  deps.info(`POST ${url}`);

  for (let attempt = 1; ; attempt++) {
    const form = new FormData();
    form.append(
      "sbom",
      new Blob([options.sbom.content], { type: "application/json" }),
      options.sbom.name,
    );
    form.append("auto_create", options.autoCreate ? "true" : "false");
    if (options.softwareItemName) {
      form.append("software_item_name", options.softwareItemName);
    }
    if (options.version) form.append("version", options.version);

    let response: HttpResponse;
    try {
      response = await deps.request(url, {
        method: "POST",
        headers: authHeaders(options.token),
        body: form,
        timeoutMs: UPLOAD_TIMEOUT_MS,
      });
    } catch (error) {
      // Not retried: the server may already have accepted the SBOM
      if (error instanceof HttpError) {
        throw new ActionError(`Upload failed: ${error.message}`);
      }
      throw error;
    }

    // Only statuses where the server states it did not process the request
    // are retried, so a retry can never create a duplicate import.
    const retryable = response.status === 429 || response.status === 503;
    if (retryable && attempt < MAX_UPLOAD_ATTEMPTS) {
      const wait = retryAfterSeconds(response, 10 * attempt, deps.now());
      deps.info(
        `Upload attempt ${attempt} of ${MAX_UPLOAD_ATTEMPTS} was rejected ` +
          `(HTTP ${response.status}); retrying in ${wait}s...`,
      );
      await deps.sleep(wait * 1000);
      continue;
    }

    if (response.status >= 400) {
      throw new ActionError(
        `Upload failed (HTTP ${response.status}): ${describeApiError(response.body)}`,
      );
    }
    if (response.status < 200 || response.status >= 300) {
      throw new ActionError(
        `Upload failed: unexpected HTTP status ${response.status}.`,
      );
    }
    return parseUploadResponse(response.body);
  }
}

export interface PollOptions {
  apiUrl: string;
  projectId: string;
  importId: string;
  token: string;
  /**
   * Mints a fresh OIDC token; they expire within minutes. The signal fires
   * when the poll runs out of time, and the request should stop with it.
   */
  refreshToken: (signal: AbortSignal) => Promise<string>;
  timeoutSeconds: number;
}

export async function pollImport(
  options: PollOptions,
  deps: ApiDeps,
): Promise<PollResult> {
  const url = `${projectUrl(options.apiUrl, options.projectId)}/imports/${encodeURIComponent(options.importId)}`;
  const deadline = deps.now() + options.timeoutSeconds * 1000;
  const pause = (ms: number): Promise<void> =>
    deps.sleep(Math.max(0, Math.min(ms, deadline - deps.now())));

  // The refresh may use only what is left of the poll. At the deadline it
  // is cancelled, so no request is left running, and the race covers a
  // refresh that does not stop when told to: a token that arrives late is
  // never used, because the poll has already returned.
  const refreshToken = async (): Promise<string | null> => {
    const remaining = deadline - deps.now();
    if (remaining <= 0) return null;
    const controller = new AbortController();
    let timer: NodeJS.Timeout | undefined;
    const expired = new Promise<null>((resolve) => {
      timer = setTimeout(() => {
        controller.abort();
        resolve(null);
      }, remaining);
    });
    const refresh = options.refreshToken(controller.signal);
    try {
      return await Promise.race([refresh, expired]);
    } catch (error) {
      // The first token was issued, so this is not a permissions problem,
      // and the upload it authorised has already gone through
      throw new ActionError(
        "Could not renew the OIDC token while waiting for the import: " +
          `${describeError(error)}. The SBOM was uploaded; check the Threat ` +
          "Detective dashboard for the import result.",
      );
    } finally {
      clearTimeout(timer);
      // A refresh that fails after losing the race has nobody to report to
      refresh.catch(() => {});
    }
  };

  let token = options.token;
  let tokenRefreshed = false;

  for (;;) {
    const remaining = deadline - deps.now();
    if (remaining <= 0) return { outcome: "timeout" };

    let response: HttpResponse;
    try {
      response = await deps.request(url, {
        headers: authHeaders(token),
        timeoutMs: Math.min(POLL_REQUEST_TIMEOUT_MS, remaining),
      });
    } catch (error) {
      if (!(error instanceof HttpError)) throw error;
      const failed = error.status;
      if (failed === 401 && !tokenRefreshed) {
        // Same recovery as a readable 401 below
        deps.info("OIDC token was rejected; requesting a fresh one...");
        const fresh = await refreshToken();
        if (fresh === null) return { outcome: "timeout" };
        token = fresh;
        tokenRefreshed = true;
        continue;
      }
      if (
        failed !== undefined &&
        failed >= 300 &&
        failed < 500 &&
        failed !== 408 &&
        failed !== 429
      ) {
        // The status is known even though the response was unusable, and
        // retrying cannot fix a redirect, an authorisation error or a
        // not-found error
        throw new ActionError(
          `Could not check the import status (HTTP ${failed}): ` +
            `${error.message} The SBOM was uploaded; check the Threat ` +
            "Detective dashboard for the import result.",
        );
      }
      // The upload already succeeded; a network blip is worth riding out
      deps.warning(`Status check failed, will retry: ${error.message}`);
      await pause(POLL_INTERVAL_MS);
      continue;
    }

    if (response.status === 401 && !tokenRefreshed) {
      // The token outlives a short poll but not a long one
      deps.info("OIDC token was rejected; requesting a fresh one...");
      const fresh = await refreshToken();
      if (fresh === null) return { outcome: "timeout" };
      token = fresh;
      tokenRefreshed = true;
      continue;
    }

    if (response.status === 429) {
      const wait = retryAfterSeconds(response, 10, deps.now());
      deps.info(`Rate limited, retrying after ${wait}s...`);
      await pause(wait * 1000);
      continue;
    }

    if (response.status >= 500 || response.status === 408) {
      deps.warning(
        `Status check failed (HTTP ${response.status}), will retry: ` +
          sanitizeForLog(response.body, 200),
      );
      await pause(POLL_INTERVAL_MS);
      continue;
    }

    if (response.status >= 400) {
      // Retrying cannot fix an authorisation or not-found error
      throw new ActionError(
        `Could not check the import status (HTTP ${response.status}): ` +
          `${describeApiError(response.body)} The SBOM was uploaded; check ` +
          "the Threat Detective dashboard for the import result.",
      );
    }

    tokenRefreshed = false;

    const status = parseImportStatus(response.body);
    if (!status) {
      deps.warning("Could not parse the import status response, will retry");
      await pause(POLL_INTERVAL_MS);
      continue;
    }

    deps.info(`Import status: ${status.status}`);
    if (status.status === "completed" || status.status === "failed") {
      return { outcome: "finished", status };
    }
    await pause(POLL_INTERVAL_MS);
  }
}
