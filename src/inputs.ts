import { ActionError } from "./text";

export const DEFAULT_API_URL = "https://eu.threatdetectivehq.com";
export const DEFAULT_POLL_TIMEOUT_SECONDS = 120;
// GitHub-hosted jobs are limited to six hours
export const MAX_POLL_TIMEOUT_SECONDS = 6 * 60 * 60;

const THREAT_DETECTIVE_DOMAIN = "threatdetectivehq.com";
const PROJECT_ID_PATTERN = /^[0-9]{1,18}$/;

export interface Inputs {
  projectId: string;
  sbomFile: string;
  apiUrl: string;
  audience: string;
  softwareItemName: string;
  version: string;
  autoCreate: boolean;
  waitForCompletion: boolean;
  pollTimeoutSeconds: number;
}

/** Returns the trimmed value of an input, or "" when it is not set. */
export type InputReader = (name: string) => string;

export function readInputs(read: InputReader): Inputs {
  const projectId = parseProjectId(read("project-id"));
  const sbomFile = read("sbom-file");
  if (!sbomFile) {
    throw new ActionError("Input required and not supplied: sbom-file");
  }
  const apiUrl = parseApiUrl(read("api-url"));
  return {
    projectId,
    sbomFile,
    apiUrl,
    audience: resolveAudience(read("audience"), apiUrl),
    softwareItemName: read("software-item-name"),
    version: read("version"),
    autoCreate: parseBoolean("auto-create", read("auto-create"), true),
    waitForCompletion: parseBoolean(
      "wait-for-completion",
      read("wait-for-completion"),
      false,
    ),
    pollTimeoutSeconds: parsePollTimeout(read("poll-timeout")),
  };
}

/**
 * Threat Detective project IDs are numbers. The ID becomes a URL path
 * segment, and encodeURIComponent() leaves "." and ".." untouched, so an
 * unvalidated ID could redirect the request (and the token) to a different
 * endpoint on the API host.
 */
export function parseProjectId(raw: string): string {
  if (!raw) {
    throw new ActionError("Input required and not supplied: project-id");
  }
  if (!PROJECT_ID_PATTERN.test(raw)) {
    throw new ActionError(
      "project-id must be the numeric ID of your Threat Detective project " +
        "(digits only).",
    );
  }
  return raw;
}

/**
 * Validates the API base URL and returns it without a trailing slash.
 * An empty value (for example an unset `vars.*` expression) falls back to
 * the default instead of failing.
 */
export function parseApiUrl(raw: string): string {
  if (!raw) return DEFAULT_API_URL;

  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    throw new ActionError("api-url is not a valid URL.");
  }
  if (parsed.protocol !== "https:") {
    throw new ActionError(
      `api-url must use HTTPS (got ${parsed.protocol}). ` +
        "Sending OIDC tokens over plaintext HTTP is not allowed.",
    );
  }
  if (parsed.username || parsed.password) {
    throw new ActionError("api-url must not contain credentials.");
  }
  if (parsed.search || parsed.hash) {
    throw new ActionError(
      "api-url must not contain a query string or fragment.",
    );
  }
  return parsed.origin + parsed.pathname.replace(/\/+$/, "");
}

export function isThreatDetectiveHost(hostname: string): boolean {
  const host = hostname.toLowerCase();
  return (
    host === THREAT_DETECTIVE_DOMAIN ||
    host.endsWith(`.${THREAT_DETECTIVE_DOMAIN}`)
  );
}

function isThreatDetectiveAudience(audience: string): boolean {
  try {
    return isThreatDetectiveHost(new URL(audience).hostname);
  } catch {
    return false;
  }
}

/**
 * Chooses the OIDC audience. Threat Detective expects the base URL of the
 * instance the upload goes to, so by default the token is requested for the
 * origin of api-url. A token is then only ever valid at the server it is
 * sent to, whatever api-url points at.
 *
 * The deprecated audience input still wins when set, with one exception: a
 * Threat Detective audience is never combined with another host, because
 * that server could replay the token against Threat Detective.
 */
export function resolveAudience(raw: string, apiUrl: string): string {
  const url = new URL(apiUrl);
  if (!raw) return url.origin;
  if (!isThreatDetectiveHost(url.hostname) && isThreatDetectiveAudience(raw)) {
    throw new ActionError(
      `The audience "${raw}" belongs to Threat Detective, but api-url ` +
        `(${url.hostname}) is not a Threat Detective host. Refusing to send ` +
        "that token to another server.",
    );
  }
  return raw;
}

export function parsePollTimeout(raw: string): number {
  if (!raw) return DEFAULT_POLL_TIMEOUT_SECONDS;
  const value = /^[0-9]+$/.test(raw) ? Number(raw) : NaN;
  if (!(value >= 1 && value <= MAX_POLL_TIMEOUT_SECONDS)) {
    throw new ActionError(
      "poll-timeout must be a whole number of seconds between 1 and " +
        `${MAX_POLL_TIMEOUT_SECONDS}.`,
    );
  }
  return value;
}

export function parseBoolean(
  name: string,
  raw: string,
  fallback: boolean,
): boolean {
  if (!raw) return fallback;
  const value = raw.toLowerCase();
  if (value === "true") return true;
  if (value === "false") return false;
  throw new ActionError(`${name} must be "true" or "false".`);
}
