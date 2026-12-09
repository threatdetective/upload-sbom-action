import { ActionError } from "./text";

export const DEFAULT_API_URL = "https://eu.threatdetectivehq.com";
export const DEFAULT_AUDIENCE = "https://eu.threatdetectivehq.com";
export const DEFAULT_POLL_TIMEOUT_SECONDS = 120;
// GitHub-hosted jobs are limited to six hours
export const MAX_POLL_TIMEOUT_SECONDS = 6 * 60 * 60;

const THREAT_DETECTIVE_DOMAIN = "threatdetectivehq.com";
const PROJECT_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/;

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
 * The project ID becomes a URL path segment. encodeURIComponent() leaves
 * "." and ".." untouched and URL normalisation then resolves them, so an
 * unvalidated ID could redirect the request (and the token) to a different
 * endpoint on the API host.
 */
export function parseProjectId(raw: string): string {
  if (!raw) {
    throw new ActionError("Input required and not supplied: project-id");
  }
  if (!PROJECT_ID_PATTERN.test(raw)) {
    throw new ActionError(
      "project-id may only contain letters, digits, hyphens and underscores.",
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
  if (audience === DEFAULT_AUDIENCE) return true;
  try {
    return isThreatDetectiveHost(new URL(audience).hostname);
  } catch {
    return false;
  }
}

/**
 * Chooses the OIDC audience. A token minted for the default Threat Detective
 * audience is only ever sent to a Threat Detective host: any other server
 * that received it could replay it against Threat Detective until it
 * expires. Pointing api-url elsewhere therefore requires an explicit
 * audience, and that audience may not be a Threat Detective one.
 */
export function resolveAudience(raw: string, apiUrl: string): string {
  const hostname = new URL(apiUrl).hostname;
  const trustedHost = isThreatDetectiveHost(hostname);
  if (raw) {
    if (!trustedHost && isThreatDetectiveAudience(raw)) {
      throw new ActionError(
        `The audience "${raw}" belongs to Threat Detective, but api-url ` +
          `(${hostname}) is not a Threat Detective host. Refusing to send ` +
          "that token to another server.",
      );
    }
    return raw;
  }
  if (trustedHost) return DEFAULT_AUDIENCE;
  throw new ActionError(
    `The audience input is required when api-url (${hostname}) is not a ` +
      "Threat Detective host. Set audience to the value configured in the " +
      "trust policy of that server.",
  );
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
