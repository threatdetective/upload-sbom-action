import { HttpError, RequestFn } from "./http";
import { sanitizeForLog } from "./text";

export const TOKEN_REQUEST_TIMEOUT_MS = 30_000;
export const MAX_TOKEN_ATTEMPTS = 3;

export interface OidcDeps {
  request: RequestFn;
  sleep: (ms: number) => Promise<void>;
}

/** The two values the runner provides to a job with `id-token: write`. */
export interface OidcEnvironment {
  ACTIONS_ID_TOKEN_REQUEST_URL?: string | undefined;
  ACTIONS_ID_TOKEN_REQUEST_TOKEN?: string | undefined;
}

/**
 * Requests an ID token from the runner's OIDC endpoint.
 *
 * This is the same request core.getIDToken() makes. It is made here because
 * the toolkit call takes neither a timeout nor an abort signal: a request
 * that stalls keeps the process alive long after the caller gave up on it.
 * The caller is responsible for masking the returned token.
 */
export async function requestIdToken(
  audience: string,
  deps: OidcDeps,
  env: OidcEnvironment,
  signal?: AbortSignal,
): Promise<string> {
  const requestUrl = env.ACTIONS_ID_TOKEN_REQUEST_URL;
  const requestToken = env.ACTIONS_ID_TOKEN_REQUEST_TOKEN;
  if (!requestUrl || !requestToken) {
    throw new Error(
      "the runner did not provide ACTIONS_ID_TOKEN_REQUEST_URL and " +
        "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
    );
  }

  let url: URL;
  try {
    url = new URL(requestUrl);
  } catch {
    throw new Error("ACTIONS_ID_TOKEN_REQUEST_URL is not a valid URL");
  }
  url.searchParams.set("audience", audience);

  for (let attempt = 1; ; attempt++) {
    if (signal?.aborted) throw new Error("the token request was cancelled");

    let failure: string;
    try {
      const response = await deps.request(url.toString(), {
        headers: {
          Authorization: `Bearer ${requestToken}`,
          Accept: "application/json",
          "User-Agent": "upload-sbom-action",
        },
        timeoutMs: TOKEN_REQUEST_TIMEOUT_MS,
        signal,
      });
      if (response.status >= 200 && response.status < 300) {
        return parseToken(response.body);
      }
      failure = `HTTP ${response.status}: ${sanitizeForLog(response.body, 200)}`;
      if (!retryable(response.status)) throw new Error(failure);
    } catch (error) {
      if (!(error instanceof HttpError)) throw error;
      // A redirect, or a refusal whose body could not be read, is as
      // final as one that could
      if (error.status !== undefined && !retryable(error.status)) {
        throw new Error(error.message);
      }
      failure = error.message;
    }

    if (attempt >= MAX_TOKEN_ATTEMPTS || signal?.aborted) {
      throw new Error(failure);
    }
    await deps.sleep(1000 * attempt);
  }
}

/** Only "try again later" can turn out differently on another attempt. */
function retryable(status: number): boolean {
  return status === 408 || status === 429 || status >= 500;
}

function parseToken(body: string): string {
  let parsed: unknown;
  try {
    parsed = JSON.parse(body);
  } catch {
    parsed = undefined;
  }
  const value =
    typeof parsed === "object" && parsed !== null
      ? (parsed as Record<string, unknown>)["value"]
      : undefined;
  if (typeof value !== "string" || value === "") {
    // The body is not echoed: on a malformed success it may hold the token
    throw new Error("the response from the OIDC endpoint held no token");
  }
  return value;
}
