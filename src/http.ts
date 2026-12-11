import { HttpClient } from "@actions/http-client";
import { describeError, sanitizeForLog } from "./text";

const DEFAULT_MAX_RESPONSE_BYTES = 1024 * 1024;

export interface HttpRequest {
  method?: "GET" | "POST";
  headers?: Record<string, string>;
  body?: FormData;
  /** Budget for the whole exchange, including reading the response body. */
  timeoutMs: number;
  maxResponseBytes?: number;
  /** Cancels the request early; the timeout still applies. */
  signal?: AbortSignal | undefined;
}

export interface HttpResponse {
  status: number;
  headers: Headers;
  body: string;
}

/** A transport-level failure: no usable HTTP response was received. */
export class HttpError extends Error {
  /** Set when the server answered but the response could not be used. */
  readonly status: number | undefined;

  constructor(message: string, status?: number) {
    super(message);
    this.name = "HttpError";
    this.status = status;
  }
}

export type RequestFn = (
  url: string,
  request: HttpRequest,
) => Promise<HttpResponse>;

let proxyResolver: HttpClient | undefined;

/**
 * Node's fetch ignores HTTPS_PROXY / NO_PROXY, while the toolkit client used
 * to obtain the OIDC token honours them. Borrow the toolkit's dispatcher so
 * both requests take the same route on runners behind a corporate proxy.
 */
function proxyDispatcher(url: string): unknown {
  proxyResolver ??= new HttpClient("upload-sbom-action");
  return proxyResolver.getAgentDispatcher(url);
}

export const httpRequest: RequestFn = async (url, request) => {
  const method = request.method ?? "GET";
  const maxBytes = request.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES;
  const controller = new AbortController();
  let timedOut = false;
  // Known once the headers arrive, and kept on any later failure so the
  // caller can still tell a 403 from a network blip.
  let status: number | undefined;
  // The timer stays armed until the body has been read: clearing it once
  // the headers arrive would let a stalled body hang the job indefinitely.
  const timer = setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, request.timeoutMs);
  const cancel = (): void => controller.abort();
  if (request.signal?.aborted) cancel();
  else request.signal?.addEventListener("abort", cancel, { once: true });

  try {
    const init = {
      method,
      headers: request.headers,
      body: request.body,
      // Never follow redirects: a 307/308 would re-send the SBOM to
      // wherever the Location header points, including plain HTTP.
      redirect: "manual",
      signal: controller.signal,
      dispatcher: proxyDispatcher(url),
    };
    const response = await fetch(url, init as RequestInit);
    status = response.status;

    if (response.status >= 300 && response.status < 400) {
      const location = response.headers.get("location") ?? "an unknown URL";
      throw new HttpError(
        `${method} ${url} was redirected (HTTP ${response.status}) to ` +
          `${sanitizeForLog(location, 200)}. Redirects are not followed; ` +
          "check the api-url input.",
        response.status,
      );
    }

    return {
      status: response.status,
      headers: response.headers,
      body: await readBody(response, maxBytes),
    };
  } catch (error) {
    if (timedOut) {
      throw new HttpError(
        `${method} ${url} timed out after ${request.timeoutMs / 1000}s`,
        status,
      );
    }
    if (request.signal?.aborted) {
      throw new HttpError(`${method} ${url} was cancelled`, status);
    }
    if (error instanceof HttpError) throw error;
    throw new HttpError(
      `${method} ${url} failed: ${describeError(error)}`,
      status,
    );
  } finally {
    clearTimeout(timer);
    request.signal?.removeEventListener("abort", cancel);
    // Releases the connection on every early exit; a no-op after success
    controller.abort();
  }
};

async function readBody(response: Response, maxBytes: number): Promise<string> {
  if (!response.body) return "";
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      throw new HttpError(
        `Response body (HTTP ${response.status}) exceeded the ${maxBytes} byte limit; refusing to read further.`,
        response.status,
      );
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks).toString("utf8");
}
