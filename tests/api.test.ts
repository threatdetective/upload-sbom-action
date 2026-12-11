import assert from "node:assert/strict";
import { test } from "node:test";
import {
  ApiDeps,
  describeApiError,
  parseImportStatus,
  parseUploadResponse,
  pollImport,
  retryAfterSeconds,
  uploadSbom,
} from "../src/api";
import { HttpError, HttpRequest, HttpResponse } from "../src/http";
import { ActionError } from "../src/text";

const IMPORT_ID = "11111111-2222-3333-4444-555555555555";

function response(
  status: number,
  body: unknown = "",
  headers: Record<string, string> = {},
): HttpResponse {
  return {
    status,
    headers: new Headers(headers),
    body: typeof body === "string" ? body : JSON.stringify(body),
  };
}

type Step = HttpResponse | Error;

/** Scripted transport with a virtual clock that only sleep() advances. */
function harness(steps: Step[]) {
  const calls: { url: string; request: HttpRequest }[] = [];
  const sleeps: number[] = [];
  const infos: string[] = [];
  const warnings: string[] = [];
  let clock = 1_000_000;
  const deps: ApiDeps = {
    request: async (url, request) => {
      calls.push({ url, request });
      const step = steps.shift();
      if (!step) throw new Error("no scripted response left");
      if (step instanceof Error) throw step;
      return step;
    },
    sleep: async (ms) => {
      sleeps.push(ms);
      clock += ms;
    },
    now: () => clock,
    info: (m) => infos.push(m),
    warning: (m) => warnings.push(m),
  };
  return { deps, calls, sleeps, infos, warnings };
}

const uploadOptions = {
  apiUrl: "https://api.example",
  projectId: "2",
  token: "tok",
  sbom: { path: "/w/sbom.json", name: "sbom.json", content: Buffer.from("{}") },
  autoCreate: true,
  softwareItemName: "",
  version: "",
};

const pollOptions = {
  apiUrl: "https://api.example",
  projectId: "2",
  importId: IMPORT_ID,
  token: "tok-1",
  refreshToken: async () => "tok-2",
  timeoutSeconds: 60,
};

// --- response parsing -----------------------------------------------------

test("parseUploadResponse maps a full response", () => {
  assert.deepEqual(
    parseUploadResponse(
      JSON.stringify({
        status: "queued",
        import_id: IMPORT_ID,
        software_item_name: "app",
        version: "1.2.3",
        component_count: 7,
        software_item_version_id: 42,
      }),
    ),
    {
      status: "queued",
      importId: IMPORT_ID,
      softwareItemName: "app",
      version: "1.2.3",
      componentCount: 7,
      softwareItemVersionId: "42",
      message: undefined,
    },
  );
});

test("parseUploadResponse tolerates null and oddly typed optional fields", () => {
  const result = parseUploadResponse(
    JSON.stringify({
      status: "existing",
      import_id: null,
      software_item_name: 5,
      version: null,
      component_count: null,
      software_item_version_id: { nested: true },
    }),
  );
  assert.equal(result.status, "existing");
  assert.equal(result.importId, undefined);
  assert.equal(result.softwareItemName, "5");
  assert.equal(result.version, undefined);
  assert.equal(result.componentCount, undefined);
  assert.equal(result.softwareItemVersionId, undefined);
});

test("parseUploadResponse rejects a body without a known status", () => {
  for (const body of [
    "{}",
    "null",
    '"text"',
    "[]",
    "<html>",
    "",
    '{"status":"done"}',
  ]) {
    assert.throws(() => parseUploadResponse(body), ActionError, body);
  }
});

test("parseUploadResponse rejects a malformed import id", () => {
  assert.throws(
    () => parseUploadResponse('{"status":"queued","import_id":"../../admin"}'),
    /Unexpected import_id format/,
  );
  assert.throws(
    () => parseUploadResponse('{"status":"queued","import_id":123}'),
    /Unexpected import_id format/,
  );
});

test("parseImportStatus accepts known statuses and filters error messages", () => {
  assert.deepEqual(
    parseImportStatus(
      '{"status":"failed","error_messages":["bad purl",3,null],"component_count":null}',
    ),
    {
      status: "failed",
      componentCount: undefined,
      softwareItemVersionId: undefined,
      errorMessages: ["bad purl"],
    },
  );
  assert.equal(parseImportStatus('{"status":"exploded"}'), null);
  assert.equal(parseImportStatus("not json"), null);
});

test("describeApiError keeps the server detail next to the friendly text", () => {
  const message = describeApiError(
    '{"error":"validation_error","message":"components[3].purl is not a valid package URL"}',
  );
  assert.match(message, /^Invalid SBOM/);
  assert.match(message, /components\[3\]\.purl is not a valid package URL/);
});

test("describeApiError prints the server's reason for a refusal as it is", () => {
  assert.equal(
    describeApiError(
      JSON.stringify({
        error: "pull_request_run",
        message: "This run is for a pull request.\n::error::x",
      }),
    ),
    "This run is for a pull request. ::error::x (pull_request_run)",
  );
  for (const code of [
    "ref_not_protected",
    "pull_request_run",
    "environment_missing",
    "environment_mismatch",
    "environment_not_protected",
    "repository_owner_mismatch",
    "integration_disabled",
  ]) {
    const text = describeApiError(JSON.stringify({ error: code }));
    assert.ok(text.endsWith(` (${code})`), text);
    assert.ok(text.length > code.length + 20, text);
  }
  // A code added later falls back to the server's message
  assert.equal(
    describeApiError(
      JSON.stringify({ error: "new_reason", message: "Because." }),
    ),
    "new_reason: Because.",
  );
});

test("describeApiError names the audience first for a plain 401", () => {
  const text = describeApiError(
    JSON.stringify({ error: "unauthorized", message: "Invalid credentials" }),
  );
  assert.ok(text.indexOf("audience") < text.indexOf("project-id"), text);
  assert.match(text, /Project → Settings → CI integrations/);
  assert.match(text, /\(Server message: Invalid credentials\)$/);
});

test("describeApiError does not resolve codes through Object.prototype", () => {
  for (const code of [
    "constructor",
    "toString",
    "__proto__",
    "hasOwnProperty",
  ]) {
    assert.equal(
      describeApiError(JSON.stringify({ error: code, message: "x" })),
      `${code}: x`,
    );
  }
});

test("describeApiError sanitises and falls back to the raw body", () => {
  assert.equal(
    describeApiError('{"error":"odd","message":"a\\n::error::b"}'),
    "odd: a ::error::b",
  );
  assert.equal(
    describeApiError("<html>\nBad Gateway</html>"),
    "<html> Bad Gateway</html>",
  );
  assert.equal(describeApiError(""), "(empty response body)");
});

test("retryAfterSeconds reads the body, then the header, and caps the result", () => {
  const now = Date.parse("2026-01-01T00:00:00Z");
  assert.equal(
    retryAfterSeconds(response(429, { retry_after: 7 }), 30, now),
    7,
  );
  assert.equal(
    retryAfterSeconds(response(429, "", { "retry-after": "12" }), 30, now),
    12,
  );
  assert.equal(
    retryAfterSeconds(
      response(429, "", { "retry-after": "Thu, 01 Jan 2026 00:00:20 GMT" }),
      30,
      now,
    ),
    20,
  );
  assert.equal(
    retryAfterSeconds(response(429, "", { "retry-after": "soon" }), 30, now),
    30,
  );
  assert.equal(
    retryAfterSeconds(response(429, { retry_after: "9" }), 30, now),
    30,
  );
  assert.equal(
    retryAfterSeconds(response(429, { retry_after: 86400 }), 30, now),
    60,
  );
  assert.equal(
    retryAfterSeconds(response(429, { retry_after: -1 }), 5, now),
    5,
  );
  assert.equal(
    retryAfterSeconds(
      response(429, { retry_after: -1 }, { "retry-after": "45" }),
      5,
      now,
    ),
    45,
  );
});

// --- upload ---------------------------------------------------------------

test("uploadSbom posts the multipart form with the bearer token", async () => {
  const h = harness([
    response(200, { status: "queued", import_id: IMPORT_ID }),
  ]);
  const result = await uploadSbom(
    { ...uploadOptions, softwareItemName: "app", version: "1.0" },
    h.deps,
  );
  assert.equal(result.importId, IMPORT_ID);
  assert.equal(h.calls.length, 1);
  const call = h.calls[0]!;
  assert.equal(call.url, "https://api.example/api/v1/projects/2/sbom");
  assert.equal(call.request.method, "POST");
  assert.equal(call.request.headers?.["Authorization"], "Bearer tok");
  const form = call.request.body!;
  assert.equal(form.get("auto_create"), "true");
  assert.equal(form.get("software_item_name"), "app");
  assert.equal(form.get("version"), "1.0");
  assert.equal((form.get("sbom") as File).name, "sbom.json");
});

test("uploadSbom omits optional form fields when not provided", async () => {
  const h = harness([response(200, { status: "existing" })]);
  await uploadSbom({ ...uploadOptions, autoCreate: false }, h.deps);
  const form = h.calls[0]!.request.body!;
  assert.equal(form.get("auto_create"), "false");
  assert.equal(form.has("software_item_name"), false);
  assert.equal(form.has("version"), false);
});

test("uploadSbom retries 429 and 503, honouring Retry-After", async () => {
  const h = harness([
    response(429, { error: "rate_limited", retry_after: 3 }),
    response(503, "", { "retry-after": "1" }),
    response(200, { status: "queued", import_id: IMPORT_ID }),
  ]);
  const result = await uploadSbom(uploadOptions, h.deps);
  assert.equal(result.status, "queued");
  assert.deepEqual(h.sleeps, [3000, 1000]);
  assert.equal(h.calls.length, 3);
});

test("uploadSbom gives up after the attempt limit", async () => {
  const h = harness([
    response(429, { error: "rate_limited" }),
    response(429, { error: "rate_limited" }),
    response(429, { error: "rate_limited" }),
  ]);
  await assert.rejects(
    uploadSbom(uploadOptions, h.deps),
    /HTTP 429\): Rate limit exceeded/,
  );
  assert.equal(h.calls.length, 3);
});

test("uploadSbom does not retry other errors or network failures", async () => {
  const client = harness([
    response(403, { error: "subject_mismatch", message: "nope" }),
  ]);
  await assert.rejects(
    uploadSbom(uploadOptions, client.deps),
    /HTTP 403\): Repository not allowed/,
  );
  assert.equal(client.calls.length, 1);

  const server = harness([response(500, "boom")]);
  await assert.rejects(
    uploadSbom(uploadOptions, server.deps),
    /HTTP 500\): boom/,
  );
  assert.equal(server.calls.length, 1);

  const network = harness([new HttpError("POST x timed out after 120s")]);
  await assert.rejects(
    uploadSbom(uploadOptions, network.deps),
    (error: Error) =>
      error instanceof ActionError &&
      /Upload failed: POST x timed out/.test(error.message),
  );
  assert.equal(network.calls.length, 1);
});

// --- polling --------------------------------------------------------------

test("pollImport returns once the import completes", async () => {
  const h = harness([
    response(200, { status: "queued" }),
    response(200, { status: "processing" }),
    response(200, {
      status: "completed",
      component_count: 9,
      software_item_version_id: 4,
    }),
  ]);
  const result = await pollImport(pollOptions, h.deps);
  assert.deepEqual(result, {
    outcome: "finished",
    status: {
      status: "completed",
      componentCount: 9,
      softwareItemVersionId: "4",
      errorMessages: [],
    },
  });
  assert.deepEqual(h.sleeps, [5000, 5000]);
  assert.equal(
    h.calls[0]!.url,
    `https://api.example/api/v1/projects/2/sbom/imports/${IMPORT_ID}`,
  );
});

test("pollImport does not cancel a refresh that finishes in time", async () => {
  const h = harness([response(401), response(200, { status: "completed" })]);
  let refreshSignal: AbortSignal | undefined;
  await pollImport(
    {
      ...pollOptions,
      refreshToken: async (signal) => {
        refreshSignal = signal;
        return "tok-2";
      },
    },
    h.deps,
  );
  assert.equal(refreshSignal?.aborted, false);
});

test("pollImport reports a failed token renewal as one, after a successful upload", async () => {
  const h = harness([response(401)]);
  await assert.rejects(
    pollImport(
      {
        ...pollOptions,
        refreshToken: async () => {
          throw new Error("HTTP 503: unavailable");
        },
      },
      h.deps,
    ),
    (error: Error) =>
      error instanceof ActionError &&
      /Could not renew the OIDC token.*HTTP 503: unavailable\. The SBOM was uploaded/.test(
        error.message,
      ) &&
      !/id-token: write/.test(error.message),
  );
});

test("pollImport refreshes the token once on 401 and carries on", async () => {
  const h = harness([
    response(401, { error: "token_expired" }),
    response(200, { status: "completed" }),
  ]);
  const result = await pollImport(pollOptions, h.deps);
  assert.equal(result.outcome, "finished");
  assert.equal(h.calls[0]!.request.headers?.["Authorization"], "Bearer tok-1");
  assert.equal(h.calls[1]!.request.headers?.["Authorization"], "Bearer tok-2");
  assert.deepEqual(h.sleeps, []);
});

test("pollImport fails fast when a fresh token is also rejected", async () => {
  const h = harness([
    response(401, { error: "token_expired" }),
    response(401, { error: "token_expired" }),
  ]);
  await assert.rejects(
    pollImport(pollOptions, h.deps),
    /Could not check the import status \(HTTP 401\): OIDC token has expired/,
  );
  assert.equal(h.calls.length, 2);
});

test("pollImport fails fast on 403 and 404 instead of waiting for the timeout", async () => {
  for (const status of [403, 404]) {
    const h = harness([response(status, { error: "not_found" })]);
    await assert.rejects(pollImport(pollOptions, h.deps), ActionError);
    assert.equal(h.calls.length, 1);
    assert.deepEqual(h.sleeps, []);
  }
});

test("pollImport fails fast on a 4xx whose body could not be read", async () => {
  const h = harness([new HttpError("Response body too large", 403)]);
  await assert.rejects(
    pollImport(pollOptions, h.deps),
    (error: Error) =>
      error instanceof ActionError &&
      /Could not check the import status \(HTTP 403\)/.test(error.message),
  );
  assert.equal(h.calls.length, 1);
  assert.deepEqual(h.sleeps, []);
});

test("pollImport refreshes the token once on a 401 whose body could not be read", async () => {
  const h = harness([
    new HttpError("Response body too large", 401),
    response(200, { status: "completed" }),
  ]);
  const result = await pollImport(pollOptions, h.deps);
  assert.equal(result.outcome, "finished");
  assert.equal(h.calls[1]!.request.headers?.["Authorization"], "Bearer tok-2");

  const again = harness([
    new HttpError("Response body too large", 401),
    new HttpError("Response body too large", 401),
  ]);
  await assert.rejects(
    pollImport(pollOptions, again.deps),
    /Could not check the import status \(HTTP 401\)/,
  );
  assert.equal(again.calls.length, 2);
});

test("pollImport stops when the status endpoint redirects", async () => {
  const h = harness([
    new HttpError("GET x was redirected (HTTP 307) to https://e.example", 307),
  ]);
  await assert.rejects(
    pollImport(pollOptions, h.deps),
    (error: Error) =>
      error instanceof ActionError &&
      /\(HTTP 307\): GET x was redirected/.test(error.message),
  );
  assert.equal(h.calls.length, 1);
  assert.deepEqual(h.sleeps, []);
});

test("pollImport retries a 5xx or 429 whose body could not be read", async () => {
  const h = harness([
    new HttpError("Response body too large", 502),
    new HttpError("Response body too large", 429),
    response(200, { status: "completed" }),
  ]);
  const result = await pollImport(pollOptions, h.deps);
  assert.equal(result.outcome, "finished");
  assert.equal(h.warnings.length, 2);
});

test("pollImport rides out network errors, 5xx and unparseable bodies", async () => {
  const h = harness([
    new HttpError("GET x failed: fetch failed: ECONNRESET"),
    response(502, "<html>\nbad gateway</html>"),
    response(200, "not json"),
    response(200, { status: "completed" }),
  ]);
  const result = await pollImport(pollOptions, h.deps);
  assert.equal(result.outcome, "finished");
  assert.equal(h.warnings.length, 3);
  assert.ok(h.warnings.every((w) => !w.includes("\n")));
});

test("pollImport honours and caps Retry-After on 429", async () => {
  const h = harness([
    response(429, "", { "retry-after": "600" }),
    response(200, { status: "completed" }),
  ]);
  await pollImport({ ...pollOptions, timeoutSeconds: 300 }, h.deps);
  assert.deepEqual(h.sleeps, [60_000]);
});

test("pollImport times out and never sleeps or requests past the deadline", async () => {
  const steps = Array.from({ length: 10 }, () =>
    response(200, { status: "processing" }),
  );
  const h = harness(steps);
  const result = await pollImport(
    { ...pollOptions, timeoutSeconds: 12 },
    h.deps,
  );
  assert.deepEqual(result, { outcome: "timeout" });
  assert.deepEqual(h.sleeps, [5000, 5000, 2000]);
  assert.equal(h.calls.length, 3);
  assert.deepEqual(
    h.calls.map((c) => c.request.timeoutMs),
    [12_000, 7_000, 2_000],
  );
});

test(
  "pollImport times out when a token refresh outlasts the deadline, and ignores its late token",
  { timeout: 10_000 },
  async () => {
    const h = harness([response(401), response(200, { status: "completed" })]);
    let deliver: (token: string) => void = () => {};
    let refreshSignal: AbortSignal | undefined;
    const result = await pollImport(
      {
        ...pollOptions,
        timeoutSeconds: 0.05,
        refreshToken: (signal) => {
          refreshSignal = signal;
          return new Promise<string>((resolve) => {
            deliver = resolve;
          });
        },
      },
      h.deps,
    );
    assert.deepEqual(result, { outcome: "timeout" });
    assert.equal(refreshSignal?.aborted, true, "the refresh is cancelled");
    deliver("tok-late");
    await new Promise((resolve) => setImmediate(resolve));
    assert.equal(h.calls.length, 1);
  },
);

test("pollImport propagates unexpected errors", async () => {
  const h = harness([new TypeError("bug")]);
  await assert.rejects(pollImport(pollOptions, h.deps), TypeError);
});
