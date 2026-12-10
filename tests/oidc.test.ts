import assert from "node:assert/strict";
import { test } from "node:test";
import { HttpError, HttpRequest, HttpResponse } from "../src/http";
import { MAX_TOKEN_ATTEMPTS, requestIdToken } from "../src/oidc";

const env = {
  ACTIONS_ID_TOKEN_REQUEST_URL: "https://runner.example/token?api-version=2",
  ACTIONS_ID_TOKEN_REQUEST_TOKEN: "runtime-token",
};

function ok(body: unknown, status = 200): HttpResponse {
  return {
    status,
    headers: new Headers(),
    body: typeof body === "string" ? body : JSON.stringify(body),
  };
}

function harness(steps: (HttpResponse | Error)[]) {
  const calls: { url: string; request: HttpRequest }[] = [];
  const sleeps: number[] = [];
  return {
    calls,
    sleeps,
    deps: {
      request: async (url: string, request: HttpRequest) => {
        calls.push({ url, request });
        const step = steps.shift();
        if (!step) throw new Error("no scripted response left");
        if (step instanceof Error) throw step;
        return step;
      },
      sleep: async (ms: number) => {
        sleeps.push(ms);
      },
    },
  };
}

test("requestIdToken asks the runner for a token for the audience", async () => {
  const h = harness([ok({ value: "jwt" })]);
  const signal = new AbortController().signal;
  const token = await requestIdToken(
    "https://eu.threatdetectivehq.com",
    h.deps,
    env,
    signal,
  );
  assert.equal(token, "jwt");
  const url = new URL(h.calls[0]!.url);
  assert.equal(url.origin + url.pathname, "https://runner.example/token");
  assert.equal(url.searchParams.get("api-version"), "2");
  assert.equal(
    url.searchParams.get("audience"),
    "https://eu.threatdetectivehq.com",
  );
  const request = h.calls[0]!.request;
  assert.equal(request.headers?.["Authorization"], "Bearer runtime-token");
  assert.equal(request.signal, signal);
  assert.ok(request.timeoutMs > 0);
});

test("requestIdToken fails without the runner's OIDC variables", async () => {
  const h = harness([]);
  await assert.rejects(
    requestIdToken("aud", h.deps, {}),
    /ACTIONS_ID_TOKEN_REQUEST_URL/,
  );
  assert.equal(h.calls.length, 0);
});

test("requestIdToken retries network errors and 5xx, then gives up", async () => {
  const recovered = harness([
    new HttpError("GET x failed: ECONNRESET"),
    ok("busy", 503),
    ok({ value: "jwt" }),
  ]);
  assert.equal(await requestIdToken("aud", recovered.deps, env), "jwt");
  assert.deepEqual(recovered.sleeps, [1000, 2000]);

  const down = harness([ok("a", 500), ok("b", 500), ok("c\n::error::x", 500)]);
  await assert.rejects(
    requestIdToken("aud", down.deps, env),
    (error: Error) => error.message === "HTTP 500: c ::error::x",
  );
  assert.equal(down.calls.length, MAX_TOKEN_ATTEMPTS);
});

test("requestIdToken does not retry a refusal", async () => {
  const h = harness([ok("forbidden", 403)]);
  await assert.rejects(requestIdToken("aud", h.deps, env), /HTTP 403/);
  assert.equal(h.calls.length, 1);
});

test("requestIdToken does not retry a redirect or a refusal with an unreadable body", async () => {
  for (const failure of [
    new HttpError("GET x was redirected (HTTP 307)", 307),
    new HttpError("Response body (HTTP 403) exceeded the limit", 403),
  ]) {
    const h = harness([failure]);
    await assert.rejects(
      requestIdToken("aud", h.deps, env),
      (error: Error) => error.message === failure.message,
    );
    assert.equal(h.calls.length, 1);
    assert.deepEqual(h.sleeps, []);
  }
  // but a 5xx whose body broke off is still worth another attempt
  const h = harness([
    new HttpError("GET x failed: terminated", 502),
    ok({ value: "jwt" }),
  ]);
  assert.equal(await requestIdToken("aud", h.deps, env), "jwt");
});

test("requestIdToken rejects a response without a token and does not echo it", async () => {
  for (const body of ['{"value":""}', '{"token":"secret-ish"}', "secret-ish"]) {
    const h = harness([ok(body)]);
    await assert.rejects(
      requestIdToken("aud", h.deps, env),
      (error: Error) =>
        /held no token/.test(error.message) &&
        !error.message.includes("secret-ish"),
    );
  }
});

test("requestIdToken stops when cancelled", async () => {
  const controller = new AbortController();
  controller.abort();
  const before = harness([]);
  await assert.rejects(
    requestIdToken("aud", before.deps, env, controller.signal),
    /cancelled/,
  );
  assert.equal(before.calls.length, 0);

  const during = new AbortController();
  const h = harness([new HttpError("GET x was cancelled")]);
  const request = h.deps.request;
  h.deps.request = async (url, req) => {
    during.abort();
    return request(url, req);
  };
  await assert.rejects(
    requestIdToken("aud", h.deps, env, during.signal),
    /was cancelled/,
  );
  assert.equal(h.calls.length, 1, "a cancelled request is not retried");
  assert.deepEqual(h.sleeps, []);
});
