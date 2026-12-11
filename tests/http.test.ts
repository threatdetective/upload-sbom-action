import assert from "node:assert/strict";
import * as http from "node:http";
import { AddressInfo } from "node:net";
import { after, before, test } from "node:test";
import { HttpError, httpRequest } from "../src/http";

let server: http.Server;
let base: string;
const hits: string[] = [];

before(async () => {
  server = http.createServer((req, res) => {
    hits.push(req.url ?? "");
    switch (req.url) {
      case "/ok":
        res.writeHead(200, { "content-type": "application/json" });
        res.end('{"hello":"world"}');
        return;
      case "/error":
        res.writeHead(422);
        res.end("nope");
        return;
      case "/stalled-headers":
        return;
      case "/stalled-body":
        res.writeHead(200);
        res.write('{"status":');
        return;
      case "/broken-body":
        res.writeHead(403, { "content-length": "100" });
        res.write("partial");
        setTimeout(() => res.destroy(), 20);
        return;
      case "/redirect":
        res.writeHead(307, { location: `${base}/sink` });
        res.end();
        return;
      case "/large":
        res.writeHead(200);
        res.end("x".repeat(5000));
        return;
      default:
        res.writeHead(200);
        res.end("sink");
    }
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});

after(() => {
  server.closeAllConnections();
  server.close();
});

test("returns status, headers and body", async () => {
  const response = await httpRequest(`${base}/ok`, { timeoutMs: 5000 });
  assert.equal(response.status, 200);
  assert.equal(response.headers.get("content-type"), "application/json");
  assert.equal(response.body, '{"hello":"world"}');
});

test("returns error statuses rather than throwing", async () => {
  const response = await httpRequest(`${base}/error`, { timeoutMs: 5000 });
  assert.equal(response.status, 422);
  assert.equal(response.body, "nope");
});

test(
  "times out when the server never sends headers",
  { timeout: 10_000 },
  async () => {
    await assert.rejects(
      httpRequest(`${base}/stalled-headers`, { timeoutMs: 200 }),
      (error: Error) =>
        error instanceof HttpError &&
        /timed out after 0.2s/.test(error.message),
    );
  },
);

test(
  "times out when the response body stalls after the headers",
  { timeout: 10_000 },
  async () => {
    const started = Date.now();
    await assert.rejects(
      httpRequest(`${base}/stalled-body`, { timeoutMs: 300 }),
      (error: Error) =>
        error instanceof HttpError &&
        error.status === 200 &&
        /timed out/.test(error.message),
    );
    assert.ok(Date.now() - started < 3000, "must not wait beyond the timeout");
  },
);

test(
  "keeps the HTTP status when the body cannot be read",
  { timeout: 10_000 },
  async () => {
    await assert.rejects(
      httpRequest(`${base}/broken-body`, { timeoutMs: 5000 }),
      (error: Error) => error instanceof HttpError && error.status === 403,
    );
  },
);

test("stops at once when the caller cancels", { timeout: 10_000 }, async () => {
  const controller = new AbortController();
  const started = Date.now();
  setTimeout(() => controller.abort(), 50);
  await assert.rejects(
    httpRequest(`${base}/stalled-headers`, {
      timeoutMs: 8000,
      signal: controller.signal,
    }),
    (error: Error) =>
      error instanceof HttpError && /was cancelled/.test(error.message),
  );
  assert.ok(Date.now() - started < 4000);

  await assert.rejects(
    httpRequest(`${base}/ok`, { timeoutMs: 8000, signal: controller.signal }),
    /was cancelled/,
  );
});

test("does not follow redirects", async () => {
  hits.length = 0;
  await assert.rejects(
    httpRequest(`${base}/redirect`, { method: "POST", timeoutMs: 5000 }),
    (error: Error) =>
      error instanceof HttpError &&
      error.status === 307 &&
      /was redirected \(HTTP 307\)/.test(error.message),
  );
  assert.deepEqual(hits, ["/redirect"]);
});

test("refuses response bodies over the size limit", async () => {
  await assert.rejects(
    httpRequest(`${base}/large`, { timeoutMs: 5000, maxResponseBytes: 1000 }),
    (error: Error) =>
      error instanceof HttpError &&
      error.status === 200 &&
      /exceeded the 1000 byte limit/.test(error.message),
  );
});

test("reports the underlying reason for a network failure", async () => {
  const closed = http.createServer();
  await new Promise<void>((resolve) => closed.listen(0, "127.0.0.1", resolve));
  const port = (closed.address() as AddressInfo).port;
  await new Promise((resolve) => closed.close(resolve));
  await assert.rejects(
    httpRequest(`http://127.0.0.1:${port}/`, { timeoutMs: 5000 }),
    (error: Error) =>
      error instanceof HttpError && /ECONNREFUSED/.test(error.message),
  );
});
