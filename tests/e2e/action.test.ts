import assert from "node:assert/strict";
import { after, before, beforeEach, test } from "node:test";
import {
  IMPORT_ID,
  MockEnvironment,
  PROXIED_HOST,
  project,
  workflowCommands,
} from "./mock";

// These tests run the committed bundle (dist/index.js) as a child process,
// so they cover what consumers of the action actually execute.

const mock = new MockEnvironment();

before(() => mock.start());
after(() => mock.stop());
beforeEach(() => mock.reset());

test("uploads the SBOM and reports the queued import", async () => {
  const result = await mock.run({
    "project-id": project("happy"),
    "software-item-name": "demo-app",
    version: "1.0.0",
    "auto-create": "false",
  });
  assert.equal(result.code, 0, result.log);
  assert.deepEqual(result.outputs, {
    status: "queued",
    "import-id": IMPORT_ID,
    "software-item-name": "demo-app",
    version: "1.0.0",
    "component-count": "3",
  });
  assert.match(result.summary, /queued/);
  assert.match(result.summary, /demo-app/);

  assert.equal(mock.apiRequests.length, 1);
  const upload = mock.apiRequests[0]!;
  assert.equal(upload.method, "POST");
  assert.equal(upload.url, `/api/v1/projects/${project("happy")}/sbom`);
  assert.equal(upload.authorization, "Bearer e2e.oidc.token-1");
  assert.match(upload.body, /name="sbom"; filename="sbom.json"/);
  assert.match(upload.body, /"bomFormat":"CycloneDX"/);
  assert.match(upload.body, /name="auto_create"\r\n\r\nfalse/);
  assert.match(upload.body, /name="software_item_name"\r\n\r\ndemo-app/);
  assert.match(upload.body, /name="version"\r\n\r\n1\.0\.0/);
});

test("requests the token for the origin of api-url by default", async () => {
  const derived = await mock.run({
    "project-id": project("happy"),
    audience: "",
  });
  assert.equal(derived.code, 0, derived.log);
  const explicit = await mock.run({ "project-id": project("happy") });
  assert.equal(explicit.code, 0, explicit.log);
  assert.deepEqual(mock.tokenAudiences, [
    new URL(mock.apiUrl).origin,
    "https://td.e2e.test",
  ]);
});

test("never prints the OIDC token", async () => {
  const result = await mock.run({ "project-id": project("happy") });
  const withoutMask = result.log.replace(/^::add-mask::.*$/gm, "");
  assert.equal(withoutMask.includes("e2e.oidc.token-1"), false);
  assert.match(result.log, /^::add-mask::e2e\.oidc\.token-1$/m);
});

test("reports an SBOM that was already imported", async () => {
  const result = await mock.run({
    "project-id": project("existing"),
    "wait-for-completion": "true",
  });
  assert.equal(result.code, 0, result.log);
  assert.equal(result.outputs["status"], "existing");
  assert.equal(result.outputs["software-item-version-id"], "12");
  assert.equal(mock.apiRequests.length, 1, "an existing SBOM is not polled");
});

test("waits for completion and reports the final status", async () => {
  const result = await mock.run({
    "project-id": project("happy"),
    "wait-for-completion": "true",
  });
  assert.equal(result.code, 0, result.log);
  assert.equal(result.outputs["status"], "completed");
  assert.equal(result.outputs["software-item-version-id"], "77");
  assert.match(result.summary, /completed/);
  assert.equal(
    mock.apiRequests[1]!.url,
    `/api/v1/projects/${project("happy")}/sbom/imports/${IMPORT_ID}`,
  );
});

test("server-supplied text cannot inject workflow commands", async () => {
  const result = await mock.run({ "project-id": project("inject") });
  assert.equal(result.code, 0, result.log);
  const ours = new Set(["group", "endgroup", "debug", "add-mask"]);
  const commands = workflowCommands(result.log).filter((c) => !ours.has(c));
  // Besides the toolkit commands, only our warning about the non-TD host
  assert.deepEqual(commands, ["warning"]);
  // and the only value masked is the token, not what the server asked for
  assert.deepEqual(
    [...new Set(result.log.match(/^::add-mask::.*$/gm))],
    ["::add-mask::e2e.oidc.token-1"],
  );
  assert.match(
    result.log,
    /software item: app ::error title=Spoofed::injected,/,
  );
});

test("legacy ##[command] markers from the server are neutralised", async () => {
  const result = await mock.run({ "project-id": project("legacy-inject") });
  assert.equal(result.code, 0, result.log);
  assert.equal(result.log.includes("##["), false);
  assert.match(result.log, /SBOM already imported: dup ## \[error\]spoofed/);
});

test("waiting fails when the API returns no import ID", async () => {
  const waiting = await mock.run({
    "project-id": project("no-import-id"),
    "wait-for-completion": "true",
  });
  assert.equal(waiting.code, 1);
  assert.match(waiting.log, /did not return an import ID/);
  assert.equal(waiting.outputs["status"], "queued");

  const notWaiting = await mock.run({ "project-id": project("no-import-id") });
  assert.equal(notWaiting.code, 0, notWaiting.log);
});

test("fails when a 200 response carries no status", async () => {
  const result = await mock.run({ "project-id": project("empty-object") });
  assert.equal(result.code, 1);
  assert.match(
    result.log,
    /::error::Unexpected response from API: missing or unknown status/,
  );
  assert.equal(result.log.includes("Cannot read properties"), false);
});

test("accepts null optional fields in a successful response", async () => {
  const result = await mock.run({ "project-id": project("null-fields") });
  assert.equal(result.code, 0, result.log);
  assert.deepEqual(result.outputs, {
    status: "queued",
    "import-id": IMPORT_ID,
  });
});

test("shows the server's detail for a rejected SBOM", async () => {
  const result = await mock.run({ "project-id": project("invalid-sbom") });
  assert.equal(result.code, 1);
  assert.match(result.log, /Upload failed \(HTTP 422\): Invalid SBOM/);
  assert.match(result.log, /components\[3\]\.purl is not a valid package URL/);
});

test("an unknown error code is printed as text", async () => {
  const result = await mock.run({ "project-id": project("prototype-code") });
  assert.equal(result.code, 1);
  assert.match(result.log, /Upload failed \(HTTP 400\): constructor: odd/);
});

test("does not follow a redirect with the SBOM", async () => {
  const result = await mock.run({ "project-id": project("redirect") });
  assert.equal(result.code, 1);
  assert.match(result.log, /was redirected \(HTTP 307\)/);
  assert.deepEqual(mock.sinkRequests, []);
});

test("retries an upload the server was too busy to accept", async () => {
  const result = await mock.run({ "project-id": project("busy-once") });
  assert.equal(result.code, 0, result.log);
  assert.equal(mock.apiRequests.length, 2);
  assert.equal(result.outputs["status"], "queued");
});

test("refreshes an expired token while polling", async () => {
  const result = await mock.run({
    "project-id": project("poll-expired"),
    "wait-for-completion": "true",
  });
  assert.equal(result.code, 0, result.log);
  assert.equal(result.outputs["status"], "completed");
  assert.equal(mock.tokenRequests, 2);
  assert.equal(
    mock.apiRequests.at(-1)!.authorization,
    "Bearer e2e.oidc.token-2",
  );
  assert.match(result.log, /^::add-mask::e2e\.oidc\.token-2$/m);
});

test("a token refresh that never answers cannot outlast poll-timeout", async () => {
  mock.answerTokenRequests = 1;
  const result = await mock.run({
    "project-id": project("poll-expired"),
    "wait-for-completion": "true",
    "poll-timeout": "2",
  });
  assert.equal(result.code, 1);
  assert.match(result.log, /Timed out after 2s waiting for import to complete/);
  assert.equal(mock.tokenRequests, 2);
  // The process can only exit this soon if the refresh request was
  // cancelled: an open request would keep it alive
  assert.ok(result.durationMs < 15_000, `took ${result.durationMs}ms`);
});

test("stops polling at once on an authorisation error", async () => {
  const result = await mock.run({
    "project-id": project("poll-forbidden"),
    "wait-for-completion": "true",
    "poll-timeout": "30",
  });
  assert.equal(result.code, 1);
  assert.match(result.log, /Could not check the import status \(HTTP 403\)/);
  assert.equal(result.log.includes("Timed out"), false);
  assert.ok(result.durationMs < 10_000, `took ${result.durationMs}ms`);
  assert.equal(result.outputs["status"], "queued");
  assert.match(result.summary, /queued/);
});

test("poll-timeout bounds a response that stalls mid-body", async () => {
  const result = await mock.run({
    "project-id": project("poll-stalled"),
    "wait-for-completion": "true",
    "poll-timeout": "2",
  });
  assert.equal(result.code, 1);
  assert.match(result.log, /Timed out after 2s waiting for import to complete/);
  assert.ok(result.durationMs < 15_000, `took ${result.durationMs}ms`);
  assert.match(result.summary, /timed out waiting/);
});

test("fails the step when the import fails", async () => {
  const result = await mock.run({
    "project-id": project("poll-failed"),
    "wait-for-completion": "true",
  });
  assert.equal(result.code, 1);
  assert.equal(result.outputs["status"], "failed");
  assert.match(
    result.log,
    /::error::Import failed: components\[0\] is invalid ::warning::spoofed/,
  );
  assert.match(result.summary, /failed/);
});

test("a successful upload survives a missing job summary file", async () => {
  const result = await mock.run(
    { "project-id": project("happy") },
    { GITHUB_STEP_SUMMARY: "" },
  );
  assert.equal(result.code, 0, result.log);
  assert.match(result.log, /Job summary was not written/);
});

test("explains a network failure", async () => {
  const result = await mock.run({
    "project-id": project("happy"),
    "api-url": `https://localhost:${mock.closedPort}`,
  });
  assert.equal(result.code, 1);
  assert.match(
    result.log,
    /Upload failed: POST https:\/\/localhost:\d+\/.* failed: .*ECONNREFUSED/,
  );
});

test("routes the upload through HTTPS_PROXY", async () => {
  const result = await mock.run(
    {
      "project-id": project("happy"),
      "api-url": `https://${PROXIED_HOST}:${mock.apiPort}`,
    },
    { HTTPS_PROXY: `http://127.0.0.1:${mock.proxyPort}` },
  );
  assert.equal(result.code, 0, result.log);
  assert.deepEqual(mock.proxyConnects, [`${PROXIED_HOST}:${mock.apiPort}`]);
  assert.equal(mock.apiRequests.length, 1);
});

test("rejects unsafe inputs before requesting a token", async (t) => {
  const cases: [string, Record<string, string>, RegExp][] = [
    [
      "plain HTTP api-url",
      { "project-id": project("happy"), "api-url": "http://localhost:1" },
      /api-url must use HTTPS/,
    ],
    [
      "non-numeric project-id",
      { "project-id": "my-project" },
      /project-id must be the numeric ID/,
    ],
    [
      "path traversal in project-id",
      { "project-id": ".." },
      /project-id must be the numeric ID/,
    ],
    [
      "Threat Detective audience for another host",
      {
        "project-id": project("happy"),
        audience: "https://eu.threatdetectivehq.com",
      },
      /Refusing to send/,
    ],
    [
      "malformed poll-timeout",
      { "project-id": project("happy"), "poll-timeout": "12abc" },
      /poll-timeout must be a whole number/,
    ],
    [
      "file outside the workspace",
      { "project-id": project("happy"), "sbom-file": "/etc/hosts" },
      /must be within the workspace/,
    ],
    [
      "missing file",
      { "project-id": project("happy"), "sbom-file": "nope.json" },
      /SBOM file not found/,
    ],
  ];
  for (const [name, inputs, expected] of cases) {
    await t.test(name, async () => {
      mock.reset();
      const result = await mock.run(inputs);
      assert.equal(result.code, 1);
      assert.match(result.log, expected);
      assert.equal(mock.tokenRequests, 0, "no OIDC token may be minted");
      assert.equal(mock.apiRequests.length, 0);
    });
  }
});

test("prints the server's reason when a trusted repository is refused", async () => {
  const result = await mock.run({ "project-id": project("pull-request-run") });
  assert.equal(result.code, 1);
  assert.match(
    result.log,
    /^::error::Upload failed \(HTTP 403\): This run is for a pull request\. Upload from a push to a protected branch or tag\. \(pull_request_run\)$/m,
  );
});

test("fails clearly when the OIDC token cannot be obtained", async () => {
  const result = await mock.run(
    { "project-id": project("happy") },
    { ACTIONS_ID_TOKEN_REQUEST_URL: "" },
  );
  assert.equal(result.code, 1);
  assert.match(result.log, /Failed to acquire OIDC token/);
  assert.match(result.log, /id-token: write/);
  assert.equal(mock.apiRequests.length, 0);
});
