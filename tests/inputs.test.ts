import assert from "node:assert/strict";
import { test } from "node:test";
import {
  DEFAULT_API_URL,
  isThreatDetectiveHost,
  parseApiUrl,
  parseBoolean,
  parsePollTimeout,
  parseProjectId,
  readInputs,
  resolveAudience,
} from "../src/inputs";
import { ActionError } from "../src/text";

const reader =
  (values: Record<string, string>) =>
  (name: string): string =>
    values[name] ?? "";

test("readInputs applies defaults when optional inputs are empty", () => {
  const inputs = readInputs(
    reader({ "project-id": "2", "sbom-file": "sbom.json" }),
  );
  assert.deepEqual(inputs, {
    projectId: "2",
    sbomFile: "sbom.json",
    apiUrl: DEFAULT_API_URL,
    audience: DEFAULT_API_URL,
    softwareItemName: "",
    version: "",
    autoCreate: true,
    waitForCompletion: false,
    pollTimeoutSeconds: 120,
  });
});

test("readInputs requires project-id and sbom-file", () => {
  assert.throws(() => readInputs(reader({ "sbom-file": "a" })), /project-id/);
  assert.throws(() => readInputs(reader({ "project-id": "2" })), /sbom-file/);
});

test("parseProjectId accepts numeric IDs", () => {
  for (const id of ["2", "12345", "007", "123456789012345678"]) {
    assert.equal(parseProjectId(id), id);
  }
});

test("parseProjectId rejects anything that is not a plain number", () => {
  for (const id of [
    "proj_a-1",
    "A1b2",
    "2a",
    "1.5",
    "1e3",
    "+2",
    " 2",
    "٢",
    "1234567890123456789",
  ]) {
    assert.throws(() => parseProjectId(id), /numeric ID/, id);
  }
});

test("parseProjectId rejects anything that could alter the URL path", () => {
  for (const id of [
    "..",
    ".",
    "a/b",
    "a b",
    "../sbom",
    "2?x=1",
    "2#f",
    "%2e%2e",
    "-1",
  ]) {
    assert.throws(() => parseProjectId(id), ActionError, id);
  }
});

test("parseApiUrl normalises trailing slashes and keeps a path prefix", () => {
  assert.equal(parseApiUrl("https://example.com/"), "https://example.com");
  assert.equal(
    parseApiUrl("https://example.com:8443/td//"),
    "https://example.com:8443/td",
  );
  assert.equal(parseApiUrl(""), DEFAULT_API_URL);
});

test("parseApiUrl rejects insecure or ambiguous URLs", () => {
  assert.throws(() => parseApiUrl("http://example.com"), /HTTPS/);
  assert.throws(() => parseApiUrl("not a url"), /not a valid URL/);
  assert.throws(
    () => parseApiUrl("https://user:pw@example.com"),
    /credentials/,
  );
  assert.throws(() => parseApiUrl("https://example.com/?q="), /query string/);
  assert.throws(() => parseApiUrl("https://example.com/#x"), /query string/);
});

test("parseApiUrl does not echo a URL that may contain credentials", () => {
  assert.throws(
    () => parseApiUrl("https://user:hunter2@example.com"),
    (error: Error) => !error.message.includes("hunter2"),
  );
});

test("isThreatDetectiveHost matches the domain and its subdomains only", () => {
  assert.equal(isThreatDetectiveHost("threatdetectivehq.com"), true);
  assert.equal(isThreatDetectiveHost("EU.threatdetectivehq.com"), true);
  assert.equal(isThreatDetectiveHost("evilthreatdetectivehq.com"), false);
  assert.equal(
    isThreatDetectiveHost("threatdetectivehq.com.evil.example"),
    false,
  );
});

test("resolveAudience defaults to the origin of api-url", () => {
  // Unchanged for the default instance
  assert.equal(
    resolveAudience("", DEFAULT_API_URL),
    "https://eu.threatdetectivehq.com",
  );
  assert.equal(
    resolveAudience("", "https://us.threatdetectivehq.com"),
    "https://us.threatdetectivehq.com",
  );
  // Scheme, host and port only: no path, no trailing slash
  assert.equal(
    resolveAudience("", "https://td.internal.example:8443/threat/detective"),
    "https://td.internal.example:8443",
  );
});

test("resolveAudience lets an explicit audience win", () => {
  assert.equal(
    resolveAudience("custom", "https://td.internal.example"),
    "custom",
  );
  assert.equal(
    resolveAudience(
      "https://eu.threatdetectivehq.com",
      "https://us.threatdetectivehq.com",
    ),
    "https://eu.threatdetectivehq.com",
  );
});

test("resolveAudience never pairs a Threat Detective audience with another host", () => {
  for (const audience of [
    "https://eu.threatdetectivehq.com",
    "https://us.threatdetectivehq.com/",
  ]) {
    assert.throws(
      () => resolveAudience(audience, "https://td.internal.example"),
      /Refusing to send/,
    );
  }
});

test("parsePollTimeout accepts whole seconds in range only", () => {
  assert.equal(parsePollTimeout(""), 120);
  assert.equal(parsePollTimeout("60"), 60);
  for (const bad of ["0", "-5", "12abc", "1e3", "1.5", "21601", " "]) {
    assert.throws(() => parsePollTimeout(bad), ActionError, bad);
  }
});

test("parseBoolean falls back when empty and rejects other values", () => {
  assert.equal(parseBoolean("x", "", true), true);
  assert.equal(parseBoolean("x", "TRUE", false), true);
  assert.equal(parseBoolean("x", "false", true), false);
  assert.throws(() => parseBoolean("auto-create", "yes", true), /auto-create/);
});
