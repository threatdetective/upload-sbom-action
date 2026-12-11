import assert from "node:assert/strict";
import { test } from "node:test";
import {
  describeError,
  escapeHtml,
  formatBytes,
  sanitizeForLog,
  truncate,
} from "../src/text";

test("sanitizeForLog keeps a value with newlines on a single line", () => {
  const hostile = "dup\n::error title=Spoofed::x\r\n::add-mask::secret";
  const clean = sanitizeForLog(hostile);
  assert.equal(clean.includes("\n"), false);
  assert.equal(clean.includes("\r"), false);
  assert.equal(clean, "dup ::error title=Spoofed::x ::add-mask::secret");
});

test("sanitizeForLog strips other control characters and separators", () => {
  const separators = String.fromCharCode(0x2028) + String.fromCharCode(0x85);
  assert.equal(sanitizeForLog(`a\x00\x1b[31mb${separators}c`), "a [31mb c");
});

test("sanitizeForLog breaks up legacy ##[command] markers", () => {
  assert.equal(
    sanitizeForLog("ok ##[error]spoofed ##[stop-commands]x"),
    "ok ## [error]spoofed ## [stop-commands]x",
  );
});

test("sanitizeForLog stringifies non-strings and truncates", () => {
  assert.equal(sanitizeForLog(42), "42");
  assert.equal(sanitizeForLog(null), "null");
  assert.equal(sanitizeForLog("x".repeat(20), 5), "xxxxx... (truncated)");
});

test("truncate leaves short strings alone", () => {
  assert.equal(truncate("abc", 3), "abc");
});

test("escapeHtml escapes markup characters", () => {
  assert.equal(
    escapeHtml(`<img src=x onerror="a('b')">&`),
    "&lt;img src=x onerror=&quot;a(&#39;b&#39;)&quot;&gt;&amp;",
  );
});

test("formatBytes picks a readable unit", () => {
  assert.equal(formatBytes(512), "512 B");
  assert.equal(formatBytes(2048), "2.0 KB");
  assert.equal(formatBytes(5 * 1024 * 1024), "5.0 MB");
});

test("describeError includes the cause chain", () => {
  const cause = Object.assign(new Error("connect ECONNREFUSED 127.0.0.1:9"), {
    code: "ECONNREFUSED",
  });
  const error = new TypeError("fetch failed", { cause });
  assert.equal(
    describeError(error),
    "fetch failed: connect ECONNREFUSED 127.0.0.1:9",
  );
});

test("describeError handles aggregate causes and non-errors", () => {
  const aggregate = new AggregateError(
    [
      new Error("connect ECONNREFUSED ::1:9"),
      new Error("connect ECONNREFUSED 127.0.0.1:9"),
    ],
    "",
  );
  assert.equal(
    describeError(new TypeError("fetch failed", { cause: aggregate })),
    "fetch failed: connect ECONNREFUSED ::1:9; connect ECONNREFUSED 127.0.0.1:9",
  );
  assert.equal(describeError("plain string"), "plain string");
  assert.equal(describeError(undefined), "unknown error");
});
