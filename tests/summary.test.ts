import assert from "node:assert/strict";
import { test } from "node:test";
import { summaryRows } from "../src/summary";

test("summaryRows prefers the final import status and escapes HTML", () => {
  const rows = summaryRows(
    {
      status: "queued",
      importId: "11111111-2222-3333-4444-555555555555",
      softwareItemName: "<script>alert(1)</script>",
      version: "1&2",
      componentCount: 1,
    },
    {
      status: "completed",
      componentCount: 5,
      softwareItemVersionId: "9",
      errorMessages: [],
    },
    "completed",
  );
  const table = Object.fromEntries(rows);
  assert.match(table["Status"] ?? "", /completed$/);
  assert.equal(table["Software Item"], "&lt;script&gt;alert(1)&lt;/script&gt;");
  assert.equal(table["Version"], "1&amp;2");
  assert.equal(table["Components"], "5");
  assert.equal(table["Software Item Version ID"], "9");
});

test("summaryRows shows placeholders for missing values", () => {
  const table = Object.fromEntries(
    summaryRows({ status: "existing" }, null, "existing"),
  );
  assert.equal(table["Software Item"], "—");
  assert.equal(table["Components"], "—");
  assert.equal(table["Import ID"], "—");
});
