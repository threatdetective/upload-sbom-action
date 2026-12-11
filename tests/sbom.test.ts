import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { after, before, test } from "node:test";
import { readSbomFile } from "../src/sbom";

let root: string;
let workspace: string;
let outside: string;

before(() => {
  root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "sbom-test-")));
  workspace = path.join(root, "workspace");
  outside = path.join(root, "outside");
  fs.mkdirSync(workspace);
  fs.mkdirSync(outside);
  fs.writeFileSync(
    path.join(workspace, "sbom.json"),
    '{"bomFormat":"CycloneDX"}',
  );
  fs.writeFileSync(path.join(workspace, "empty.json"), "");
  fs.writeFileSync(path.join(outside, "secret.txt"), "secret");
});

after(() => {
  fs.rmSync(root, { recursive: true, force: true });
});

test("reads a file inside the workspace", () => {
  const sbom = readSbomFile(path.join(workspace, "sbom.json"), workspace);
  assert.equal(sbom.name, "sbom.json");
  assert.equal(sbom.content.toString(), '{"bomFormat":"CycloneDX"}');
});

test("reports a missing file", () => {
  assert.throws(
    () => readSbomFile(path.join(workspace, "missing.json"), workspace),
    /SBOM file not found/,
  );
});

test("rejects a path outside the workspace", () => {
  assert.throws(
    () => readSbomFile(path.join(outside, "secret.txt"), workspace),
    /must be within the workspace/,
  );
  assert.throws(
    () =>
      readSbomFile(
        path.join(workspace, "..", "outside", "secret.txt"),
        workspace,
      ),
    /must be within the workspace/,
  );
});

test("rejects a sibling directory that shares the workspace prefix", () => {
  const sibling = `${workspace}-evil`;
  fs.mkdirSync(sibling);
  fs.writeFileSync(path.join(sibling, "sbom.json"), "{}");
  assert.throws(
    () => readSbomFile(path.join(sibling, "sbom.json"), workspace),
    /must be within the workspace/,
  );
});

test(
  "rejects a symlink that escapes the workspace",
  { skip: process.platform === "win32" },
  () => {
    const link = path.join(workspace, "link.json");
    fs.symlinkSync(path.join(outside, "secret.txt"), link);
    assert.throws(
      () => readSbomFile(link, workspace),
      /must be within the workspace/,
    );
  },
);

test("rejects directories and empty files", () => {
  assert.throws(
    () => readSbomFile(workspace, workspace),
    /not a regular file|Unable to open/,
  );
  assert.throws(
    () => readSbomFile(path.join(workspace, "empty.json"), workspace),
    /SBOM file is empty/,
  );
});

test(
  "rejects a FIFO without blocking",
  { skip: process.platform === "win32" },
  () => {
    const fifo = path.join(workspace, "pipe.json");
    execFileSync("mkfifo", [fifo]);
    assert.throws(() => readSbomFile(fifo, workspace), /not a regular file/);
  },
);

test("rejects files over the size limit", () => {
  const big = path.join(workspace, "big.json");
  const fd = fs.openSync(big, "w");
  fs.ftruncateSync(fd, 50 * 1024 * 1024 + 1);
  fs.closeSync(fd);
  assert.throws(() => readSbomFile(big, workspace), /exceeds the maximum size/);
});

test("skips the workspace check when no workspace is defined", () => {
  const sbom = readSbomFile(path.join(outside, "secret.txt"), undefined);
  assert.equal(sbom.content.toString(), "secret");
});
