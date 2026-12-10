import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as path from "node:path";
import { test } from "node:test";
import { Inputs, readInputs } from "../src/inputs";
import { readActionInputs } from "./e2e/mock";

const root = path.resolve(__dirname, "../..");

test("action.yml declares exactly the inputs the code reads", () => {
  const read: string[] = [];
  readInputs((name) => {
    read.push(name);
    return name === "project-id"
      ? "1"
      : name === "sbom-file"
        ? "sbom.json"
        : "";
  });
  assert.deepEqual(Object.keys(readActionInputs()).sort(), read.sort());
});

test("the defaults in action.yml are accepted by the code", () => {
  const declared = readActionInputs();
  const inputs: Inputs = readInputs((name) => {
    if (name === "project-id") return "1";
    if (name === "sbom-file") return "sbom.json";
    return declared[name]?.default ?? "";
  });
  assert.equal(inputs.apiUrl, "https://eu.threatdetectivehq.com");
  assert.equal(inputs.audience, "https://eu.threatdetectivehq.com");
  assert.equal(inputs.autoCreate, true);
  assert.equal(inputs.waitForCompletion, false);
  assert.equal(inputs.pollTimeoutSeconds, 120);
});

test("audience has no default in action.yml and is marked deprecated", () => {
  // The default is derived from api-url in code. A default here would pin
  // the audience to one instance whatever api-url says.
  assert.equal(readActionInputs()["audience"]?.default, undefined);
  const action = fs.readFileSync(path.join(root, "action.yml"), "utf8");
  assert.match(action, /audience:\n(?: {4}.*\n)* {4}deprecationMessage: /);
});

test("action.yml runs the committed bundle on a supported runtime", () => {
  const action = fs.readFileSync(path.join(root, "action.yml"), "utf8");
  assert.match(action, /^  using: 'node24'$/m);
  assert.match(action, /^  main: 'dist\/index.js'$/m);
  assert.ok(fs.existsSync(path.join(root, "dist/index.js")));
});

test("package.json version is a plain semantic version", () => {
  const pkg = JSON.parse(
    fs.readFileSync(path.join(root, "package.json"), "utf8"),
  ) as { version: string };
  assert.match(pkg.version, /^[0-9]+\.[0-9]+\.[0-9]+$/);
});
