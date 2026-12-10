import { execFile, execFileSync } from "node:child_process";
import * as fs from "node:fs";
import * as http from "node:http";
import * as https from "node:https";
import * as net from "node:net";
import * as os from "node:os";
import * as path from "node:path";

export const IMPORT_ID = "11111111-2222-3333-4444-555555555555";
/** Resolves nowhere: only reachable through the mock proxy. */
export const PROXIED_HOST = "api.sbom.test";

const REPO_ROOT = path.resolve(__dirname, "../../..");
const ACTION_ENTRY = path.join(REPO_ROOT, "dist/index.js");

export interface ActionInput {
  required: boolean;
  default?: string;
}

/**
 * Reads the inputs block of action.yml. The runner fills in these defaults
 * before starting the action, so the tests must do the same. This is a
 * deliberately small parser for the flat structure of that block rather
 * than a YAML dependency.
 */
export function readActionInputs(): Record<string, ActionInput> {
  const lines = fs
    .readFileSync(path.join(REPO_ROOT, "action.yml"), "utf8")
    .split(/\r?\n/);
  const inputs: Record<string, ActionInput> = {};
  let inside = false;
  let current: ActionInput | undefined;
  for (const line of lines) {
    if (/^\S/.test(line)) {
      inside = line.startsWith("inputs:");
      continue;
    }
    if (!inside) continue;
    const name = /^ {2}([a-z0-9-]+):\s*$/.exec(line)?.[1];
    if (name) {
      current = { required: false };
      inputs[name] = current;
      continue;
    }
    const property = /^ {4}(required|default):\s*(.*)$/.exec(line);
    if (!property || !current) continue;
    const value = (property[2] ?? "").replace(/^(['"])(.*)\1$/, "$2");
    if (property[1] === "required") current.required = value === "true";
    else current.default = value;
  }
  return inputs;
}

export interface ApiRequest {
  method: string;
  url: string;
  authorization: string;
  body: string;
}

export interface RunResult {
  code: number;
  log: string;
  outputs: Record<string, string>;
  summary: string;
  durationMs: number;
}

function listen(server: net.Server): Promise<number> {
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () =>
      resolve((server.address() as net.AddressInfo).port),
    );
  });
}

function json(
  res: http.ServerResponse,
  status: number,
  body: unknown,
  headers: Record<string, string> = {},
): void {
  res.writeHead(status, { "content-type": "application/json", ...headers });
  res.end(JSON.stringify(body));
}

/**
 * Everything the action talks to, on loopback: the GitHub OIDC endpoint, a
 * Threat Detective API over HTTPS whose behaviour is selected by the
 * project ID, a plain-HTTP sink that must never be reached, and a CONNECT
 * proxy.
 */
// project-id must be numeric, so each scenario gets a number and the mock
// API maps the number in the URL back to the scenario.
const scenarioIds = new Map<string, string>();
const scenarioNames = new Map<string, string>();

/** The project ID that selects a scenario in the mock API. */
export function project(scenario: string): string {
  let id = scenarioIds.get(scenario);
  if (!id) {
    id = String(1000 + scenarioIds.size);
    scenarioIds.set(scenario, id);
    scenarioNames.set(id, scenario);
  }
  return id;
}

export class MockEnvironment {
  readonly apiRequests: ApiRequest[] = [];
  readonly sinkRequests: string[] = [];
  readonly proxyConnects: string[] = [];
  tokenRequests = 0;
  tokenAudiences: (string | null)[] = [];
  /** Token requests after this many are accepted but never answered. */
  answerTokenRequests = Infinity;

  apiPort = 0;
  private oidcPort = 0;
  private sinkPort = 0;
  proxyPort = 0;
  /** A port with nothing listening on it. */
  closedPort = 0;

  private dir = "";
  private workspace = "";
  private certPath = "";
  private servers: net.Server[] = [];
  private uploadAttempts = new Map<string, number>();
  private runCounter = 0;

  async start(): Promise<void> {
    this.dir = fs.realpathSync(
      fs.mkdtempSync(path.join(os.tmpdir(), "sbom-e2e-")),
    );
    this.workspace = path.join(this.dir, "workspace");
    fs.mkdirSync(this.workspace);
    fs.writeFileSync(
      path.join(this.workspace, "sbom.json"),
      JSON.stringify({
        bomFormat: "CycloneDX",
        specVersion: "1.5",
        components: [],
      }),
    );

    const keyPath = path.join(this.dir, "key.pem");
    this.certPath = path.join(this.dir, "cert.pem");
    // A throwaway self-signed certificate: the action insists on HTTPS
    execFileSync(
      "openssl",
      [
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-days",
        "1",
        "-keyout",
        keyPath,
        "-out",
        this.certPath,
        "-subj",
        "/CN=localhost",
        "-addext",
        `subjectAltName=DNS:localhost,DNS:${PROXIED_HOST},IP:127.0.0.1`,
      ],
      { stdio: "ignore" },
    );

    const oidc = http.createServer((req, res) => {
      if (req.headers.authorization !== "Bearer runtime-token") {
        return json(res, 401, { message: "bad runtime token" });
      }
      this.tokenRequests++;
      if (this.tokenRequests > this.answerTokenRequests) return;
      this.tokenAudiences.push(
        new URL(req.url ?? "/", "http://oidc").searchParams.get("audience"),
      );
      json(res, 200, { value: `e2e.oidc.token-${this.tokenRequests}` });
    });
    this.oidcPort = await listen(oidc);

    const sink = http.createServer((req, res) => {
      this.sinkRequests.push(`${req.method} ${req.url}`);
      json(res, 200, { status: "existing", message: "served by the sink" });
    });
    this.sinkPort = await listen(sink);

    const api = https.createServer(
      { key: fs.readFileSync(keyPath), cert: fs.readFileSync(this.certPath) },
      (req, res) => {
        const chunks: Buffer[] = [];
        req.on("data", (chunk: Buffer) => chunks.push(chunk));
        req.on("end", () => {
          const request: ApiRequest = {
            method: req.method ?? "",
            url: req.url ?? "",
            authorization: req.headers.authorization ?? "",
            body: Buffer.concat(chunks).toString("latin1"),
          };
          this.apiRequests.push(request);
          this.route(request, res);
        });
      },
    );
    this.apiPort = await listen(api);

    const proxy = net.createServer((client) => {
      client.once("data", (head) => {
        const target = /^CONNECT (\S+) HTTP/.exec(head.toString("latin1"))?.[1];
        if (!target) return client.destroy();
        this.proxyConnects.push(target);
        const upstream = net.connect(this.apiPort, "127.0.0.1", () => {
          client.write("HTTP/1.1 200 Connection Established\r\n\r\n");
          client.pipe(upstream);
          upstream.pipe(client);
        });
        upstream.on("error", () => client.destroy());
        client.on("error", () => upstream.destroy());
      });
    });
    this.proxyPort = await listen(proxy);

    const unused = net.createServer();
    this.closedPort = await listen(unused);
    await new Promise((resolve) => unused.close(resolve));

    this.servers = [oidc, sink, api, proxy];
  }

  async stop(): Promise<void> {
    for (const server of this.servers) {
      if ("closeAllConnections" in server) {
        (server as http.Server).closeAllConnections();
      }
      server.close();
    }
    fs.rmSync(this.dir, { recursive: true, force: true });
  }

  reset(): void {
    this.apiRequests.length = 0;
    this.sinkRequests.length = 0;
    this.proxyConnects.length = 0;
    this.uploadAttempts.clear();
    this.tokenRequests = 0;
    this.tokenAudiences = [];
    this.answerTokenRequests = Infinity;
  }

  get apiUrl(): string {
    return `https://localhost:${this.apiPort}`;
  }

  private route(request: ApiRequest, res: http.ServerResponse): void {
    const match =
      /^\/api\/v1\/projects\/([^/]+)\/sbom(\/imports\/[^/]+)?$/.exec(
        request.url,
      );
    if (!match)
      return json(res, 404, { error: "not_found", message: "no such route" });
    const scenario = scenarioNames.get(match[1] ?? "") ?? "";
    const queued = {
      status: "queued",
      import_id: IMPORT_ID,
      software_item_name: "demo-app",
      version: "1.0.0",
      component_count: 3,
    };

    if (match[2]) {
      switch (scenario) {
        case "poll-expired":
          return request.authorization.endsWith("token-1")
            ? json(res, 401, { error: "token_expired", message: "expired" })
            : json(res, 200, {
                id: IMPORT_ID,
                status: "completed",
                component_count: 3,
                software_item_version_id: 77,
              });
        case "poll-forbidden":
          return json(res, 403, {
            error: "insufficient_scope",
            message: "read scope missing",
          });
        case "poll-stalled":
          res.writeHead(200, { "content-type": "application/json" });
          res.write('{"status":');
          return;
        case "poll-failed":
          return json(res, 200, {
            id: IMPORT_ID,
            status: "failed",
            error_messages: ["components[0] is invalid\n::warning::spoofed"],
          });
        default:
          return json(res, 200, {
            id: IMPORT_ID,
            status: "completed",
            component_count: 3,
            software_item_version_id: 77,
          });
      }
    }

    switch (scenario) {
      case "pull-request-run":
        return json(res, 403, {
          error: "pull_request_run",
          message:
            "This run is for a pull request. Upload from a push to a protected branch or tag.",
        });
      case "existing":
        return json(res, 200, {
          status: "existing",
          message: "duplicate serial number",
          software_item_version_id: 12,
        });
      case "inject":
        return json(res, 200, {
          status: "queued",
          import_id: IMPORT_ID,
          software_item_name: "app\n::error title=Spoofed::injected",
          version: "1\r\n::add-mask::CycloneDX",
          message: "x",
        });
      case "no-import-id":
        return json(res, 200, {
          status: "queued",
          software_item_name: "demo-app",
        });
      case "legacy-inject":
        return json(res, 200, {
          status: "existing",
          message: "dup ##[error]spoofed",
        });
      case "empty-object":
        return json(res, 200, {});
      case "null-fields":
        return json(res, 200, {
          status: "queued",
          import_id: IMPORT_ID,
          component_count: null,
          software_item_name: null,
        });
      case "prototype-code":
        return json(res, 400, { error: "constructor", message: "odd" });
      case "invalid-sbom":
        return json(res, 422, {
          error: "validation_error",
          message: "components[3].purl is not a valid package URL",
        });
      case "redirect":
        res.writeHead(307, {
          location: `http://127.0.0.1:${this.sinkPort}/stolen`,
        });
        return void res.end();
      case "busy-once": {
        const attempt = (this.uploadAttempts.get(scenario) ?? 0) + 1;
        this.uploadAttempts.set(scenario, attempt);
        return attempt === 1
          ? json(
              res,
              503,
              { error: "unavailable", message: "try again" },
              { "retry-after": "0" },
            )
          : json(res, 200, queued);
      }
      default:
        return json(res, 200, queued);
    }
  }

  /** Runs the bundled action exactly as the runner would: `node dist/index.js`. */
  run(
    inputs: Record<string, string>,
    env: Record<string, string> = {},
  ): Promise<RunResult> {
    const id = ++this.runCounter;
    const outputFile = path.join(this.dir, `output-${id}.txt`);
    const summaryFile = path.join(this.dir, `summary-${id}.md`);
    fs.writeFileSync(outputFile, "");
    fs.writeFileSync(summaryFile, "");

    const childEnv: Record<string, string> = {
      PATH: process.env["PATH"] ?? "",
      NODE_EXTRA_CA_CERTS: this.certPath,
      GITHUB_WORKSPACE: this.workspace,
      GITHUB_OUTPUT: outputFile,
      GITHUB_STEP_SUMMARY: summaryFile,
      ACTIONS_ID_TOKEN_REQUEST_URL: `http://127.0.0.1:${this.oidcPort}/token?api-version=1`,
      ACTIONS_ID_TOKEN_REQUEST_TOKEN: "runtime-token",
    };
    const allInputs: Record<string, string> = {};
    for (const [name, input] of Object.entries(readActionInputs())) {
      if (input.default !== undefined) allInputs[name] = input.default;
    }
    Object.assign(allInputs, {
      "sbom-file": "sbom.json",
      "api-url": this.apiUrl,
      audience: "https://td.e2e.test",
      ...inputs,
    });
    for (const [name, value] of Object.entries(allInputs)) {
      childEnv[`INPUT_${name.toUpperCase()}`] = value;
    }
    Object.assign(childEnv, env);
    for (const [name, value] of Object.entries(childEnv)) {
      if (value === "") delete childEnv[name];
    }

    const started = Date.now();
    return new Promise((resolve) => {
      execFile(
        process.execPath,
        [ACTION_ENTRY],
        { env: childEnv, cwd: this.workspace, timeout: 60_000 },
        (error, stdout, stderr) => {
          const code = error
            ? typeof error.code === "number"
              ? error.code
              : -1
            : 0;
          resolve({
            code,
            log: stdout + stderr,
            outputs: parseOutputs(fs.readFileSync(outputFile, "utf8")),
            summary: fs.readFileSync(summaryFile, "utf8"),
            durationMs: Date.now() - started,
          });
        },
      );
    });
  }
}

/** Parses the `name<<delimiter` heredoc format of the GITHUB_OUTPUT file. */
export function parseOutputs(content: string): Record<string, string> {
  const outputs: Record<string, string> = {};
  const lines = content.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const header = /^([^<]+)<<(.+)$/.exec(lines[i] ?? "");
    if (!header) continue;
    const value: string[] = [];
    for (i++; i < lines.length && lines[i] !== header[2]; i++) {
      value.push(lines[i] ?? "");
    }
    outputs[header[1] ?? ""] = value.join("\n");
  }
  return outputs;
}

/** Log lines the runner would interpret as workflow commands. */
export function workflowCommands(log: string): string[] {
  return log
    .split(/\r?\n/)
    .map((line) => line.trimStart())
    .filter((line) => line.startsWith("::") || line.includes("##["))
    .map((line) => /^::([a-z-]+)/.exec(line)?.[1] ?? line);
}
