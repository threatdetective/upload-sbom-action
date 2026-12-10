import * as core from "@actions/core";
import {
  ApiDeps,
  ImportStatus,
  pollImport,
  UploadResult,
  uploadSbom,
} from "./api";
import { httpRequest } from "./http";
import { isThreatDetectiveHost, readInputs } from "./inputs";
import { requestIdToken } from "./oidc";
import { readSbomFile } from "./sbom";
import { FinalState, writeSummary } from "./summary";
import {
  ActionError,
  describeError,
  formatBytes,
  sanitizeForLog,
} from "./text";

const deps: ApiDeps = {
  request: httpRequest,
  sleep: (ms) =>
    ms <= 0
      ? Promise.resolve()
      : new Promise((resolve) => setTimeout(resolve, ms)),
  now: () => Date.now(),
  info: (message) => core.info(message),
  warning: (message) => core.warning(message),
};

export async function run(): Promise<void> {
  try {
    await uploadAndReport();
  } catch (error) {
    core.setFailed(
      error instanceof ActionError
        ? error.message
        : `Unexpected error: ${describeError(error)}`,
    );
  }
}

async function mintToken(
  audience: string,
  signal?: AbortSignal,
): Promise<string> {
  const token = await requestIdToken(audience, deps, process.env, signal);
  core.setSecret(token);
  return token;
}

async function requestToken(audience: string): Promise<string> {
  try {
    return await mintToken(audience);
  } catch (error) {
    throw new ActionError(
      "Failed to acquire OIDC token. Ensure your workflow has:\n\n" +
        "  permissions:\n" +
        "    id-token: write\n\n" +
        `Error: ${describeError(error)}`,
    );
  }
}

function setOutputs(upload: UploadResult): void {
  core.setOutput("status", upload.status);
  if (upload.importId) core.setOutput("import-id", upload.importId);
  if (upload.softwareItemName) {
    core.setOutput("software-item-name", upload.softwareItemName);
  }
  if (upload.version) core.setOutput("version", upload.version);
  if (upload.componentCount !== undefined) {
    core.setOutput("component-count", String(upload.componentCount));
  }
  if (upload.softwareItemVersionId) {
    core.setOutput("software-item-version-id", upload.softwareItemVersionId);
  }
}

async function uploadAndReport(): Promise<void> {
  const inputs = readInputs((name) => core.getInput(name));
  const sbom = readSbomFile(inputs.sbomFile, process.env["GITHUB_WORKSPACE"]);
  core.info(`SBOM file: ${sbom.path} (${formatBytes(sbom.content.length)})`);

  const apiHost = new URL(inputs.apiUrl).hostname;
  if (!isThreatDetectiveHost(apiHost)) {
    core.warning(
      `api-url points at ${apiHost}, which is not a Threat Detective host. ` +
        `The OIDC token (audience "${inputs.audience}") will be sent there.`,
    );
  }

  const token = await core.group("Requesting OIDC token", async () => {
    const value = await requestToken(inputs.audience);
    core.info("OIDC token acquired successfully");
    return value;
  });

  const upload = await core.group("Uploading SBOM", () =>
    uploadSbom(
      {
        apiUrl: inputs.apiUrl,
        projectId: inputs.projectId,
        token,
        sbom,
        autoCreate: inputs.autoCreate,
        softwareItemName: inputs.softwareItemName,
        version: inputs.version,
      },
      deps,
    ),
  );

  setOutputs(upload);

  // Everything the server returned is untrusted when it reaches the log
  if (upload.status === "existing") {
    core.info(
      `SBOM already imported: ${sanitizeForLog(upload.message ?? "duplicate serial number")}`,
    );
  } else {
    core.info(
      `SBOM queued for import (ID: ${upload.importId ?? "—"}, ` +
        `software item: ${sanitizeForLog(upload.softwareItemName ?? "—")}, ` +
        `version: ${sanitizeForLog(upload.version ?? "—")}, ` +
        `components: ${upload.componentCount ?? "—"})`,
    );
  }

  if (!inputs.waitForCompletion || upload.status !== "queued") {
    await writeSummary(upload, null, upload.status);
    return;
  }

  const importId = upload.importId;
  if (!importId) {
    await writeSummary(upload, null, upload.status);
    throw new ActionError(
      "The SBOM was uploaded, but the API did not return an import ID, so " +
        "completion could not be checked. See the Threat Detective dashboard.",
    );
  }

  let importStatus: ImportStatus | null = null;
  let state: FinalState = "queued";
  try {
    const result = await core.group("Waiting for import completion", () =>
      pollImport(
        {
          apiUrl: inputs.apiUrl,
          projectId: inputs.projectId,
          importId,
          token,
          refreshToken: (signal) => mintToken(inputs.audience, signal),
          timeoutSeconds: inputs.pollTimeoutSeconds,
        },
        deps,
      ),
    );
    if (result.outcome === "finished") {
      importStatus = result.status;
      state = result.status.status === "failed" ? "failed" : "completed";
    } else {
      state = "timeout";
    }
  } finally {
    await writeSummary(upload, importStatus, state);
  }

  if (importStatus) {
    core.setOutput("status", importStatus.status);
    if (importStatus.componentCount !== undefined) {
      core.setOutput("component-count", String(importStatus.componentCount));
    }
    if (importStatus.softwareItemVersionId) {
      core.setOutput(
        "software-item-version-id",
        importStatus.softwareItemVersionId,
      );
    }
  }

  if (state === "timeout") {
    throw new ActionError(
      `Timed out after ${inputs.pollTimeoutSeconds}s waiting for import to complete. ` +
        "The import is still processing — check the Threat Detective dashboard for results.",
    );
  }
  if (state === "failed") {
    const errors = importStatus?.errorMessages.length
      ? sanitizeForLog(importStatus.errorMessages.join(", "), 1000)
      : "unknown";
    throw new ActionError(`Import failed: ${errors}`);
  }

  core.info(
    `Import completed: ${importStatus?.componentCount ?? 0} components`,
  );
}
