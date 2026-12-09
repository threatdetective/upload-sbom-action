import * as core from "@actions/core";
import { ImportStatus, UploadResult } from "./api";
import { describeError, escapeHtml } from "./text";

export type FinalState =
  "queued" | "existing" | "completed" | "failed" | "timeout";

const STATUS_LABELS: Record<FinalState, string> = {
  completed: "\u2705 completed",
  failed: "\u274c failed",
  existing: "\u2139\ufe0f existing",
  queued: "\u23f3 queued",
  timeout: "\u23f3 queued (timed out waiting for completion)",
};

export function summaryRows(
  upload: UploadResult,
  importStatus: ImportStatus | null,
  state: FinalState,
): [string, string][] {
  const componentCount =
    importStatus?.componentCount ?? upload.componentCount ?? "—";
  const versionId =
    importStatus?.softwareItemVersionId ?? upload.softwareItemVersionId ?? "—";
  return [
    ["Status", STATUS_LABELS[state]],
    ["Software Item", escapeHtml(upload.softwareItemName ?? "—")],
    ["Version", escapeHtml(upload.version ?? "—")],
    ["Components", escapeHtml(String(componentCount))],
    ["Import ID", escapeHtml(upload.importId ?? "—")],
    ["Software Item Version ID", escapeHtml(String(versionId))],
  ];
}

/**
 * Writes the job summary. Best effort: by this point the SBOM has been
 * uploaded, and an environment without job summaries must not turn that
 * into a failed step.
 */
export async function writeSummary(
  upload: UploadResult,
  importStatus: ImportStatus | null,
  state: FinalState,
): Promise<void> {
  try {
    await core.summary
      .addHeading("SBOM Upload — Threat Detective")
      .addTable([
        [
          { data: "Field", header: true },
          { data: "Value", header: true },
        ],
        ...summaryRows(upload, importStatus, state),
      ])
      .write();
  } catch (error) {
    core.info(`Job summary was not written: ${describeError(error)}`);
  }
}
