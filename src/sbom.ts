import * as fs from "fs";
import * as path from "path";
import { ActionError, describeError } from "./text";

export const MAX_SBOM_BYTES = 50 * 1024 * 1024;

export interface SbomFile {
  path: string;
  name: string;
  content: Buffer;
}

/**
 * Reads the SBOM, confined to the workspace when one is given.
 *
 * The file is opened once and every check runs against that descriptor, so
 * the file that was validated is the file that gets uploaded even if the
 * path is swapped afterwards.
 */
export function readSbomFile(
  sbomFile: string,
  workspace: string | undefined,
): SbomFile {
  const resolvedPath = path.resolve(sbomFile);

  // realpath resolves symlinks so a link inside the workspace cannot point
  // the upload at a file outside it
  let realPath: string;
  try {
    realPath = fs.realpathSync(resolvedPath);
  } catch {
    throw new ActionError(`SBOM file not found: ${resolvedPath}`);
  }

  if (workspace) {
    const realWorkspace = fs.realpathSync(path.resolve(workspace));
    if (
      realPath !== realWorkspace &&
      !realPath.startsWith(realWorkspace + path.sep)
    ) {
      throw new ActionError(
        `sbom-file must be within the workspace directory (${realWorkspace}). Got: ${realPath}`,
      );
    }
  }

  // O_NOFOLLOW: the final path component must not have become a symlink
  // since realpath ran. O_NONBLOCK: opening a FIFO must not hang the step.
  // Both are undefined on Windows.
  const flags =
    fs.constants.O_RDONLY |
    (fs.constants.O_NOFOLLOW ?? 0) |
    (fs.constants.O_NONBLOCK ?? 0);

  let fd: number;
  try {
    fd = fs.openSync(realPath, flags);
  } catch (error) {
    throw new ActionError(
      `Unable to open SBOM file ${realPath}: ${describeError(error)}`,
    );
  }

  try {
    const stats = fs.fstatSync(fd);
    if (!stats.isFile()) {
      throw new ActionError(`sbom-file is not a regular file: ${realPath}`);
    }
    if (stats.size === 0) {
      throw new ActionError(`SBOM file is empty: ${realPath}`);
    }
    if (stats.size > MAX_SBOM_BYTES) {
      throw new ActionError("SBOM file exceeds the maximum size of 50MB");
    }

    const content = Buffer.alloc(stats.size);
    let offset = 0;
    while (offset < content.length) {
      const read = fs.readSync(
        fd,
        content,
        offset,
        content.length - offset,
        null,
      );
      if (read === 0) {
        // Truncated after fstat: never upload part of an SBOM
        throw new ActionError(
          `SBOM file changed while it was being read: ${realPath}`,
        );
      }
      offset += read;
    }

    return {
      path: realPath,
      name: path.basename(realPath),
      content,
    };
  } finally {
    fs.closeSync(fd);
  }
}
