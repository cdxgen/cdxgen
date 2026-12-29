/**
 * Finds the firmware images that a scan was pointed at: one file, the images
 * of a directory, and those in the update archives of vendors.
 */

import { realpathSync, statSync } from "node:fs";
import { basename, extname, join, relative } from "node:path";

import { isDryRun } from "../core/activity.js";
import { compareCodeUnits } from "../core/compare.js";
import {
  createUnzipBudget,
  extractZipWithinBudget,
  getAllFiles,
  safeMkdirSync,
} from "../core/fs.js";
import { closeZip, openZip } from "../core/streamZip.js";
import {
  carriesArchive,
  detectFirmwareFormat,
} from "../inventory/firmwareDetect.js";

/** Largest image that romi opens unless it is told otherwise. */
const DEFAULT_MAX_IMAGE_BYTES = 4 * 1024 ** 3;
const MAX_IMAGES = 500;
const MAX_NOTES = 100;

/**
 * Largest image that a scan opens.
 *
 * @param {{firmwareMaxBytes?: number}} options CLI options
 * @returns {number} Size in bytes
 */
export function maxImageBytes(options) {
  const limit = Number(options?.firmwareMaxBytes);
  return Number.isFinite(limit) && limit > 0 ? limit : DEFAULT_MAX_IMAGE_BYTES;
}

const isProgram = (file, found) =>
  found?.format === "pe" && extname(file).toLowerCase() === ".exe";

/** What to say about a file that wraps an image cdxgen does not unpack. */
function wrapperNote(file, found, rootDir) {
  if (found?.format === "cab") {
    return {
      code: "archive-unsupported",
      message:
        "cdxgen has no reader for cabinet archives. Extract the archive first and scan the image in it",
    };
  }
  if (isProgram(file, found) && carriesArchive(file, rootDir)) {
    return {
      code: "archive-unsupported",
      message:
        "this is a self-extracting program, which cdxgen does not run. Extract it first and scan the image in it",
    };
  }
  return undefined;
}

async function unpackZip(file, destDir) {
  let zip;
  try {
    zip = await openZip(file);
    safeMkdirSync(destDir, { recursive: true });
    await extractZipWithinBudget(zip, file, destDir, createUnzipBudget(file));
    return undefined;
  } catch {
    return {
      code: "archive-unreadable",
      message:
        "the ZIP archive is damaged or unpacks to more than is allowed, so not all of it was scanned",
    };
  } finally {
    await closeZip(zip);
  }
}

class InputCollector {
  constructor(options, workDir) {
    this.options = options;
    this.workDir = workDir;
    this.maxBytes = maxImageBytes(options);
    this.images = [];
    this.notes = [];
    this.archives = 0;
    this.omittedNotes = 0;
  }

  note(location, { code, message }) {
    if (this.notes.length < MAX_NOTES) {
      this.notes.push({ code, message: `${location}: ${message}` });
    } else {
      this.omittedNotes++;
    }
  }

  async walk(rootDir, prefix, unpack) {
    // An archive has been unpacked for this scan, so nothing in it is ignored.
    const files = getAllFiles(
      rootDir,
      "**/*",
      prefix ? { noIgnore: true } : { ...this.options, includeDot: true },
    )
      .map((file) => ({
        file,
        location: `${prefix}${relative(rootDir, file).replaceAll("\\", "/")}`,
      }))
      .sort((a, b) => compareCodeUnits(a.location, b.location));
    for (const { file, location } of files) {
      const found = detectFirmwareFormat(file, { rootDir });
      if (!found) {
        continue;
      }
      if (found.format === "zip" && unpack) {
        await this.archive(file, location);
        continue;
      }
      const wrapper = wrapperNote(file, found, rootDir);
      if (wrapper) {
        this.note(location, wrapper);
      }
      if (!found.image) {
        continue;
      }
      if (found.size > this.maxBytes) {
        this.note(location, {
          code: "input-budget",
          message: `the image is larger than ${this.maxBytes} bytes and was not scanned`,
        });
      } else if (this.images.length >= MAX_IMAGES) {
        this.note(location, {
          code: "item-limit",
          message: `only ${MAX_IMAGES} images are scanned`,
        });
      } else {
        this.images.push({ file, location, format: found.format });
      }
    }
  }

  async archive(file, location) {
    if (isDryRun) {
      this.note(location, {
        code: "helper-not-run",
        message: "a dry run does not unpack archives",
      });
      return;
    }
    const destDir = join(this.workDir, `archive-${this.archives++}`);
    const problem = await unpackZip(file, destDir);
    if (problem) {
      this.note(location, problem);
    }
    await this.walk(destDir, `${location}!/`, false);
  }

  result(single) {
    if (this.omittedNotes) {
      this.notes.push({
        code: "diagnostics-omitted",
        message: `${this.omittedNotes} more diagnostics are not listed`,
      });
    }
    return { images: this.images, notes: this.notes, single };
  }
}

/**
 * Find the images of a scan.
 *
 * A file that the user named is always an image, whatever it looks like,
 * except for a ZIP archive that holds images. In a directory only files with
 * the structure of an image count, and links are not followed.
 *
 * @param {string} path File or directory
 * @param {Object} options CLI options
 * @param {string} workDir Private directory for unpacked archives
 * @returns {Promise<{images: {file: string, location: string,
 *   format: string|undefined, note?: {code: string, message: string}}[],
 *   notes: {code: string, message: string}[], single: boolean}>} The images in
 *   a fixed order, what was left out, and whether the path itself is the image
 */
export async function collectFirmwareInputs(path, options, workDir) {
  const collector = new InputCollector(options, workDir);
  if (statSync(path).isDirectory()) {
    await collector.walk(path, "", true);
    return collector.result(false);
  }
  // The user named this file, so a link to it is followed.
  const file = realpathSync(path);
  const location = basename(path);
  const found = detectFirmwareFormat(file);
  if (found?.format === "zip") {
    await collector.archive(file, location);
    if (collector.images.length) {
      return collector.result(false);
    }
  }
  return {
    images: [
      {
        file,
        location,
        format: found?.format,
        note:
          found?.format === "zip"
            ? (collector.notes[0] ?? {
                code: "no-image-found",
                message: "the archive holds no firmware image",
              })
            : wrapperNote(file, found),
      },
    ],
    notes: [],
    single: true,
  };
}
