/**
 * Progress of an image pull, read from the stream the Docker or Podman daemon
 * answers `images/create` with: one JSON object per line, naming a layer, what
 * is being done with it and how many of its bytes have arrived.
 */

import { StringDecoder } from "node:string_decoder";

import { formatBytes, startWait } from "../inventory/waitProgress.js";

const MAX_LAYERS = 1024;
const MAX_LINE_LENGTH = 64 * 1024;
const LAYER_DONE = new Set(["Pull complete", "Already exists"]);
const LAYER_DOWNLOADED = new Set([
  "Download complete",
  "Verifying Checksum",
  "Extracting",
  "Pull complete",
]);

/**
 * Totals of a pull, added up from the lines of its stream.
 *
 * @returns {{push: (chunk: Buffer|string) => void, totals: () => {received: number, size: number, layers: number, unpacked: number}}}
 *   `push` takes the bytes as they arrive, in pieces of any size
 */
export function createPullTally() {
  const decoder = new StringDecoder("utf8");
  const layers = new Map();
  let rest = "";

  function read(line) {
    let entry;
    try {
      entry = JSON.parse(line);
    } catch {
      return;
    }
    const { id, status, progressDetail } = entry || {};
    // Status lines such as "Pulling from library/alpine" name no layer.
    if (typeof id !== "string" || typeof status !== "string") {
      return;
    }
    if (status.startsWith("Pulling from")) {
      return;
    }
    let layer = layers.get(id);
    if (!layer) {
      if (layers.size >= MAX_LAYERS) {
        return;
      }
      layer = { current: 0, total: 0, done: false };
      layers.set(id, layer);
    }
    if (status === "Downloading") {
      layer.total = Number(progressDetail?.total) || layer.total;
      layer.current = Number(progressDetail?.current) || layer.current;
    } else if (LAYER_DOWNLOADED.has(status)) {
      layer.current = layer.total;
    }
    layer.done ||= LAYER_DONE.has(status);
  }

  return {
    push(chunk) {
      const lines = (
        rest + (typeof chunk === "string" ? chunk : decoder.write(chunk))
      ).split("\n");
      rest = lines.pop();
      if (rest.length > MAX_LINE_LENGTH) {
        rest = "";
      }
      for (const line of lines) {
        if (line.trim()) {
          read(line);
        }
      }
    },
    totals() {
      let received = 0;
      let size = 0;
      let unpacked = 0;
      for (const layer of layers.values()) {
        received += Math.min(layer.current, layer.total || layer.current);
        size += layer.total;
        unpacked += layer.done ? 1 : 0;
      }
      return { received, size, layers: layers.size, unpacked };
    },
  };
}

/**
 * Show the pull of an image: bytes received of the total the layers have
 * announced, the rate, and the layers unpacked.
 *
 * @param {string} imageName Image being pulled
 * @param {Object} [options] Forwarded to `startWait`
 * @returns {{push: (chunk: Buffer|string) => void, finish: () => void}} Handle
 */
export function showImagePull(imageName, options = {}) {
  const now = options.now ?? Date.now;
  const tally = createPullTally();
  const startedAt = now();
  let wait;
  const start = () =>
    startWait({
      id: "container-image-pull",
      label: `Pulling ${imageName}`,
      hint: "Still pulling. CDXGEN_DOCKER_PULL_TIMEOUT_MS limits the wait; a saved image archive can be scanned instead.",
      ...options,
    });

  return {
    push(chunk) {
      tally.push(chunk);
      const { received, size, layers, unpacked } = tally.totals();
      if (!layers) {
        return;
      }
      wait ??= start();
      const seconds = Math.max(1, (now() - startedAt) / 1000);
      const rate = `${formatBytes(received / seconds)}/s`;
      wait.update({
        done: received,
        total: size,
        unit: "bytes",
        countText: size
          ? `${formatBytes(received)} of ${formatBytes(size)}, ${rate}`
          : `${formatBytes(received)}, ${rate}`,
        detail: `${unpacked} of ${layers} layers unpacked`,
      });
    },
    finish() {
      const { received, layers } = tally.totals();
      wait?.finish(
        received
          ? `${formatBytes(received)} in ${layers} layer${layers === 1 ? "" : "s"}`
          : undefined,
      );
    },
  };
}
