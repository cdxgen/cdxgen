/**
 * Progress of an image pull, read from the stream the Docker or Podman daemon
 * answers `images/create` with: one JSON object per line, naming a layer, what
 * is being done with it and how many of its bytes have arrived.
 */
/**
 * Totals of a pull, added up from the lines of its stream.
 *
 * @returns {{push: (chunk: Buffer|string) => void, totals: () => {received: number, size: number, layers: number, unpacked: number}}}
 *   `push` takes the bytes as they arrive, in pieces of any size
 */
export declare function createPullTally(): {
    push: (chunk: Buffer | string) => void;
    totals: () => {
        received: number;
        size: number;
        layers: number;
        unpacked: number;
    };
};
/**
 * Show the pull of an image: bytes received of the total the layers have
 * announced, the rate, and the layers unpacked.
 *
 * @param {string} imageName Image being pulled
 * @param {Object} [options] Forwarded to `startWait`
 * @returns {{push: (chunk: Buffer|string) => void, finish: () => void}} Handle
 */
export declare function showImagePull(imageName: string, options?: Object): {
    push: (chunk: Buffer | string) => void;
    finish: () => void;
};
//# sourceMappingURL=pullProgress.d.ts.map