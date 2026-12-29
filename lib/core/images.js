/**
 * Names of the published cdxgen container images.
 */
import { CDXGEN_VERSION } from "./state.js";

/** Registry path under which the cdxgen images are published. */
const IMAGE_REPOSITORY = "ghcr.io/cdxgen";

/** Tag of the images built for this major release, such as v14. */
const IMAGE_TAG = `v${CDXGEN_VERSION.split(".")[0]}`;

/**
 * Name a cdxgen container image of this release.
 *
 * @param {string} name Image name without registry or tag, such as cdxgen-java17
 * @returns {string} Full image reference
 */
export function cdxgenImage(name) {
  return `${IMAGE_REPOSITORY}/${name}:${IMAGE_TAG}`;
}
