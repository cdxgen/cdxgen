/**
 * The names and references that every part of a firmware BOM shares. They are
 * described in docs/FIRMWARE.md.
 */

export const FIRMWARE_PROPERTY_PREFIX = "cdx:firmware:";

const MAX_PROPERTY_LENGTH = 2048;

/**
 * Turn a value that came out of an image into text that is safe to store.
 * Control characters, bidirectional overrides and zero-width characters are
 * replaced with a space, and the length is bounded.
 *
 * @param {*} value Value from a report or an image
 * @param {number} [maxLength] Longest text to keep
 * @returns {string} Printable text, possibly empty
 */
export function firmwareText(value, maxLength = MAX_PROPERTY_LENGTH) {
  if (value === undefined || value === null) {
    return "";
  }
  const text = String(value)
    .slice(0, maxLength * 2)
    .replace(
      // biome-ignore lint/suspicious/noControlCharactersInRegex: control characters are what this removes
      /[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]+/g,
      " ",
    )
    .toWellFormed()
    .trim();
  return text.length > maxLength ? `${text.slice(0, maxLength - 3)}...` : text;
}

/**
 * The bom-ref of a firmware image.
 *
 * @param {string} sha256 SHA-256 of the image in hexadecimal
 * @returns {string} bom-ref
 */
export function firmwareImageRef(sha256) {
  return `firmware:${String(sha256).toLowerCase()}`;
}

/**
 * The bom-ref of a part of a firmware image.
 *
 * @param {string} sha256 SHA-256 of the image in hexadecimal
 * @param {string} path Place of the part in the image, such as `0.1.18`
 * @returns {string} bom-ref
 */
export function firmwarePartRef(sha256, path) {
  return `${firmwareImageRef(sha256)}#${path}`;
}

/**
 * Build one firmware property.
 *
 * @param {string} name Name without the `cdx:firmware:` prefix
 * @param {*} value Value, which is stored as text
 * @returns {{name: string, value: string}} CycloneDX property
 */
export function firmwareProperty(name, value) {
  return {
    name: `${FIRMWARE_PROPERTY_PREFIX}${name}`,
    value: firmwareText(value),
  };
}

/**
 * Add a firmware property to a component. Nothing is added when the value is
 * missing or empty, or when the component already has the same name and value.
 *
 * @param {Object} component CycloneDX component, changed in place
 * @param {string} name Name without the `cdx:firmware:` prefix
 * @param {*} value Value, which is stored as text
 * @returns {void}
 */
export function addFirmwareProperty(component, name, value) {
  const property = firmwareProperty(name, value);
  if (!property.value) {
    return;
  }
  component.properties ??= [];
  if (
    !component.properties.some(
      (existing) =>
        existing.name === property.name && existing.value === property.value,
    )
  ) {
    component.properties.push(property);
  }
}

/**
 * Read the first value of a firmware property.
 *
 * @param {Object} component CycloneDX component
 * @param {string} name Name without the `cdx:firmware:` prefix
 * @returns {string|undefined} The value, or undefined when it is not set
 */
export function firmwarePropertyValue(component, name) {
  return component?.properties?.find(
    (property) => property.name === `${FIRMWARE_PROPERTY_PREFIX}${name}`,
  )?.value;
}
