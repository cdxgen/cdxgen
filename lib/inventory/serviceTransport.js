/**
 * Service transport facts (#5003): every service states how its traffic is
 * protected (`cdx:service:transport` = `tls`, `mtls`, `opportunistic`,
 * `cleartext` or `unknown`, from its endpoint scheme or a producer's own
 * fact) and, when the BOM inventories exactly one TLS stack, links to it
 * (`cdx:service:tlsStackRef`) with the stack's default key-exchange class
 * copied beside it. Harvest-now-decrypt-later risk is a property of the
 * channel, so a classical-default stack behind an https service is the
 * finding a migration plan acts on, whatever the application code calls.
 *
 * Runs once per BOM from postProcess, after the TLS defaults have been
 * applied to the stack components. A producer's stated transport always
 * wins over the scheme derivation.
 */

import { classifyConnectionUri } from "./transportConfig.js";

const TLS_SCHEMES = new Set(["https", "wss", "amqps", "rediss", "grpcs"]);
const CLEARTEXT_SCHEMES = new Set([
  "http",
  "ws",
  "amqp",
  "redis",
  "grpc",
  "h2c",
]);

function propertyValue(holder, name) {
  return holder?.properties?.find((property) => property.name === name)?.value;
}

function addProperty(holder, name, value) {
  holder.properties = holder.properties || [];
  if (!holder.properties.some((property) => property.name === name)) {
    holder.properties.push({ name, value });
  }
}

function endpointScheme(endpoint) {
  const text = String(endpoint || "").trim();
  const schemeAt = text.indexOf("://");
  if (schemeAt > 0) {
    return text.slice(0, schemeAt).toLowerCase();
  }
  const colonAt = text.indexOf(":");
  return colonAt > 0 ? text.slice(0, colonAt).toLowerCase() : undefined;
}

function transportFromEndpoint(endpoint) {
  const text = String(endpoint || "");
  // Database and broker URLs state their transport in their scheme and
  // TLS parameters; the configuration-file reader uses the same table.
  const classified = classifyConnectionUri(text);
  if (classified) {
    return classified.transport;
  }
  const scheme = endpointScheme(text);
  if (!scheme) {
    return undefined;
  }
  if (TLS_SCHEMES.has(scheme)) {
    return "tls";
  }
  if (CLEARTEXT_SCHEMES.has(scheme)) {
    return "cleartext";
  }
  return undefined;
}

// A property declares mutual TLS when it is a known mTLS switch with a
// truthy value (`cdx:service:mtlsEnabled=true`, `mtls.enabled=yes`), or an
// authentication or transport mode whose value is `mtls`. A name that
// merely contains "mtls" with a false value declares nothing.
const MTLS_SWITCH_NAME =
  /(?:^|[:._-])(?:mtls|mutual[-_]?tls)(?:[:._-]?(?:enabled|required))?$/;
const MTLS_MODE_NAME =
  /(?:^|[:._-])(?:auth|authentication|auth[-_]?mode|transport|tls[-_.]?mode)$/;
const TRUTHY_VALUES = new Set([
  "true",
  "yes",
  "on",
  "1",
  "enabled",
  "required",
  "strict",
  "mtls",
]);

function declaresMtls(service) {
  return (service.properties || []).some((property) => {
    const name = String(property?.name || "").toLowerCase();
    const value = String(property?.value ?? "")
      .trim()
      .toLowerCase();
    if (MTLS_SWITCH_NAME.test(name)) {
      return TRUTHY_VALUES.has(value);
    }
    return MTLS_MODE_NAME.test(name) && value === "mtls";
  });
}

/**
 * Adds the transport fact and TLS-stack link to every service.
 *
 * @param {Object} bomJson The BOM model postProcess works on
 * @returns {Object} The same BOM with service transport facts added
 */
export function applyServiceTransportFacts(bomJson) {
  const services = Array.isArray(bomJson?.services) ? bomJson.services : [];
  if (!services.length) {
    return bomJson;
  }
  const components = Array.isArray(bomJson?.components)
    ? bomJson.components
    : [];
  const stacks = [];
  for (const component of components) {
    const defaultClass = propertyValue(
      component,
      "cdx:crypto:tls:defaultKeyExchange",
    );
    if (defaultClass && component["bom-ref"]) {
      stacks.push({ ref: component["bom-ref"], className: defaultClass });
    }
  }
  const uniqueStacks = [...new Map(stacks.map((s) => [s.ref, s])).values()];
  const singleStack = uniqueStacks.length === 1 ? uniqueStacks[0] : undefined;
  for (const service of services) {
    let transport = propertyValue(service, "cdx:service:transport");
    if (!transport) {
      if (declaresMtls(service)) {
        transport = "mtls";
      } else {
        for (const endpoint of service.endpoints || []) {
          transport = transportFromEndpoint(endpoint);
          if (transport) {
            break;
          }
        }
      }
      transport = transport || "unknown";
      addProperty(service, "cdx:service:transport", transport);
    }
    if (
      (transport === "tls" || transport === "mtls") &&
      singleStack &&
      !propertyValue(service, "cdx:service:tlsStackRef")
    ) {
      addProperty(service, "cdx:service:tlsStackRef", singleStack.ref);
      addProperty(
        service,
        "cdx:service:tlsDefaultKeyExchange",
        singleStack.className,
      );
    }
  }
  return bomJson;
}
