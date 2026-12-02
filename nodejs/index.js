/**
 * Fidelir Public TSA — Embeddable RFC 3161 SDK Facade (Node.js 20+, ESM, v1.0.0).
 * Stateless and in-memory: no filesystem or environment access.
 */

export {
  VERSION,
  DEFAULT_TSA_URL,
  DEFAULT_POLICY_OID,
  DEFAULT_CA_URL,
  DEFAULT_OCSP_URL,
  DEFAULT_CRL_URL,
  DEFAULT_ROOT_SPKI_PIN,
  TransportError,
} from "./src/config.js";
export { stampResultToJson, verifyResultToJson } from "./src/models.js";
export { defaultTransport } from "./src/transport.js";
export { stamp } from "./src/client.js";
export { verify } from "./src/verifier.js";
