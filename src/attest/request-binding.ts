import { utf8 } from "../internal/bytes.js";
import { sha256Hex } from "../internal/crypto.js";

/** No spaces or line ends. A client chooses the method, so an odd one must not throw. */
const METHOD = /^\S*$/;

export interface BoundRequest {
  /** The exact bytes of the body, before any parsing. No body is the same as an empty one. */
  body?: string | Uint8Array | undefined;
  /** Such as `POST`. Upper-cased here. */
  method?: string | undefined;
  /** Such as `/v1/chat`, exactly as the app writes it. */
  path?: string | undefined;
}

/**
 * The text the phone signs, so a proof cannot be moved to another request. Four
 * lines joined with `\n`; the method and the path are empty when not given:
 *
 *     <challenge>
 *     <METHOD>
 *     <path>
 *     <SHA-256 of the body, lower-case hex>
 */
export async function bindRequest(
  challenge: string,
  { body = "", method = "", path = "" }: BoundRequest = {},
): Promise<string> {
  const verb = method.toUpperCase();
  if (!METHOD.test(verb)) throw new RangeError("invalid method");
  if (path.includes("\n")) throw new RangeError("invalid path");
  // The copy detaches the bytes from a shared buffer, which Web Crypto refuses.
  const bytes = typeof body === "string" ? utf8(body) : new Uint8Array(body);
  return [challenge, verb, path, await sha256Hex(bytes)].join("\n");
}
