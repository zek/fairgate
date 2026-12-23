import { compactVerify, decodeProtectedHeader } from "jose";
import { z } from "zod";
import { bytesEqual, fromBase64 } from "../internal/bytes.js";
import { importP256PublicKey } from "../internal/crypto.js";
import { type Failure, Refusal, toResult } from "../internal/result.js";
import {
  type Certificate,
  parseCertificate,
  parseRoot,
  publicKeyOf,
  verifyChain,
} from "../internal/x509.js";

/** https://www.apple.com/certificateauthority/AppleRootCA-G3.cer */
const APPLE_ROOT_PEM = `-----BEGIN CERTIFICATE-----
MIICQzCCAcmgAwIBAgIILcX8iNLFS5UwCgYIKoZIzj0EAwMwZzEbMBkGA1UEAwwS
QXBwbGUgUm9vdCBDQSAtIEczMSYwJAYDVQQLDB1BcHBsZSBDZXJ0aWZpY2F0aW9u
IEF1dGhvcml0eTETMBEGA1UECgwKQXBwbGUgSW5jLjELMAkGA1UEBhMCVVMwHhcN
MTQwNDMwMTgxOTA2WhcNMzkwNDMwMTgxOTA2WjBnMRswGQYDVQQDDBJBcHBsZSBS
b290IENBIC0gRzMxJjAkBgNVBAsMHUFwcGxlIENlcnRpZmljYXRpb24gQXV0aG9y
aXR5MRMwEQYDVQQKDApBcHBsZSBJbmMuMQswCQYDVQQGEwJVUzB2MBAGByqGSM49
AgEGBSuBBAAiA2IABJjpLz1AcqTtkyJygRMc3RCV8cWjTnHcFBbZDuWmBSp3ZHtf
TjjTuxxEtX/1H7YyYl3J6YRbTzBPEVoA/VhYDKX1DyxNB0cTddqXl5dvMVztK517
IDvYuVTZXpmkOlEKMaNCMEAwHQYDVR0OBBYEFLuw3qFYM4iapIqZ3r6966/ayySr
MA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgEGMAoGCCqGSM49BAMDA2gA
MGUCMQCD6cHEFl4aXTQY2e3v9GwOAEZLuN+yRhHFD/3meoyhpmvOwgPUnPWTxnS4
at+qIxUCMG1mihDK1A3UT82NQz60imOlM27jbdoXt2QfyFMm+YhidDkLF1vLUagM
6BgD56KyKA==
-----END CERTIFICATE-----`;

/** Apple marks App Store receipt signing certificates with these extensions. */
const LEAF_OID = "1.2.840.113635.100.6.11.1";
const INTERMEDIATE_OID = "1.2.840.113635.100.6.2.1";
const MAX_JWS_LENGTH = 20_000;

/** Leaf, intermediate and root, each base64 DER. */
const certificateSchema = z.string().transform((text, context) => {
  const der = fromBase64(text);
  if (der) return der;
  context.addIssue({ code: "custom", message: "not base64" });
  return z.NEVER;
});
const chainSchema = z.tuple([
  certificateSchema,
  certificateSchema,
  certificateSchema,
]);

const payloadSchema = z.object({
  bundleId: z.string(),
  receiptType: z.enum(["Production", "Sandbox"]),
  appTransactionId: z.string().min(1).max(64),
  receiptCreationDate: z.number().positive(),
  originalPurchaseDate: z.number().positive(),
  appAppleId: z.number().int().optional(),
});
type Payload = z.infer<typeof payloadSchema>;

export type AppTransactionFailureReason =
  | "malformed"
  /** Apple did not sign it, or not with a receipt certificate. */
  | "untrusted_signature"
  | "app_mismatch"
  /** A sandbox receipt without `allowSandbox`. */
  | "wrong_environment";

export interface AppTransactionInput {
  /** StoreKit 2: `AppTransaction.shared`, then `jwsRepresentation`. */
  jws: string;
  bundleId: string;
  /** The app's numeric App Store id. A production receipt must carry it. */
  appAppleId: number;
  /** Accept sandbox receipts: TestFlight, App Review and development. Default: false. */
  allowSandbox?: boolean | undefined;
  /** Replaces Apple Root CA - G3, for tests. */
  trustedRootPem?: string | undefined;
}

export type AppTransactionResult =
  | {
      ok: true;
      /** One per Apple Account and app, the same after a reinstall and on every device. */
      appTransactionId: string;
      environment: "production" | "sandbox";
      /** Epoch milliseconds. A stable start for a free user's windows, so no start date has to be stored. */
      originalPurchaseDate: number;
    }
  | Failure<AppTransactionFailureReason>;

const refusal = (reason: AppTransactionFailureReason, cause?: unknown) =>
  new Refusal(reason, cause);

/**
 * Verifies StoreKit 2's signed `AppTransaction` and returns only what a quota
 * needs. The JWS is not bound to a device: whoever copies it can send it, so
 * pair it with an App Attest assertion over the same request body.
 */
export function verifyAppTransaction(
  input: AppTransactionInput,
): Promise<AppTransactionResult> {
  return toResult(async () => {
    if (!input.bundleId) throw new RangeError("invalid bundle id");
    if (!Number.isSafeInteger(input.appAppleId) || input.appAppleId <= 0) {
      throw new RangeError("appAppleId must be the numeric App Store id");
    }
    const root = parseRoot(input.trustedRootPem ?? APPLE_ROOT_PEM);
    const { leaf, intermediate } = readChain(input.jws, root);
    const payload = await readPayload(input.jws, leaf);
    try {
      await verifyChain({
        leaf,
        intermediate,
        root,
        // Receipts outlive their certificates, so the dates are checked at signing time.
        time: payload.receiptCreationDate,
        vendorOids: [LEAF_OID, INTERMEDIATE_OID],
      });
    } catch (error) {
      throw refusal("untrusted_signature", error);
    }
    // From here on the payload is Apple's own word.
    const production = payload.receiptType === "Production";
    if (
      payload.bundleId !== input.bundleId ||
      (production && payload.appAppleId !== input.appAppleId)
    ) {
      throw refusal("app_mismatch");
    }
    if (!production && !input.allowSandbox) throw refusal("wrong_environment");
    return {
      ok: true,
      appTransactionId: payload.appTransactionId,
      environment: production ? "production" : "sandbox",
      originalPurchaseDate: Math.floor(payload.originalPurchaseDate),
    };
  });
}

function readChain(
  jws: string,
  root: Certificate,
): { leaf: Certificate; intermediate: Certificate } {
  if (typeof jws !== "string" || jws.length > MAX_JWS_LENGTH) {
    throw refusal("malformed");
  }
  let leaf: Certificate;
  let intermediate: Certificate;
  let rootDer: Uint8Array;
  try {
    const [first, second, third] = chainSchema.parse(
      decodeProtectedHeader(jws).x5c,
    );
    leaf = parseCertificate(first);
    intermediate = parseCertificate(second);
    rootDer = third;
  } catch (error) {
    throw refusal("malformed", error);
  }
  if (
    !bytesEqual(rootDer, new Uint8Array(root.rawData)) ||
    !leaf.getExtension(LEAF_OID) ||
    !intermediate.getExtension(INTERMEDIATE_OID)
  ) {
    throw refusal("untrusted_signature");
  }
  return { leaf, intermediate };
}

/** The payload is not trusted until the chain of the leaf is verified too. */
async function readPayload(jws: string, leaf: Certificate): Promise<Payload> {
  let bytes: Uint8Array;
  try {
    const key = await importP256PublicKey(publicKeyOf(leaf));
    const verified = await compactVerify(jws, key, { algorithms: ["ES256"] });
    bytes = verified.payload;
  } catch (error) {
    throw refusal("untrusted_signature", error);
  }
  try {
    return payloadSchema.parse(JSON.parse(new TextDecoder().decode(bytes)));
  } catch (error) {
    throw refusal("malformed", error);
  }
}
