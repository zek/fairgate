// Before @peculiar/x509, which cannot load without it.
import "reflect-metadata";
import { Extension } from "@peculiar/x509";
import { CompactSign, exportPKCS8, generateKeyPair } from "jose";
import { toBase64 } from "../src/internal/bytes.js";
import { ASSERTION, ATTESTATIONS, EXAMPLE_APP } from "./fixtures/app-attest.js";
import { createRoot, issue } from "./synthetic.js";
import type { Vectors } from "./runtime/vectors.js";

const mark = (oid: string) => new Extension(oid, false, Uint8Array.of(5, 0));

/** Real App Attest data, and an App Store receipt from a synthetic Apple. */
export async function createVectors(): Promise<Vectors> {
  const { attestation, keyId, challenge } = ATTESTATIONS.production;
  const google = await generateKeyPair("RS256", { extractable: true });
  return {
    appId: `${EXAMPLE_APP.teamIdentifier}.${EXAMPLE_APP.bundleIdentifier}`,
    attestation: { attestation, keyId, clientData: challenge },
    attestedAt: Date.parse("2024-02-08"),
    assertion: {
      assertion: ASSERTION.assertion,
      publicKey: ASSERTION.publicKey,
      clientData: ASSERTION.challenge,
    },
    appTransaction: await createAppTransaction(),
    googleKey: await exportPKCS8(google.privateKey),
  };
}

async function createAppTransaction(): Promise<Vectors["appTransaction"]> {
  const root = await createRoot();
  const intermediate = await issue(root, {
    extensions: [mark("1.2.840.113635.100.6.2.1")],
  });
  const leaf = await issue(intermediate, {
    ca: false,
    extensions: [mark("1.2.840.113635.100.6.11.1")],
  });
  const receipt = {
    bundleId: "com.example.app",
    appAppleId: 42,
    receiptType: "Production",
    appTransactionId: "704289572311513293",
    receiptCreationDate: Date.now(),
    originalPurchaseDate: 1_700_000_000_000,
  };
  const jws = await new CompactSign(
    new TextEncoder().encode(JSON.stringify(receipt)),
  )
    .setProtectedHeader({
      alg: "ES256",
      x5c: [leaf, intermediate, root].map(({ certificate }) =>
        toBase64(new Uint8Array(certificate.rawData)),
      ),
    })
    .sign(leaf.keys.privateKey);
  return { jws, trustedRootPem: root.certificate.toString("pem") };
}
