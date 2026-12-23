/** Plain JSON, so it can go to another process. */
export interface Vectors {
  appId: string;
  attestation: { attestation: string; keyId: string; clientData: string };
  attestedAt: number;
  assertion: { assertion: string; publicKey: string; clientData: string };
  appTransaction: { jws: string; trustedRootPem: string };
  googleKey: string;
}
