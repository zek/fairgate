import { importPKCS8, SignJWT } from "jose";
import { z } from "zod";
import { type FetchLike, post } from "../internal/http.js";
import { assertTime } from "../internal/validate.js";

const TOKEN_URL = "https://oauth2.googleapis.com/token";
const LIFETIME_SECONDS = 3600;
const RENEW_BEFORE_MS = 5 * 60_000;

/** The two fields used from a Google service account JSON file. */
export interface GoogleServiceAccount {
  /** `client_email` */
  clientEmail: string;
  /** `private_key`, a PKCS #8 PEM */
  privateKey: string;
}

/** Holds the status only: Google's answer can name the account. */
export class GoogleAuthError extends Error {
  readonly status: number;

  constructor(status: number) {
    super(`Google token request failed: ${status}`);
    this.name = "GoogleAuthError";
    this.status = status;
  }
}

/** `now` is in epoch milliseconds. */
export type AccessTokenSource = (now?: number) => Promise<string>;

const tokenSchema = z.object({
  access_token: z.string().min(1),
  expires_in: z.number().positive().default(LIFETIME_SECONDS),
});

async function importKey(pem: string) {
  try {
    return await importPKCS8(pem, "RS256");
  } catch (error) {
    throw new RangeError("privateKey is not a PKCS #8 PEM", { cause: error });
  }
}

/**
 * Service account OAuth. Keep one source per isolate or process: it caches the
 * token. It never caches the pending request, because a Worker request cannot
 * await another request's I/O.
 */
export function googleAccessToken(
  account: GoogleServiceAccount,
  scope: string,
  fetcher?: FetchLike,
): AccessTokenSource {
  let held: { token: string; renewAt: number } | null = null;
  return async (now = Date.now()) => {
    assertTime("now", now);
    if (held && now < held.renewAt) return held.token;
    const issuedAt = Math.floor(now / 1000);
    const assertion = await new SignJWT({ scope })
      .setProtectedHeader({ alg: "RS256", typ: "JWT" })
      .setIssuer(account.clientEmail)
      .setAudience(TOKEN_URL)
      .setIssuedAt(issuedAt)
      .setExpirationTime(issuedAt + LIFETIME_SECONDS)
      .sign(await importKey(account.privateKey));
    const response = await post(
      fetcher,
      TOKEN_URL,
      { "content-type": "application/x-www-form-urlencoded" },
      new URLSearchParams({
        grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
        assertion,
      }).toString(),
    );
    const body = tokenSchema.safeParse(await response.json().catch(() => null));
    if (!response.ok || !body.success) {
      throw new GoogleAuthError(response.status);
    }
    held = {
      token: body.data.access_token,
      renewAt: now + body.data.expires_in * 1000 - RENEW_BEFORE_MS,
    };
    return held.token;
  };
}
