const POLICY_CODES = new Set([
  "bio_policy",
  "content_filter",
  "content_policy_violation",
  "cyber_policy",
  "image_content_policy_violation",
  "misalignment_policy_violation",
  "policy_violation",
]);
const ACCOUNT_CODES = new Set([
  "account_deactivated",
  "authentication_error",
  "billing_error",
  "billing_hard_limit_reached",
  "billing_not_active",
  "insufficient_quota",
  "invalid_api_key",
  "organization_restricted",
]);
/**
 * A fixed list, because no pattern can tell a code from an id like `user_1234`.
 * A code that is missing here is only lost from the logs: add it when it is seen.
 */
const SAFE_CODES = new Set([
  ...POLICY_CODES,
  ...ACCOUNT_CODES,
  // OpenAI, request errors
  "context_length_exceeded",
  "invalid_type",
  "invalid_value",
  "missing_required_parameter",
  "model_not_found",
  "string_above_max_length",
  "unknown_parameter",
  "unsupported_country_region_territory",
  "unsupported_parameter",
  "unsupported_value",
  // OpenAI, `ResponseError.code`
  "data_residency_mismatch",
  "empty_image_file",
  "failed_to_download_image",
  "image_file_not_found",
  "image_file_too_large",
  "image_parse_error",
  "image_too_large",
  "image_too_small",
  "invalid_base64_image",
  "invalid_image",
  "invalid_image_format",
  "invalid_image_mode",
  "invalid_image_url",
  "invalid_prompt",
  "rate_limit_exceeded",
  "server_error",
  "unsupported_image_media_type",
  "vector_store_timeout",
  // Anthropic, `error.type`
  "api_error",
  "invalid_request_error",
  "not_found_error",
  "overloaded_error",
  "permission_error",
  "rate_limit_error",
  "timeout_error",
]);

export type ProviderErrorKind =
  /** The provider refused this content: count it as a refusal. */
  | "policy_block"
  /** The server's own key or account has a problem: alert the owner, never blame the user. */
  | "account"
  | "rate_limited"
  | "unavailable"
  | "other";

export interface ProviderError {
  kind: ProviderErrorKind;
  status: number;
  code: string | null;
}

/** A known provider code in lower case, or null. All else can point to the user. */
export function sanitizeCode(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const code = raw.trim().toLowerCase();
  return SAFE_CODES.has(code) ? code : null;
}

function isEmpty(raw: unknown): boolean {
  return raw == null || (typeof raw === "string" && raw.trim() === "");
}

/**
 * The only part of a provider's error that is safe to log or store. Give the
 * HTTP status (0 when no answer came) and the raw `code` or `type`.
 */
export function sanitizeProviderError(
  status: number,
  rawCode: unknown,
): ProviderError {
  const code = sanitizeCode(rawCode);
  return { kind: kindOf(status, code, isEmpty(rawCode)), status, code };
}

function kindOf(
  status: number,
  code: string | null,
  noCode: boolean,
): ProviderErrorKind {
  if (code !== null && POLICY_CODES.has(code)) return "policy_block";
  if (code !== null && ACCOUNT_CODES.has(code)) return "account";
  // A 403 with a code we do not know can be about this request, not our key.
  if (status === 401 || (status === 403 && noCode)) return "account";
  if (status === 429) return "rate_limited";
  return status === 0 || status >= 500 ? "unavailable" : "other";
}
