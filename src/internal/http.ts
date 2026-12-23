/** The part of `fetch` that the package uses, so any runtime's own `fetch` fits. */
export type FetchLike = (
  url: string,
  init: {
    method: string;
    headers: Record<string, string>;
    body: string;
    signal: AbortSignal;
  },
) => Promise<{ ok: boolean; status: number; json(): Promise<unknown> }>;

const TIMEOUT_MS = 5000;

export function post(
  fetcher: FetchLike | undefined,
  url: string,
  headers: Record<string, string>,
  body: string,
): ReturnType<FetchLike> {
  const init = {
    method: "POST",
    headers,
    body,
    signal: AbortSignal.timeout(TIMEOUT_MS),
  };
  return fetcher ? fetcher(url, init) : fetch(url, init);
}
