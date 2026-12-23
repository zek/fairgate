import type { DecodeOptions } from "cborg";

/** Maps, because a COSE key has numbers as keys and a client must not name object properties. */
export const CBOR_OPTIONS: DecodeOptions = {
  useMaps: true,
  rejectDuplicateMapKeys: true,
};
