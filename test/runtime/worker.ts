// The checks on Cloudflare's own runtime and D1. `D1Database` is Cloudflare's type.
import { ATTEST_SCHEMA, QUOTA_SCHEMA } from "fairgate";
import { d1Stores, runChecks } from "./checks.js";
import type { Vectors } from "./vectors.js";

export default {
  async fetch(request: Request, env: { DB: D1Database }): Promise<Response> {
    try {
      await env.DB.exec(ATTEST_SCHEMA);
      await env.DB.exec(QUOTA_SCHEMA);
      const vectors = await request.json<Vectors>();
      return new Response(await runChecks(vectors, d1Stores(env.DB)));
    } catch (error) {
      return new Response(String((error as Error).stack), { status: 500 });
    }
  },
};
