import type { Database } from "bun:sqlite";
import type { D1Like } from "../src/quota/index.js";

/** Runs the D1 SQL on Bun's SQLite. The real D1 runs in `scripts/verify-package.ts`. */
export function sqliteD1(db: Database): D1Like {
  return {
    prepare: (sql) => ({
      bind: (...values) => ({
        run: async () => ({
          meta: { changes: db.query(sql).run(...(values as [])).changes },
        }),
        first: async <T>() => db.query(sql).get(...(values as [])) as T | null,
      }),
    }),
  };
}
