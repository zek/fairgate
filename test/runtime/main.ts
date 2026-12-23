// The checks on Node, Bun and Deno, with the stores in memory.
import { memoryStores, runChecks } from "./checks.js";
import vectors from "./vectors.json" with { type: "json" };

console.log(await runChecks(vectors, memoryStores()));
