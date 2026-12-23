import { rm } from "node:fs/promises";
import { $ } from "bun";

// One output file per source file, so a bundler drops the parts an app does not use.
await rm("dist", { recursive: true, force: true });
await $`bunx --no-install tsc -p tsconfig.build.json`;
