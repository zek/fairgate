// Packs the package, installs it into an empty project, and uses it from there:
// types, Node, Bun, Deno, and Cloudflare's workerd with a real D1.
import { mkdir, mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { $ } from "bun";
import { Miniflare } from "miniflare";
import pkg from "../package.json" with { type: "json" };
import { createVectors } from "../test/create-vectors.js";

const root = join(import.meta.dir, "..");
const bin = join(root, "node_modules/.bin");
const project = await mkdtemp(join(tmpdir(), "fairgate-"));
const step = (name: string) => console.log(`\n- ${name}`);

try {
  step("pack and install");
  await $`bun pm pack --destination ${project}`.cwd(root).quiet();
  await $`${bin}/publint ${root} --strict`;
  await Bun.write(join(project, "package.json"), '{ "type": "module" }');
  await $`bun add ./fairgate-${pkg.version}.tgz`.cwd(project).quiet();

  step("types, without skipLibCheck");
  const vectors = await createVectors();
  await Bun.write(join(project, "vectors.json"), JSON.stringify(vectors));
  for (const file of ["checks.ts", "vectors.ts", "main.ts", "worker.ts"]) {
    await Bun.write(
      join(project, file),
      Bun.file(`${root}/test/runtime/${file}`),
    );
  }
  await mkdir(join(project, "readme"));
  const examples = await readmeExamples();
  for (const [i, code] of examples.entries()) {
    await Bun.write(join(project, `readme/example-${i + 1}.ts`), code);
  }
  await checkTypes("worker.ts", ["ES2023"], "nodenext", true);
  await checkTypes("readme/*.ts", ["ES2023"], "bundler", true);
  await checkTypes("main.ts", ["ES2023", "DOM"], "nodenext", false);
  console.log(`${examples.length} README examples`);

  step("Node, Bun and Deno");
  await $`bun build main.ts --outfile=main.js --packages=external --target=node`
    .cwd(project)
    .quiet();
  await runs("node", $`node main.js`);
  await runs("bun", $`bun main.js`);
  await runs("deno", $`deno run --node-modules-dir=manual --allow-env main.js`);
  await loadsEveryTime(100);

  step("workerd and D1, without nodejs_compat");
  await runsOnWorkerd(vectors);
} finally {
  await rm(project, { recursive: true, force: true });
}

/** Every TypeScript block of the README has to be a whole module. */
async function readmeExamples(): Promise<string[]> {
  const readme = await Bun.file(join(root, "README.md")).text();
  return Array.from(
    readme.matchAll(/^```ts\n(.*?)^```$/gms),
    ([, code = ""]) => code,
  );
}

async function checkTypes(
  include: string,
  lib: string[],
  moduleResolution: "nodenext" | "bundler",
  workers: boolean,
): Promise<void> {
  const config = {
    compilerOptions: {
      target: "es2023",
      lib,
      module: moduleResolution === "nodenext" ? "nodenext" : "esnext",
      moduleResolution,
      types: workers
        ? [join(root, "node_modules/@cloudflare/workers-types")]
        : [],
      strict: true,
      exactOptionalPropertyTypes: true,
      noUncheckedIndexedAccess: true,
      resolveJsonModule: true,
      skipLibCheck: false,
      noEmit: true,
    },
    include: [include],
  };
  await Bun.write(join(project, "tsconfig.json"), JSON.stringify(config));
  await $`${bin}/tsc -p tsconfig.json`.cwd(project);
  console.log(`types: ${include}, ${moduleResolution}`);
}

async function runs(name: string, command: ReturnType<typeof $>) {
  const output = await command.cwd(project).text();
  if (output.trim() !== "ok") throw new Error(`${name}: ${output}`);
  console.log(`${name}: ok`);
}

/** Bun can run CommonJS dependencies in another order from one start to the next. */
async function loadsEveryTime(starts: number): Promise<void> {
  const parallel = Math.max(2, navigator.hardwareConcurrency - 1);
  let left = starts;
  const worker = async () => {
    while (left-- > 0) {
      await $`bun -e ${'await import("fairgate/attest")'}`.cwd(project).quiet();
    }
  };
  await Promise.all(Array.from({ length: parallel }, worker));
  console.log(`bun: ${starts} fresh starts ok`);
}

async function runsOnWorkerd(body: unknown): Promise<void> {
  // The conditions Wrangler uses, so this is the code a Worker gets.
  const built = await Bun.build({
    entrypoints: [join(project, "worker.ts")],
    target: "browser",
    conditions: ["workerd", "worker", "browser"],
  });
  const code = await built.outputs[0]?.text();
  if (!code) throw new Error("the Worker has no output");
  const worker = new Miniflare({
    workers: [
      {
        config: {
          name: "fairgate-check",
          compatibilityDate: "2026-12-01",
          env: { DB: { type: "d1", id: "fairgate-check" } },
          manifest: {
            mainModule: "worker.js",
            modules: { "worker.js": { type: "esm", contents: code } },
          },
        },
      },
    ],
  });
  try {
    // `dispatchFetch` needs undici, which Bun replaces with its own fetch.
    const response = await fetch(await worker.ready, {
      method: "POST",
      body: JSON.stringify(body),
    });
    const text = await response.text();
    if (text !== "ok") throw new Error(`workerd: ${text}`);
    console.log(`workerd: ok (${Math.round(code.length / 1024)} KiB bundle)`);
  } finally {
    await worker.dispose();
  }
}
