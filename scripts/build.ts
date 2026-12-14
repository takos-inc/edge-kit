import { rmSync } from "node:fs";
import { resolve } from "node:path";

const root = resolve(import.meta.dir, "..");
const distDir = resolve(root, "dist");

rmSync(distDir, { recursive: true, force: true });

// Emit clean 1:1 ESM JS + .d.ts + source maps with zero duplicated chunks
const tsc = Bun.spawnSync(
  [resolve(root, "node_modules/.bin/tsc"), "-p", resolve(root, "tsconfig.build.json")],
  { cwd: root, stdout: "inherit", stderr: "inherit" },
);

if (tsc.exitCode !== 0) {
  process.exit(tsc.exitCode);
}

console.log("Built clean ESM modules + TypeScript declarations into dist/.");
