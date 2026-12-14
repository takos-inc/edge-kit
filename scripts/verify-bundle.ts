/**
 * Verifies that ALL runtime dist/ modules and runtime src/ files contain ZERO
 * `node:*` or `bun:*` imports and bundle cleanly with `Bun.build({ target: "browser", format: "esm" })`
 * with zero externals.
 */
import { existsSync, readFileSync, readdirSync } from "node:fs";
import { join, resolve } from "node:path";

const root = resolve(import.meta.dir, "..");
const distDir = resolve(root, "dist");

const RUNTIME_EXPORTS = ["index", "sqlite", "bucket", "auth", "mcp", "http"] as const;
const FORBIDDEN_SPECIFIER_RE = /\b(?:node|bun):[a-zA-Z0-9_/-]+/gu;
const FORBIDDEN_IMPORT_RE =
  /(?:from\s+["'](?:node|bun):|import\s*\(\s*["'](?:node|bun):|require\s*\(\s*["'](?:node|bun):)/gu;

const failures: string[] = [];

// 1. Check runtime src/*.ts files directly
for (const name of RUNTIME_EXPORTS) {
  const srcPath = join(root, "src", `${name}.ts`);
  const text = readFileSync(srcPath, "utf8");
  const matches = text.match(FORBIDDEN_IMPORT_RE);
  if (matches && matches.length > 0) {
    failures.push(`src/${name}.ts contains forbidden runtime import(s): ${matches.join(", ")}`);
  }
}

// 2. Verify all dist/*.js and dist/*.d.ts files exist
for (const name of [...RUNTIME_EXPORTS, "testing"]) {
  for (const ext of [".js", ".d.ts"]) {
    const p = join(distDir, `${name}${ext}`);
    if (!existsSync(p)) {
      failures.push(`Missing expected build artifact: dist/${name}${ext}`);
    }
  }
}

// 3. Scan every runtime JS artifact in dist/ (everything except testing.js)
for (const file of readdirSync(distDir)) {
  if (!file.endsWith(".js") || file === "testing.js") continue;
  const content = readFileSync(join(distDir, file), "utf8");
  const specMatches = content.match(FORBIDDEN_SPECIFIER_RE);
  if (specMatches && specMatches.length > 0) {
    failures.push(
      `dist/${file} contains forbidden node:/bun: reference(s): ${specMatches.join(", ")}`,
    );
  }
}

// 4. Bundle EVERY runtime dist entrypoint with --target=browser --format=esm & ZERO externals
for (const name of RUNTIME_EXPORTS) {
  const result = await Bun.build({
    entrypoints: [join(distDir, `${name}.js`)],
    target: "browser",
    format: "esm",
    minify: true,
  });

  if (!result.success) {
    failures.push(
      `Browser ESM bundle of dist/${name}.js failed: ${result.logs.map((l) => l.message).join("; ")}`,
    );
    continue;
  }

  const bundledCode = await result.outputs[0]!.text();
  const bundledMatches = bundledCode.match(FORBIDDEN_SPECIFIER_RE);
  if (bundledMatches && bundledMatches.length > 0) {
    failures.push(
      `Browser ESM bundle of dist/${name}.js contains forbidden node:/bun: reference(s): ${bundledMatches.join(", ")}`,
    );
  }
  if (name === "index") {
    console.log(
      `Verified pure Web Standard standalone bundle (index): ${bundledCode.length} bytes minified, 0 node:/bun: imports.`,
    );
  }
}

if (failures.length > 0) {
  for (const f of failures) console.error(`FAIL: ${f}`);
  process.exit(1);
}

console.log(
  "Bundle verification passed: ALL 6 runtime entrypoints bundle cleanly for browser/edge with ZERO node:* or bun:* imports.",
);
