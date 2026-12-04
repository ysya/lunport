import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { test } from "node:test";

const crate = /^(tauri(?:-.+)?|wry|tao)$/;

test("desktop Rust lockfiles have no Tauri desktop or WebView framework", () => {
  for (const file of ["src-tauri/Cargo.lock", "native-terminal/Cargo.lock"]) {
    const packages = [...readFileSync(file, "utf8").matchAll(/^name = "([^"]+)"$/gm)].map(match => match[1]);
    assert.deepEqual(packages.filter(name => crate.test(name)), [], file);
  }
});

test("reference frontend has no installed Tauri SDK or CLI", () => {
  const manifest = JSON.parse(readFileSync("package.json", "utf8"));
  const dependencies = [...Object.keys(manifest.dependencies), ...Object.keys(manifest.devDependencies)];
  assert.deepEqual(dependencies.filter(name => name.startsWith("@tauri-apps/")), []);
  assert.doesNotMatch(readFileSync("pnpm-lock.yaml", "utf8"), /@tauri-apps\//);
});

test("release and verification workflows use standalone platform packaging", () => {
  for (const name of readdirSync(".github/workflows").filter(file => file.endsWith(".yml"))) {
    const workflow = readFileSync(`.github/workflows/${name}`, "utf8");
    assert.doesNotMatch(workflow, /\buses:\s*tauri-apps\/|\brun:\s*(?:pnpm|npm|npx)\s+(?:exec\s+)?tauri\b/, name);
  }
});
