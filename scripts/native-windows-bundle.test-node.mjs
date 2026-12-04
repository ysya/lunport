import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";
import { stageWindowsWixInclude, staticWindowsRuntime, windowsRuntimeImports } from "./native-windows-bundle.mjs";

test("native Windows builds add static CRT without replacing compiler flags", () => {
  assert.deepEqual(staticWindowsRuntime({ RUSTFLAGS: "-C debuginfo=1" }), {
    RUSTFLAGS: "-C debuginfo=1 -C target-feature=+crt-static",
  });
  assert.deepEqual(staticWindowsRuntime({ CARGO_ENCODED_RUSTFLAGS: "-C\x1fdebuginfo=1" }), {
    CARGO_ENCODED_RUSTFLAGS: "-C\x1fdebuginfo=1\x1f-C\x1ftarget-feature=+crt-static",
  });
});

test("Windows PE verification spots a separate Visual C++ redistributable", () => {
  const system = "\tDLL Name: KERNEL32.dll\n\tDLL Name: ucrtbase.dll\n";
  assert.deepEqual(windowsRuntimeImports(system), []);
  assert.deepEqual(windowsRuntimeImports(system + "\tDLL Name: VCRUNTIME140_1.dll\n\tDLL Name: msvcp140.dll\n"),
    ["VCRUNTIME140_1.dll", "msvcp140.dll"]);
  assert.throws(() => windowsRuntimeImports("not a PE executable"), /no readable PE import table/);
});

test("native Windows packaging stages the original WiX include for either target layout", t => {
  const root = mkdtempSync(join(tmpdir(), "native-wix-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const source = join(root, "src-tauri", "installers");
  mkdirSync(source, { recursive: true });
  const original = readFileSync(new URL("../src-tauri/installers/legacy.wxi", import.meta.url));
  writeFileSync(join(source, "legacy.wxi"), original);
  const template = readFileSync(new URL("../src-tauri/installers/main.wxs", import.meta.url), "utf8");
  const include = template.match(/<\?include\s+(\S+)\s+\?>/)[1].split("\\");

  const stage = join(root, "native-terminal", "target", "package-production");
  for (const profile of [join(stage, "release"), join(stage, "x86_64-pc-windows-msvc", "release")]) {
    stageWindowsWixInclude(root, profile);
    const included = resolve(profile, "wix", "x64", ...include);
    assert.deepEqual(readFileSync(included), original);
  }
});
