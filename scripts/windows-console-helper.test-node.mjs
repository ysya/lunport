import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { CONSOLE_HELPER_CRATE, REPOSITORY } from "./identity.mjs";
import { builtExecutable, hostTriple, installedName, main } from "./windows-console-helper.mjs";

const scratch = t => {
  const root = mkdtempSync(join(tmpdir(), "console-helper-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  return root;
};

test("the console helper uses Cargo's host and receives a Windows executable extension", () => {
  assert.equal(installedName("lunport-cli", "x86_64-pc-windows-msvc"), "lunport-cli.exe");
  assert.equal(installedName("lunport-cli", "aarch64-apple-darwin"), "lunport-cli");
  assert.throws(() => installedName("../unexpected", "x86_64-pc-windows-msvc"), /Invalid console helper name/);
  assert.equal(hostTriple("rustc 1.90.0\r\nhost: x86_64-pc-windows-msvc\r\n"), "x86_64-pc-windows-msvc");
  assert.throws(() => hostTriple("rustc 1.90.0"), /names no host/);
});

test("the helper's executable is the one cargo reports for its bin target", () => {
  const artifact = (name, kind, executable) => JSON.stringify({ reason: "compiler-artifact", target: { name, kind: [kind] }, executable });
  const messages = [
    artifact("lunport_cli", "lib", null),
    artifact("lunport-cli", "bin", "C:\\work\\target\\release\\lunport-cli.exe"),
    JSON.stringify({ reason: "build-finished", success: true }),
    "",
  ].join("\n");
  assert.equal(builtExecutable(messages, "lunport-cli"), "C:\\work\\target\\release\\lunport-cli.exe");
  assert.throws(() => builtExecutable(messages, "other-cli"), /built 0 executables named other-cli/);
  assert.throws(() => builtExecutable(`${messages}\n${artifact("lunport-cli", "bin", "/again")}`, "lunport-cli"), /built 2 executables/);
});

test("a prebuilt helper is copied beside the main executable under its installer name", t => {
  const root = scratch(t);
  mkdirSync(join(root, "src-tauri/cli-helper"), { recursive: true });
  writeFileSync(join(root, CONSOLE_HELPER_CRATE), '[package]\nname = "acme-cli"\n');
  const from = join(root, "built.exe");
  writeFileSync(from, "helper bytes");
  const argv = ["--root", root, "--from", from, "--copy-to", join(root, "debug")];
  const destination = main(argv, { host: () => "x86_64-pc-windows-msvc" });
  assert.equal(destination, join(root, "debug", "acme-cli.exe"));
  assert.equal(readFileSync(destination, "utf8"), "helper bytes");
});

test("Windows CI tests stage the helper beside the tested desktop", () => {
  const workflow = readFileSync(join(REPOSITORY, ".github/workflows/test-windows.yml"), "utf8");
  assert.match(workflow, /node \.\.\/scripts\/windows-console-helper\.mjs --copy-to target\/ci$/m);
});
