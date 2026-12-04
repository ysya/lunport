// Stage the GPUI executable for the same Tauri bundler and profile as the regular desktop.
import { execFileSync, spawnSync } from "node:child_process";
import { copyFileSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { nativeAppImageExclusions, nativeLinuxPackages } from "./native-linux-bundle.mjs";
import { stageWindowsWixInclude, staticWindowsRuntime, windowsRuntimeImports } from "./native-windows-bundle.mjs";
import { BINARIES, bundledName, hostTriple } from "./windows-console-helper.mjs";

const root = fileURLToPath(new URL("../", import.meta.url));
let args = process.argv.slice(2);
if (args[0] === "--tauri-action") {
  const [, command, option, triple, ...extra] = args;
  if (command !== "build" || extra.length || (option !== undefined && (option !== "--target" || !triple))) {
    throw new Error("Expected tauri-action to call build with at most a target triple.");
  }
  args = triple ? ["--production", `--target=${triple}`] : ["--production"];
}
const production = args.includes("--production");
const debug = args.includes("--debug");
const target = args.find(arg => arg.startsWith("--target="))?.slice("--target=".length);
const bundles = args.find(arg => arg.startsWith("--bundles="))?.slice("--bundles=".length);
if (args.some(arg => !["--production", "--debug"].includes(arg) && !/^--(target|bundles)=[a-zA-Z0-9_,.-]+$/.test(arg))
    || new Set(args.map(arg => arg.split("=")[0])).size !== args.length || (debug && production)) {
  throw new Error("Usage: pnpm bundle:native [--production | --debug] [--target=triple] [--bundles=app,dmg]");
}
const verifyMac = production && process.platform === "darwin";
if (verifyMac && (process.env.GITHUB_ACTIONS !== "true" || process.env.RUNNER_OS !== "macOS" ||
    !process.env.APPLE_SIGNING_IDENTITY || target !== "universal-apple-darwin")) {
  throw new Error("The production macOS bundle requires the prepared universal signing runner.");
}
const windowsHost = process.platform === "win32" ? hostTriple(execFileSync("rustc", ["-vV"], { encoding: "utf8" })) : undefined;
if (windowsHost && target && windowsHost !== target) {
  throw new Error("Build the Windows bundle on a runner matching its console helper architecture.");
}
const json = path => JSON.parse(readFileSync(join(root, path), "utf8"));
const base = json("src-tauri/tauri.conf.json");
const overlay = production ? {} : json("src-tauri/tauri.dev.conf.json");
const config = { ...overlay, build: { frontendDist: "maintenance-assets" } };
const bin = overlay.mainBinaryName ?? base.mainBinaryName;
const cargoFlags = ["--locked", "--manifest-path", "native-terminal/Cargo.toml", "--bin", "lunport-desktop",
  "--features", production ? "owned-core,bundled-maintenance" : "owned-core,bundled-maintenance,development-profile"];
if (!debug) cargoFlags.push("--release");
const env = { ...process.env, TAURI_CONFIG: JSON.stringify(config) };
const stage = join(root, "native-terminal", "target", production ? "package-production" : "package-development");
const profile = debug ? "debug" : "release";
const binaryPath = join(stage, ...(target ? [target] : []), profile, bin + (process.platform === "win32" ? ".exe" : ""));

function build(triple) {
  const cargoEnv = triple?.endsWith("-windows-msvc") ? staticWindowsRuntime(env) : env;
  const result = spawnSync("cargo", ["build", ...cargoFlags, ...(triple ? ["--target", triple] : []),
    "--message-format=json-render-diagnostics"], { cwd: root, env: cargoEnv, encoding: "utf8", maxBuffer: 64 * 1024 * 1024, stdio: ["inherit", "pipe", "inherit"] });
  if (result.error) throw result.error;
  if (result.status !== 0) process.exit(result.status ?? 1);
  const artifact = result.stdout.split("\n").filter(line => line.startsWith("{")).map(line => JSON.parse(line)).find(message =>
    message.reason === "compiler-artifact" && message.target?.name === "lunport-desktop" && message.executable);
  if (!artifact) throw new Error("Cargo did not report the native desktop executable.");
  return artifact.executable;
}
mkdirSync(dirname(binaryPath), { recursive: true });
if (target === "universal-apple-darwin") {
  const executables = ["aarch64-apple-darwin", "x86_64-apple-darwin"].map(build);
  execFileSync("lipo", ["-create", ...executables, "-output", binaryPath], { stdio: "inherit" });
} else {
  // An explicit target confines the static CRT flag to applications, leaving host proc macros alone.
  copyFileSync(build(target ?? windowsHost), binaryPath);
}

const pnpm = process.env.npm_execpath;
if (!pnpm) throw new Error("Run the bundler through pnpm bundle:native.");
const bundleArgs = ["exec", "tauri", "bundle", "--ci", "--config", JSON.stringify(config)];
if (target) bundleArgs.push("--target", target);
if (debug) bundleArgs.push("--debug");
if (bundles) bundleArgs.push("--bundles", bundles);
if (process.platform === "linux") {
  // The existing menu entry keeps its installed name. Portals look up a desktop
  // entry by the reverse-DNS application ID registered on the session bus.
  const id = overlay.identifier ?? base.identifier;
  const name = overlay.productName ?? base.productName;
  const entry = join(stage, id + ".desktop");
  writeFileSync(entry, ["[Desktop Entry]", "Type=Application", `Name=${name}`,
    `Exec=${bin}`, `Icon=${bin}`, "NoDisplay=true", ""].join("\n"));
  const files = { [`/usr/share/applications/${id}.desktop`]: entry };
  const architecture = target?.split("-")[0] ?? process.arch;
  bundleArgs.push("--config", JSON.stringify({ bundle: { linux: nativeLinuxPackages(files, architecture) } }));
  env.LINUXDEPLOY_EXCLUDED_LIBRARIES = nativeAppImageExclusions(env.LINUXDEPLOY_EXCLUDED_LIBRARIES);
}
if (windowsHost) {
  const identity = JSON.parse(execFileSync(process.execPath, ["scripts/identity.mjs"], { cwd: root, encoding: "utf8" }));
  const name = identity[production ? "production" : "development"].consoleHelper;
  if (!name) throw new Error("Missing console helper identity.");
  execFileSync(process.execPath, ["scripts/windows-console-helper.mjs", "--root", root], { cwd: root, env, stdio: "inherit" });
  if (production && process.env.GITHUB_ACTIONS === "true" && windowsHost.endsWith("-windows-msvc")) {
    for (const executable of [binaryPath, join(root, BINARIES, bundledName(name, windowsHost))]) {
      const dump = execFileSync("llvm-objdump.exe", ["-p", executable], { encoding: "utf8" });
      const imports = windowsRuntimeImports(dump);
      if (imports.length) throw new Error(`Native Windows bundle requires a Visual C++ redistributable: ${imports.join(", ")}`);
    }
  }
  stageWindowsWixInclude(root, dirname(binaryPath));
  bundleArgs.push("--config", JSON.stringify({bundle:{externalBin:[`binaries/${name}`]}}));
}
const isJs = /\.[cm]?js$/i.test(pnpm);
const result = spawnSync(isJs ? process.execPath : pnpm, isJs ? [pnpm, ...bundleArgs] : bundleArgs,
  { cwd: root, env: { ...env, CARGO_TARGET_DIR: resolve(stage) }, stdio: "inherit" });
if (result.error) throw result.error;
if (result.status !== 0) process.exit(result.status ?? 1);
if (verifyMac) {
  execFileSync("bash", ["scripts/build-macos-release.sh", "verify-native", join(dirname(binaryPath), "bundle", "macos")],
    { cwd: root, env, stdio: "inherit" });
}
