// Start the Development GPUI workspace. Service mode uses the original desktop for approvals.
import { execFileSync, spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const cwd = fileURLToPath(new URL("../", import.meta.url));
const config = JSON.parse(readFileSync(new URL("../src-tauri/tauri.dev.conf.json", import.meta.url)));
const options = { cwd, stdio: "inherit" };
const args = process.argv.slice(2);
const service = args.includes("--service");
const smoke = args.includes("--smoke");
const buildOnly = args.includes("--build-only");
if (args.some(arg => !["--service", "--owned", "--smoke", "--build-only"].includes(arg)) ||
    new Set(args).size !== args.length || (service && args.includes("--owned")) || (smoke && buildOnly)) {
  console.error("Usage: pnpm dev:native [--service | --owned] [--smoke | --build-only]");
  process.exit(1);
}

function run(command, args, env = process.env) {
  const result = spawnSync(command, args, { ...options, env });
  if (result.error) throw result.error;
  if (result.status !== 0) process.exit(result.status ?? 1);
}

// WKWebsiteDataStore chooses the old Development store by the real bundle ID.
if (process.platform === "darwin" && !service && !smoke && !buildOnly) {
  run(process.execPath, ["scripts/bundle-native-desktop.mjs", "--debug", "--bundles=app"]);
  const bundle = join(cwd, "native-terminal/target/package-development/debug/bundle/macos", config.productName + ".app");
  run(join(bundle, "Contents", "MacOS", config.mainBinaryName), []);
  process.exit(0);
}

let desktopArgs = smoke ? ["--smoke"] : [];
if (service && !smoke) {
  // Reuse the project's frontend build for the existing service's interactive approvals.
  const pnpm = process.env.npm_execpath;
  if (!pnpm) throw new Error("Run the workspace through pnpm dev:native.");
  if (/\.[cm]?js$/i.test(pnpm)) run(process.execPath, [pnpm, "build"]);
  else run(pnpm, ["build"]);
  const build = execFileSync("cargo", ["build", "--locked", "--manifest-path", "src-tauri/Cargo.toml",
    "--features", "development-profile,tauri/custom-protocol", "--bin", config.mainBinaryName,
    "--message-format=json-render-diagnostics"], {
    cwd, env: { ...process.env, TAURI_CONFIG: JSON.stringify(config) }, encoding: "utf8",
    maxBuffer: 64 * 1024 * 1024, stdio: ["ignore", "pipe", "inherit"],
  });
  const backend = build.trim().split("\n").map(line => JSON.parse(line))
    .find(artifact => artifact.reason === "compiler-artifact" && artifact.target.name === config.mainBinaryName && artifact.executable);
  if (!backend) throw new Error("Cargo did not report the backend executable.");
  desktopArgs = ["--backend", backend.executable];
}
const target = ["--locked", "--manifest-path", "native-terminal/Cargo.toml", "--bin", "lunport-desktop"];
if (!service) target.push("--features", "owned-core,bundled-maintenance,development-profile");
const nativeEnv = service ? process.env : { ...process.env, TAURI_CONFIG: JSON.stringify({
  ...config, build: { frontendDist: "maintenance-assets" },
}) };
if (buildOnly) run("cargo", ["build", ...target], nativeEnv);
else run("cargo", ["run", ...target, "--", ...desktopArgs], nativeEnv);
