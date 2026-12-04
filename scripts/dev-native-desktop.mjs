// Start the Development desktop or its isolated smoke, using the package identity for macOS.
import { spawnSync } from "node:child_process";
import { join } from "node:path";
import { REPOSITORY, readProfiles } from "./identity.mjs";

const args = process.argv.slice(2);
const smoke = args.includes("--smoke");
const buildOnly = args.includes("--build-only");
if (args.some(arg => !["--owned", "--smoke", "--build-only"].includes(arg)) ||
    new Set(args).size !== args.length || (smoke && buildOnly)) {
  console.error("Usage: pnpm dev:native [--owned] [--smoke | --build-only]");
  process.exit(1);
}

function run(command, args) {
  const result = spawnSync(command, args, { cwd: REPOSITORY, stdio: "inherit" });
  if (result.error) throw result.error;
  if (result.status !== 0) process.exit(result.status ?? 1);
}

if (process.platform === "darwin" && !smoke && !buildOnly) {
  const { productName, mainBinary } = readProfiles(REPOSITORY).development;
  const output = join(REPOSITORY, "native-terminal", "target", "package-development", "bundle");
  run(process.execPath, ["scripts/bundle-native-desktop.mjs", "--profile", "development",
    "--debug", "--bundles=app", "--output", output]);
  run(join(output, "app", productName + ".app", "Contents", "MacOS", mainBinary), []);
} else {
  const build = ["--locked", "--manifest-path", "native-terminal/Cargo.toml", "--bin", "lunport-desktop",
    "--features", "owned-core,development-profile"];
  if (buildOnly) run("cargo", ["build", ...build]);
  else run("cargo", ["run", ...build, "--", ...(smoke ? ["--smoke"] : [])]);
}
