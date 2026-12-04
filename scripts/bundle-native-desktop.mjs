import { execFileSync } from "node:child_process";
import { copyFileSync, mkdirSync, readFileSync } from "node:fs";
import { basename, join, resolve } from "node:path";
import { parseArgs } from "node:util";
import { buildMacPackages } from "./native-macos-bundle.mjs";
import { buildLinuxPackage } from "./native-linux-bundle.mjs";
import { buildWindowsPackage, compileWindowsResource, staticWindowsRuntime, windowsRuntimeImports } from "./native-windows-bundle.mjs";
import { CONFIGURATIONS, REPOSITORY, readProfiles } from "./identity.mjs";
import { releaseAssets } from "./native-release-assets.mjs";
import { builtExecutable, hostTriple, main as buildWindowsHelper } from "./windows-console-helper.mjs";

const { values } = parseArgs({ options: {
  profile: { type: "string", default: "development" },
  output: { type: "string" },
  bundles: { type: "string" },
  production: { type: "boolean" },
  debug: { type: "boolean" },
  target: { type: "string" },
} });
const profile = values.production ? "production" : values.profile;
if (!Object.hasOwn(CONFIGURATIONS, profile)) throw new Error("Specify a production or development profile");
if (profile === "production" && values.debug) throw new Error("Production packaging requires a release build");

const root = REPOSITORY;
const identity = readProfiles(root)[profile];
const config = JSON.parse(readFileSync(join(root, CONFIGURATIONS[profile]), "utf8"));
const cargo = readFileSync(join(root, "src-tauri/Cargo.toml"), "utf8").split(/^\[package\]\s*$/m)[1].split(/^\[/m)[0];
const version = /^version\s*=\s*"([^"]+)"$/m.exec(cargo)?.[1];
const assets = releaseAssets(version, identity.productName);
const stage = join(root, "native-terminal", "target", `package-${profile}`);
const output = resolve(values.output ?? join(stage, "bundle"));
const formats = { darwin: ["app", "dmg"], linux: ["appimage", "deb", "rpm"], win32: ["nsis", "msi"] }[process.platform];
const selected = [...new Set(values.bundles?.split(",") ?? formats)];
if (!formats || selected.some(format => !formats.includes(format))) throw new Error("Unsupported packages for this platform");
const host = hostTriple(execFileSync("rustc", ["-vV"], { encoding: "utf8" }));
const universal = values.target === "universal-apple-darwin" || (process.platform === "darwin" && profile === "production");
if (values.target && values.target !== host && !(universal && process.platform === "darwin")) {
  throw new Error("Build packages on a runner with the project's supported target architecture");
}
mkdirSync(output, { recursive: true });
const executableDir = join(output, "bin");
mkdirSync(executableDir, { recursive: true });
const extension = process.platform === "win32" ? ".exe" : "";
const context = { assets, config, identity, output, profile, root, version };
const windowsResource = process.platform === "win32" ? compileWindowsResource(context, stage) : undefined;

function build(family, target) {
  const features = ["owned-core"];
  if (profile === "development") features.push("development-profile");
  let env = { ...process.env, CARGO_TARGET_DIR: stage, LUNPORT_PACKAGE_KIND: family };
  if (target.endsWith("-windows-msvc")) env = staticWindowsRuntime(env);
  const result = execFileSync("cargo", [windowsResource ? "rustc" : "build", "--locked", "--manifest-path", "native-terminal/Cargo.toml",
    "--bin", "lunport-desktop", "--features", features.join(","), "--target", target,
    ...(values.debug ? [] : ["--release"]), "--message-format=json-render-diagnostics",
    ...(windowsResource ? ["--", `-Clink-arg=${windowsResource}`] : [])],
  { cwd: root, env, encoding: "utf8", maxBuffer: 64 * 1024 * 1024, stdio: ["ignore", "pipe", "inherit"] });
  return builtExecutable(result, "lunport-desktop");
}

if (process.platform === "darwin") {
  const executable = join(executableDir, identity.mainBinary);
  if (universal) {
    const slices = [];
    for (const triple of ["aarch64-apple-darwin", "x86_64-apple-darwin"]) {
      // Keep a copy even if Cargo's configured output directory is shared with another slice.
      const copy = join(executableDir, triple);
      copyFileSync(build("mac-app", triple), copy);
      slices.push(copy);
    }
    execFileSync("lipo", ["-create", ...slices, "-output", executable], { stdio: "inherit" });
  } else {
    copyFileSync(build("mac-app", host), executable);
  }
  buildMacPackages(context, { executable, selected });
} else {
  let helper;
  if (process.platform === "win32") {
    // Build the same statically linked helper used by the CLI tests.
    helper = buildWindowsHelper(["--root", root, "--copy-to", executableDir],
      { env: { ...process.env, CARGO_TARGET_DIR: stage } });
  }
  for (const family of selected) {
    const directory = join(executableDir, family);
    mkdirSync(directory, { recursive: true });
    const executable = join(directory, identity.mainBinary + extension);
    copyFileSync(build(family, host), executable);
    if (process.platform === "linux") {
      buildLinuxPackage(context, { executable, family, arch: host.split("-")[0] });
    } else {
      for (const binary of [executable, helper]) {
        const dump = execFileSync("llvm-objdump.exe", ["-p", binary], { encoding: "utf8" });
        const imports = windowsRuntimeImports(dump);
        if (imports.length) throw new Error(`${basename(binary)} requires a separate VC++ runtime: ${imports.join(", ")}`);
      }
      buildWindowsPackage(context, { executable, helper, family });
    }
  }
}
