import { execFileSync } from "node:child_process";
import { chmodSync, copyFileSync, mkdirSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const run = (program, args, options) => execFileSync(program, args, { stdio: "inherit", ...options });
const escape = text => String(text).replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;");

export function buildMacPackages({ assets, identity, output, profile, root, version }, { executable, selected }) {
  const bundle = join(output, "app", identity.productName + ".app");
  const contents = join(bundle, "Contents");
  const resources = join(contents, "Resources");
  const binaries = join(contents, "MacOS");
  mkdirSync(resources, { recursive: true });
  mkdirSync(binaries, { recursive: true });
  copyFileSync(executable, join(binaries, identity.mainBinary));
  chmodSync(join(binaries, identity.mainBinary), 0o755);
  copyFileSync(join(root, "src-tauri/icons/icon.icns"), join(resources, "icon.icns"));
  const properties = {
    CFBundleDevelopmentRegion: "English",
    CFBundleDisplayName: identity.productName,
    CFBundleExecutable: identity.mainBinary,
    CFBundleIdentifier: identity.appId,
    CFBundleIconFile: "icon.icns",
    CFBundleName: identity.productName,
    CFBundlePackageType: "APPL",
    CFBundleShortVersionString: version,
    CFBundleVersion: version.split("-")[0],
    LunportVersion: version,
    LSMinimumSystemVersion: "10.13",
    NSHighResolutionCapable: true,
  };
  writeFileSync(join(contents, "Info.plist"), [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
    '<plist version="1.0"><dict>',
    ...Object.entries(properties).map(([key, value]) => `<key>${key}</key>${value === true ? "<true/>" : `<string>${escape(value)}</string>`}`),
    '</dict></plist>', '',
  ].join("\n"));

  const certificate = process.env.APPLE_SIGNING_IDENTITY;
  if (profile === "production" && !certificate) throw new Error("Prepare the pinned macOS signing identity first");
  run("codesign", ["--force", "--sign", certificate ?? "-", "--options", "runtime", "--timestamp=none", bundle]);
  if (selected.includes("app")) {
    run("tar", ["--no-mac-metadata", "-czf", join(output, assets.find(asset => asset.family === "mac-app").name),
      "-C", join(output, "app"), identity.productName + ".app"], { env: { ...process.env, COPYFILE_DISABLE: "1" } });
  }
  if (selected.includes("dmg")) {
    const source = join(output, "app");
    const shortcut = join(source, "Applications");
    rmSync(shortcut, { force: true });
    symlinkSync("/Applications", shortcut);
    const dmg = join(output, assets.find(asset => asset.family === "dmg").name);
    run("hdiutil", ["create", "-ov", "-format", "UDZO", "-volname", identity.productName, "-srcfolder", source, dmg]);
    if (certificate) run("codesign", ["--sign", certificate, "--timestamp=none", dmg]);
    run("hdiutil", ["verify", dmg]);
  }
  if (profile === "production") run("bash", ["scripts/build-macos-release.sh", output], { cwd: root });
}
