import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { copyFileSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { versionParts } from "./native-release-assets.mjs";

export function staticWindowsRuntime(env) {
  if (env.CARGO_ENCODED_RUSTFLAGS !== undefined) {
    const CARGO_ENCODED_RUSTFLAGS =
      [env.CARGO_ENCODED_RUSTFLAGS, "-C", "target-feature=+crt-static"].filter(Boolean).join("\x1f");
    return { ...env, CARGO_ENCODED_RUSTFLAGS };
  }
  const RUSTFLAGS = [env.RUSTFLAGS, "-C target-feature=+crt-static"].filter(Boolean).join(" ");
  return { ...env, RUSTFLAGS };
}

export function windowsRuntimeImports(dump) {
  const imports = [...dump.matchAll(/^\s*DLL Name:\s*(\S+)\s*$/gim)].map(match => match[1]);
  if (imports.length === 0) throw new Error("The executable has no readable PE import table.");
  // The supported Windows releases provide UCRT. These DLLs require a separate Visual C++ redistributable.
  return imports.filter(name => /^(?:vcruntime|msvcp|concrt)\d[^.]*\.dll$/i.test(name));
}

// Keep the main MSI component's ID in the same UUIDv5 namespace as deployed packages.
export function windowsComponentGuid(identifier) {
  const namespace = Buffer.from("fd8595a817a3474ea61676148dfa0c7b", "hex");
  const bytes = createHash("sha1").update(namespace).update(identifier).digest().subarray(0, 16);
  bytes[6] = 0x50 | (bytes[6] & 0x0f);
  bytes[8] = 0x80 | (bytes[8] & 0x3f);
  return bytes.toString("hex").replace(/^(........)(....)(....)(....)(............)$/, "$1-$2-$3-$4-$5");
}

export function windowsVersionResource({ mainBinary, productName, publisher }, version) {
  const [major, minor, patch, beta] = versionParts(version);
  const numbers = [major, minor, patch, beta ?? 0].join(",");
  const resourceString = value => JSON.stringify(value).replace(/"$/, '\\0"');
  return `LANGUAGE 0x09, 0x01
1 ICON "lunport.ico"

1 VERSIONINFO
 FILEVERSION ${numbers}
 PRODUCTVERSION ${numbers}
 FILEFLAGSMASK 0x3f
 FILEFLAGS 0
 FILEOS 0x40004
 FILETYPE 1
 FILESUBTYPE 0
BEGIN
 BLOCK "StringFileInfo"
 BEGIN
  BLOCK "040904B0"
  BEGIN
   VALUE "CompanyName", ${resourceString(publisher)}
   VALUE "FileDescription", ${resourceString(productName)}
   VALUE "FileVersion", ${resourceString(version)}
   VALUE "InternalName", ${resourceString(mainBinary)}
   VALUE "OriginalFilename", ${resourceString(mainBinary + ".exe")}
   VALUE "ProductName", ${resourceString(productName)}
   VALUE "ProductVersion", ${resourceString(version)}
  END
 END
 BLOCK "VarFileInfo"
 BEGIN
  VALUE "Translation", 0x0409, 1200
 END
END
`;
}

export function compileWindowsResource({ identity, version, root }, stage) {
  const source = windowsVersionResource(identity, version);
  const icon = readFileSync(join(root, "src-tauri", "icons", "icon.ico"));
  // Cargo sees the new link argument whenever the metadata or icon changes.
  const hash = createHash("sha256").update(source).update(icon).digest("hex").slice(0, 16);
  const work = join(stage, "resources", hash);
  mkdirSync(work, { recursive: true });
  writeFileSync(join(work, "lunport.rc"), source);
  writeFileSync(join(work, "lunport.ico"), icon);
  execFileSync("llvm-rc.exe", ["/FO", "lunport.res", "lunport.rc"], { cwd: work, stdio: "inherit" });
  return join(work, "lunport.res");
}

export function buildWindowsPackage({ assets, config, identity, output, root, version }, { executable, helper, family }) {
  const work = join(output, "windows", family);
  mkdirSync(work, { recursive: true });
  const files = family === "nsis"
    ? ["nsis.nsi", "hooks.nsh", "legacy.nsh", "nsis-utils.nsh", "nsis-english.nsh"]
    : ["main.wxs", "legacy.wxi"];
  for (const file of files) copyFileSync(join(root, "src-tauri", "installers", file), join(work, file));
  const main = identity.mainBinary + ".exe";
  const console = identity.consoleHelper + ".exe";
  copyFileSync(executable, join(work, main));
  copyFileSync(helper, join(work, console));
  const icon = "icon.ico";
  copyFileSync(join(root, "src-tauri/icons/icon.ico"), join(work, icon));

  const run = (program, args) => execFileSync(program, args, { cwd: work, stdio: "inherit" });
  const target = assets.find(asset => asset.family === family).name;
  const [major, minor, patch, beta] = versionParts(version);
  if (family === "nsis") {
    const defines = {
      BUNDLEID: identity.appId, PRODUCTNAME: identity.productName, MANUFACTURER: identity.publisher,
      VERSION: version, VERSIONWITHBUILD: [major, minor, patch, beta ?? 0].join("."),
      MAINBINARYNAME: identity.mainBinary, MAINBINARYSRCPATH: main,
      CONSOLEHELPERNAME: identity.consoleHelper, CONSOLEHELPERPATH: console,
      INSTALLERICON: icon, OUTFILE: target, COPYRIGHT: identity.publisher, ESTIMATEDSIZE: "0",
    };
    run("makensis.exe", ["/V3", ...Object.entries(defines).map(([key, value]) => `/D${key}=${value}`), "nsis.nsi"]);
  } else {
    const defines = {
      LunportBundleId: identity.appId, LunportName: identity.productName, LunportPublisher: identity.publisher,
      LunportUpgradeCode: config.bundle.windows.wix.upgradeCode,
      LunportVersion: [major, minor, patch, ...(beta === null ? [] : [beta])].join("."),
      MainExecutable: main, ConsoleHelperPath: console, LunportIcon: icon,
      LunportComponentGuid: windowsComponentGuid(identity.appId),
    };
    run("candle.exe", ["-nologo", "-arch", "x64", ...Object.entries(defines).map(([key, value]) => `-d${key}=${value}`), "main.wxs"]);
    run("light.exe", ["-nologo", "-ext", "WixUIExtension", "-cultures:en-us", "-out", target, "main.wixobj"]);
  }
  copyFileSync(join(work, target), join(output, target));
}
