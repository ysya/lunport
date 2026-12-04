import { copyFileSync, mkdirSync } from "node:fs";
import { join, resolve } from "node:path";

export function stageWindowsWixInclude(root, profileDirectory) {
  // Tauri generates wix/<arch>/main.wxs under the binary's profile directory.
  // The shared WiX template looks four levels up from there for the include.
  const directory = resolve(profileDirectory, "..", "..", "installers");
  mkdirSync(directory, { recursive: true });
  copyFileSync(join(root, "src-tauri", "installers", "legacy.wxi"), join(directory, "legacy.wxi"));
}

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
