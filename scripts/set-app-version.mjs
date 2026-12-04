#!/usr/bin/env node
// Stamp the application manifests and both Cargo lockfiles in the beta CI workspace.
//
//   node scripts/set-app-version.mjs 0.16.1-1
import assert from "node:assert/strict";
import { readFileSync, realpathSync, writeFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

import { BETA_VERSION_RE, workflowCommandMessage } from "./beta-channel.mjs";
import { cratePackageName } from "./identity.mjs";

// The application crate's package name: the root package of its Cargo.lock.
const APPLICATION_PACKAGE = cratePackageName(readFileSync(new URL("../src-tauri/Cargo.toml", import.meta.url), "utf8"));
const escaped = text => text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

export function cargoLockVersion(text, replacement) {
  const match = new RegExp(`\\[\\[package\\]\\]\\r?\\nname = "${escaped(APPLICATION_PACKAGE)}"\\r?\\nversion = "([^"]+)"`).exec(text);
  assert.ok(match, "Cargo.lock must contain the application package");
  return replacement === undefined ? match[1] : text.replace(match[0], match[0].replace(`version = "${match[1]}"`, `version = "${replacement}"`));
}


/** Replace the `version` key of the `[package]` table only; dependency tables keep theirs. */
export function setCargoPackageVersion(toml, version) {
  let table = "";
  let found = false;
  let replaced = false;
  const lines = toml.split("\n").map((line) => {
    const header = /^\s*\[([^\]]+)\]\s*$/.exec(line);
    if (header) {
      table = header[1].trim();
      return line;
    }
    if (!found && table === "package" && /^\s*version\s*=/.test(line)) {
      found = true;
      const quoted = /=\s*"[^"]*"/;
      if (quoted.test(line)) {
        replaced = true;
        // A replacer function, so `$&`, `$1` and friends in the version are written literally.
        return line.replace(quoted, () => `= "${version}"`);
      }
    }
    return line;
  });
  if (!found) throw new Error("Cargo.toml has no [package] version");
  if (!replaced) throw new Error("Cargo.toml's [package] version is not a double-quoted string");
  return lines.join("\n");
}

/** Replace the top-level `version` of a JSON document. */
export function setJsonVersion(text, version) {
  const data = JSON.parse(text);
  if (typeof data.version !== "string") throw new Error("the JSON document has no top-level version");
  data.version = version;
  return `${JSON.stringify(data, null, 2)}\n`;
}

function main(version) {
  if (!version) throw new Error("usage: set-app-version.mjs <version>");
  if (!BETA_VERSION_RE.test(version)) throw new Error(`invalid version "${version}" (expected X.Y.Z-N)`);
  for (const file of ["package.json", "src-tauri/tauri.conf.json"]) {
    writeFileSync(file, setJsonVersion(readFileSync(file, "utf8"), version));
  }
  const cargo = "src-tauri/Cargo.toml";
  writeFileSync(cargo, setCargoPackageVersion(readFileSync(cargo, "utf8"), version));
  for (const file of ["src-tauri/Cargo.lock", "native-terminal/Cargo.lock"]) {
    writeFileSync(file, cargoLockVersion(readFileSync(file, "utf8"), version));
  }
  console.log(`app version set to ${version}`);
}

if (process.argv[1] && import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href) {
  try {
    main(process.argv[2]);
  } catch (error) {
    console.error(`::error::${workflowCommandMessage(error.message)}`);
    process.exit(1);
  }
}
