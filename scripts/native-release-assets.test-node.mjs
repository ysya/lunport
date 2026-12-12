import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { createManifest, releaseAssets, checkStableVersion } from "./native-release-assets.mjs";

const tag = "v2.3.1";
const version = tag.slice(1);
const aliases = {
  "darwin-aarch64": "mac-app", "darwin-aarch64-app": "mac-app",
  "darwin-x86_64": "mac-app", "darwin-x86_64-app": "mac-app",
  "darwin-universal": "mac-app", "darwin-universal-app": "mac-app",
  "linux-x86_64": "appimage-x86_64", "linux-x86_64-appimage": "appimage-x86_64",
  "linux-x86_64-deb": "deb-x86_64", "linux-x86_64-rpm": "rpm-x86_64",
  "linux-aarch64": "appimage-aarch64", "linux-aarch64-appimage": "appimage-aarch64",
  "linux-aarch64-deb": "deb-aarch64", "linux-aarch64-rpm": "rpm-aarch64",
  "windows-x86_64": "msi", "windows-x86_64-msi": "msi", "windows-x86_64-nsis": "nsis",
};

test("the updater aliases point at nine signed assets using public release URLs", () => {
  const repo = "example/lunport";
  const assets = releaseAssets(version);
  const signatures = Object.fromEntries(assets.filter(asset => asset.family !== "dmg").map(asset => [asset.key, "sig-" + asset.key]));
  const release = {
    tag_name: tag, name: "Example release", body: "Test fixture", created_at: "2026-01-01T00:00:00Z",
    assets: assets.map(asset => ({
      name: asset.name, size: 1, browser_download_url: `https://github.com/${repo}/releases/download/${tag}/${asset.name}`,
    })),
  };
  const manifest = createManifest(repo, release, signatures);
  assert.equal(manifest.version, version);
  assert.deepEqual(Object.keys(manifest.platforms).sort(), Object.keys(aliases).sort());
  assert.equal(new Set(Object.values(manifest.platforms).map(entry => entry.url)).size, 9);
  for (const [alias, key] of Object.entries(aliases)) {
    assert.match(manifest.platforms[alias].url, /^https:\/\/github\.com\/example\/lunport\/releases\/download\/v2\.3\.1\//);
    assert.equal(manifest.platforms[alias].signature, signatures[key]);
  }
  const draftAssets = release.assets.map(asset => ({
    ...asset, browser_download_url: asset.browser_download_url.replace(tag, "untagged-draft"),
  }));
  assert.deepEqual(createManifest(repo, { ...release, draft: true, assets: draftAssets }, signatures), manifest);
  assert.throws(() => createManifest(repo, { ...release, assets: draftAssets }, signatures), /download URL/i);
  assert.throws(() => createManifest(repo, { ...release, assets: release.assets.slice(1) }, signatures), /asset/i);
  assert.throws(() => createManifest(repo, release, { ...signatures, msi: undefined }), /signature/i);
});

// The desktop updater installs a file only when its name carries the version it was offered as
// (`named_version` in src-tauri/src/desktop_core/updates/feed.rs) and its signature names that
// file. A name that stops carrying the version there would stop every installed copy updating.
test("every asset name carries its version where the updater reads it", () => {
  for (const offered of ["2.6.0", "2.6.0-3"]) {
    for (const { family, name } of releaseAssets(offered)) {
      const carried = family === "rpm"
        ? name.slice(name.indexOf("-") + 1, name.lastIndexOf("-"))
        : name.split("_")[1];
      assert.equal(carried, offered, name);
    }
  }
});

test("the stable package version must have a core above the offered beta", () => {
  for (const release of ["v2.2.1", "v2.3.0", "v2.3.1-1"]) assert.throws(() => checkStableVersion(release, "2.3.0-2"), /core above/);
  checkStableVersion("v2.3.1", "2.3.0-2");
  // Linux packages rank 2.5.0-7 above 2.5.0, so that stable release would not reach its Beta users.
  assert.throws(() => checkStableVersion("v2.5.0", "2.5.0-7"), /core above/);
  checkStableVersion("v2.5.1", "2.5.0-7");
  checkStableVersion("v2.6.0", "2.5.0-7");
  assert.throws(() => checkStableVersion("v2.6.0"), /X\.Y\.Z/);
});

test("check-stable compares with the version the Beta channel offers now", { skip: process.platform === "win32" }, () => {
  const directory = mkdtempSync(join(tmpdir(), "lunport-check-stable-"));
  try {
    const script = fileURLToPath(new URL("./native-release-assets.mjs", import.meta.url));
    const check = (tag, answer) => {
      writeFileSync(join(directory, "gh"), `#!/bin/sh\n${answer}\n`, { mode: 0o755 });
      return spawnSync(process.execPath, [script, "check-stable", tag], {
        encoding: "utf8", env: { ...process.env, PATH: directory + delimiter + process.env.PATH },
      });
    };
    const offers = `case "$*" in *updater-beta*latest.json*) echo '{"version":"2.5.0-7"}' ;; *) exit 1 ;; esac`;
    const refused = check("v2.5.0", offers);
    assert.notEqual(refused.status, 0);
    assert.match(refused.stderr, /core above the published Beta release/);
    assert.equal(check("v2.6.0", offers).status, 0);
    assert.notEqual(check("v2.6.0", "exit 1").status, 0, "an unreadable channel is not a pass");
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});
