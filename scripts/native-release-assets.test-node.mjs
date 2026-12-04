import assert from "node:assert/strict";
import { test } from "node:test";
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

test("the stable package version must have a core above the existing beta", () => {
  for (const release of ["v2.2.1", "v2.3.0", "v2.3.1-1"]) assert.throws(() => checkStableVersion(release));
  checkStableVersion("v2.3.1");
  checkStableVersion("v2.4.0");
  assert.throws(() => checkStableVersion("v2.4.0", "2.4.0-1"));
  checkStableVersion("v2.4.1", "2.4.0-1");
});
