import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, realpathSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

// Both legacy and native updaters expect this entire Minisign public-key file in base64.
const PUBLIC_KEY = "dW50cnVzdGVkIGNvbW1lbnQ6IG1pbmlzaWduIHB1YmxpYyBrZXk6IDdEMkUwQUEzMzNDNTA3QzMKUldUREI4VXpvd291ZlJQU1FKcmt1MlpiZW9nQ1N3NjIyNUJwSlV2RjV0dWJ2UUtQdmV5UUEvdGIK";
const RELEASE_VERSION = /^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-(0|[1-9][0-9]*))?$/;
const MAC_ALIASES = ["aarch64", "x86_64", "universal"].flatMap(arch => [`darwin-${arch}`, `darwin-${arch}-app`]);

export function versionParts(version) {
  const parts = RELEASE_VERSION.exec(version)?.slice(1).map(part => part === undefined ? null : Number(part));
  if (!parts || parts.some((part, i) => part !== null && part > (i < 2 ? 255 : 65535))) {
    throw new Error("Expected X.Y.Z or X.Y.Z-N within the Windows installer version limits");
  }
  return parts;
}

function compareCore(left, right) {
  return left.slice(0, 3).map((part, index) => part - right[index]).find(value => value !== 0) ?? 0;
}

/** `offeredBeta` is what the Beta channel offers now. Linux packages rank X.Y.Z-N above X.Y.Z, so only a higher core reaches Beta users. */
export function checkStableVersion(tag, offeredBeta) {
  if (!tag.startsWith("v")) throw new Error("A stable release tag must start with v");
  const parts = versionParts(tag.slice(1));
  if (parts[3] !== null || compareCore(parts, versionParts(offeredBeta)) <= 0) {
    throw new Error("The Stable package version must have a core above the published Beta release");
  }
}

export function releaseAssets(version, product = "Lunport") {
  versionParts(version);
  const asset = (family, name, aliases = [], key = family) => ({ family, name, aliases, key });
  return [
    asset("mac-app", `${product}_${version}_universal.app.tar.gz`, MAC_ALIASES),
    asset("dmg", `${product}_${version}_universal.dmg`),
    ...[["x86_64", "amd64", "amd64"], ["aarch64", "aarch64", "arm64"]].flatMap(([arch, image, deb]) => {
      const alias = `linux-${arch}`;
      return [
        asset("appimage", `${product}_${version}_${image}.AppImage`, [alias, `${alias}-appimage`], `appimage-${arch}`),
        asset("deb", `${product}_${version}_${deb}.deb`, [`${alias}-deb`], `deb-${arch}`),
        asset("rpm", `${product}-${version}-1.${arch}.rpm`, [`${alias}-rpm`], `rpm-${arch}`),
      ];
    }),
    asset("msi", `${product}_${version}_x64_en-US.msi`, ["windows-x86_64", "windows-x86_64-msi"]),
    asset("nsis", `${product}_${version}_x64-setup.exe`, ["windows-x86_64-nsis"]),
  ];
}

export function createManifest(repository, release, signatures) {
  const tag = release.tag_name;
  if (!tag?.startsWith("v")) throw new Error("Expected a versioned release tag");
  const version = tag.slice(1);
  const base = `https://github.com/${repository}/releases/download/${tag}/`;
  const platforms = {};
  for (const { key, name, aliases } of releaseAssets(version)) {
    const assets = release.assets.filter(asset => asset.name === name);
    const url = base + name;
    if (assets.length !== 1 || assets[0].size <= 0 || (!release.draft && assets[0].browser_download_url !== url)) {
      throw new Error(`Release metadata is missing the published download URL for asset ${name}`);
    }
    if (aliases.length === 0) continue;
    const signature = signatures[key];
    if (typeof signature !== "string" || signature.length === 0) throw new Error(`Missing verified signature for ${name}`);
    for (const alias of aliases) platforms[alias] = { signature, url };
  }
  return { version, notes: release.body ?? "", pub_date: release.created_at, platforms };
}

function command(program, args, { input, suppressOutput = false } = {}) {
  // Especially for signing, no diagnostics from the tool may expose its inputs.
  return execFileSync(program, args, { encoding: "utf8", input, stdio: ["pipe", "pipe", suppressOutput ? "ignore" : "inherit"] });
}

const gh = args => command("gh", args);

const offeredBeta = () => JSON.parse(gh(["release", "download", "updater-beta", "--pattern", "latest.json", "--output", "-"])).version;

function metadata(tag) {
  const list = gh(["api", "--paginate", `repos/{owner}/{repo}/releases?per_page=100`, "--jq",
    `.[] | select(.tag_name == "${tag}")`]);
  if (!list.trim()) throw new Error(`No release record for ${tag}`);
  return JSON.parse(list);
}

function decode(text) {
  const value = text.trim();
  const decoded = Buffer.from(value, "base64");
  if (!value || decoded.toString("base64") !== value) throw new Error("The Minisign file is not canonically base64-encoded");
  return decoded;
}

function verify(directory, work, assets) {
  const publicKey = join(work, "minisign.pub");
  const signatureFile = join(work, "verify.minisig");
  writeFileSync(publicKey, decode(PUBLIC_KEY));
  const signatures = {};
  for (const asset of assets.filter(asset => asset.aliases.length > 0)) {
    const payload = join(directory, asset.name);
    const signature = readFileSync(payload + ".sig", "utf8").trim();
    writeFileSync(signatureFile, decode(signature));
    command("minisign", ["-V", "-q", "-p", publicKey, "-x", signatureFile, "-m", payload]);
    signatures[asset.key] = signature;
  }
  return signatures;
}

function sign(directory, work, assets) {
  const privateKey = join(work, "minisign.key");
  const signatureFile = join(work, "sign.minisig");
  const signingKey = process.env.UPDATER_SIGNING_KEY;
  if (!signingKey) throw new Error("Updater signing key is required");
  delete process.env.UPDATER_SIGNING_KEY;
  writeFileSync(privateKey, decode(signingKey), { mode: 0o600 });
  try {
    for (const asset of assets.filter(asset => asset.aliases.length > 0)) {
      const payload = join(directory, asset.name);
      command("minisign", ["-S", "-s", privateKey, "-x", signatureFile, "-m", payload, "-t", `file:${asset.name}`],
        { input: "\n", suppressOutput: true });
      writeFileSync(payload + ".sig", readFileSync(signatureFile).toString("base64"));
    }
  } finally {
    rmSync(privateKey, { force: true });
  }
}

const sha256 = file => command("sha256sum", [file]).split(" ")[0];

function downloadAssets(tag, directory, work, release, assets) {
  const expected = assets.flatMap(asset => [asset.name, ...(asset.aliases.length ? [asset.name + ".sig"] : [])]);
  for (const name of expected) {
    const uploaded = release.assets.find(asset => asset.name === name);
    const file = join(directory, name);
    if (!uploaded || uploaded.size !== statSync(file).size || uploaded.digest !== "sha256:" + sha256(file)) {
      throw new Error(`Uploaded asset differs from the candidate: ${name}`);
    }
  }
  gh(["release", "download", tag, "--dir", work, ...expected.flatMap(name => ["--pattern", name])]);
  for (const name of expected) {
    if (sha256(join(work, name)) !== sha256(join(directory, name))) throw new Error(`Draft download differs from the candidate: ${name}`);
  }
  return verify(work, work, assets);
}

function assertTag(tag, revision) {
  const base = `refs/tags/${tag}`;
  const listing = command("git", ["ls-remote", "origin", base, base + "^{}"]).trim();
  const [line] = listing.split("\n").reverse();
  if (line?.split("\t")[0] !== revision) throw new Error("The release tag does not point at the built revision");
}

function checkDraft(tag, revision, channel) {
  if (!/^[a-f0-9]{40}$/.test(revision)) throw new Error("The exact candidate commit is required");
  const parts = versionParts(tag.slice(1));
  if (channel === "stable") {
    checkStableVersion(tag, offeredBeta());
    const latest = gh(["release", "view", "--json", "tagName", "--jq", ".tagName"]).trim();
    const previous = versionParts(latest.slice(1));
    if (compareCore(parts, previous) <= 0) throw new Error("The draft Stable release is older than or equal to the published Stable release");
  }
  else if (channel !== "beta" || parts[3] === null) throw new Error("Expected a numeric beta release");
  const release = metadata(tag);
  if (!release.draft) throw new Error("Only draft releases accept replacement artifacts");
  if (release.prerelease !== (channel === "beta")) throw new Error("Draft channel does not match the requested channel");
  assertTag(tag, revision);
  return release;
}

function prepareDraft(repository, tag, revision, channel, directory, work) {
  checkDraft(tag, revision, channel);
  const assets = releaseAssets(tag.slice(1));
  const files = assets.map(asset => join(directory, asset.name));
  for (const file of files) {
    if (!statSync(file).isFile() || !statSync(file).size) throw new Error(`Missing package: ${file}`);
  }
  sign(directory, work, assets);
  verify(directory, work, assets);
  files.push(...assets.filter(asset => asset.aliases.length > 0).map(asset => join(directory, asset.name + ".sig")));
  gh(["release", "upload", tag, ...files, "--clobber"]);

  const uploaded = metadata(tag);
  const signatures = downloadAssets(tag, directory, work, uploaded, assets);
  const manifest = createManifest(repository, uploaded, signatures);
  const path = join(work, "latest.json");
  writeFileSync(path, JSON.stringify(manifest, null, 2) + "\n");
  gh(["release", "upload", tag, path, "--clobber"]);
  const manifestDir = mkdtempSync(join(work, "manifest-"));
  gh(["release", "download", tag, "--pattern", "latest.json", "--dir", manifestDir]);
  if (!readFileSync(join(manifestDir, "latest.json")).equals(readFileSync(path))) throw new Error("Uploaded manifest differs from the verified inventory");
  assertTag(tag, revision);
  console.log(`Draft ${tag} is signed and available for exact-candidate upgrade verification.`);
}

function publishVerifiedDraft(repository, tag, revision, channel, work, expectedManifest) {
  const release = checkDraft(tag, revision, channel);
  const assets = releaseAssets(tag.slice(1));
  const expected = ["latest.json", ...assets.flatMap(asset => [asset.name, ...(asset.aliases.length ? [asset.name + ".sig"] : [])])];
  gh(["release", "download", tag, "--dir", work, ...expected.flatMap(name => ["--pattern", name])]);
  for (const name of expected) {
    const remote = release.assets.find(asset => asset.name === name);
    if (!remote || remote.digest !== "sha256:" + sha256(join(work, name))) throw new Error(`Draft asset digest mismatch: ${name}`);
  }
  const signatures = verify(work, work, assets);
  const manifest = createManifest(repository, release, signatures);
  const uploaded = readFileSync(join(work, "latest.json"), "utf8");
  if (uploaded !== JSON.stringify(manifest, null, 2) + "\n") throw new Error("Draft manifest differs from the verified package inventory");
  assertTag(tag, revision);
  gh(["release", "edit", tag, "--draft=false", channel === "stable" ? "--latest" : "--latest=false"]);
  writeFileSync(expectedManifest, uploaded);
}

function main([operation, ...args]) {
  if (operation === "check-stable") return checkStableVersion(args[0], offeredBeta());
  if (!["prepare-draft", "publish-verified"].includes(operation)) throw new Error("Expected check-stable, prepare-draft or publish-verified");
  const [repository, tag, revision, channel, directory] = args;
  if (!/^v[\d.-]+$/.test(tag) || !/^[\w.-]+\/[\w.-]+$/.test(repository)) throw new Error("Invalid repository or tag");
  const work = mkdtempSync(join(tmpdir(), "lunport-release-"));
  try {
    if (operation === "prepare-draft") prepareDraft(repository, tag, revision, channel, resolve(directory), work);
    else publishVerifiedDraft(repository, tag, revision, channel, work, resolve(directory));
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
}

if (process.argv[1] && existsSync(process.argv[1]) && import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href) {
  main(process.argv.slice(2));
}
