import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import test from "node:test";
import { cargoLockVersion, selectChecks, validateVersions, withoutVersion } from "./ci-changes.mjs";
import { cratePackageName } from "./identity.mjs";
import { setCargoPackageVersion } from "./set-app-version.mjs";

const unchanged = { frontend: false, gpui: false, native: false, profiles: false, packages: false, credentials: false, windows: false, group_compat: false };
// The application crate's package name, which ci-changes.mjs finds in Cargo.lock.
const PACKAGE = cratePackageName(readFileSync("src-tauri/Cargo.toml", "utf8"));
const noRead = () => { throw new Error("not a version-only change"); };

test("UI changes do not run three native suites; Rust changes do not rebuild UI", () => {
  assert.deepEqual(selectChecks(["src/components/HostCard.tsx"], noRead), { ...unchanged, frontend: true });
  assert.deepEqual(selectChecks(["src-tauri/src/ssh/engine.rs"], noRead), { ...unchanged, native: true });
  assert.deepEqual(selectChecks(["src/bindings/Host.ts", "src-tauri/src/model.rs"], noRead), { ...unchanged, frontend: true, native: true });
});

test("native desktop changes build the GPUI targets", () => {
  for (const path of ["native-terminal/src/desktop/main.rs", "native-terminal/Cargo.lock", "scripts/dev-native-desktop.mjs",
    "native-terminal/assets/icons/server.svg", "scripts/native-icons.mjs",
    "native-terminal/vendor/gpui-component/src/input/popovers/completion_menu.rs"]) {
    assert.deepEqual(selectChecks([path], noRead), { ...unchanged, gpui: true });
  }
  for (const path of ["src-tauri/src/native_workspace.rs", "src-tauri/src/desktop_core.rs",
    "src-tauri/src/desktop_core/sql.rs", "src-tauri/src/session/database_console.rs",
    "src-tauri/src/mcp.rs", "src-tauri/src/mcp/records.rs", "src-tauri/src/mcp_setup.rs"]) {
    assert.deepEqual(selectChecks([path], noRead), { ...unchanged, gpui: true, native: true });
  }
});

test("version-only release edits skip compilation, dependency and config edits do not", () => {
  const files = ["package.json", "src-tauri/tauri.conf.json", "src-tauri/Cargo.toml", "src-tauri/Cargo.lock"];
  const read = (revision, path) => {
    const text = readFileSync(path, "utf8");
    if (revision === "head") return text;
    if (path.endsWith("Cargo.toml")) return setCargoPackageVersion(text, "0.0.0");
    if (path.endsWith("Cargo.lock")) return cargoLockVersion(text, "0.0.0");
    return JSON.stringify({ ...JSON.parse(text), version: "0.0.0" });
  };
  assert.deepEqual(selectChecks(files, read), unchanged);
  assert.equal(selectChecks(["package.json"], (revision) => JSON.stringify({ version: "1.5.0", dependencies: { react: revision === "head" ? "20" : "19" } })).frontend, true);
  assert.deepEqual(selectChecks(["src-tauri/tauri.conf.json"], revision => JSON.stringify({ version: "1.5.0", bundle: { active: revision === "head" } })), { ...unchanged, native: true, profiles: true, packages: true, credentials: true });
  assert.notEqual(withoutVersion("src-tauri/Cargo.toml", '[package]\nversion = "1"\n[dependencies]\nx = "1"'), withoutVersion("src-tauri/Cargo.toml", '[package]\nversion = "2"\n[dependencies]\nx = "2"'));
  const lock = version => `[[package]]\nname = "${PACKAGE}"\nversion = "${version}"\n[[package]]\nname = "other"\nversion = "${version}"`;
  assert.notEqual(withoutVersion("src-tauri/Cargo.lock", lock("1")), withoutVersion("src-tauri/Cargo.lock", lock("2")));
});

test("Cargo dependency updates keep native checks without repeating release-profile builds", () => {
  const base = `[package]\nname = "${PACKAGE}"\nversion = "2.0.0"\n[features]\ndefault = ["central-sync"]\n[dependencies]\nrussh = "1"\n[build-dependencies]\ncc = "1"\n[target.'cfg(windows)'.dependencies]\nwindows-sys = "1"\n`;
  const head = base.replace('russh = "1"', 'russh = "2"').replace('cc = "1"', 'cc = "2"').replace('windows-sys = "1"', 'windows-sys = "2"');
  const lock = `[[package]]\nname = "${PACKAGE}"\nversion = "2.0.0"\n[[package]]\nname = "russh"\nversion = "1"`;
  const read = (revision, path) => path.endsWith("Cargo.toml") ? revision === "base" ? base : head : revision === "base" ? lock : lock.replace('version = "1"', 'version = "2"');
  assert.deepEqual(selectChecks(["src-tauri/Cargo.toml", "src-tauri/Cargo.lock"], read), { ...unchanged, gpui: true, native: true, credentials: true });
  assert.deepEqual(selectChecks(["src-tauri/Cargo.lock"], read), { ...unchanged, gpui: true, native: true, credentials: true });
  assert.equal(selectChecks(["src-tauri/Cargo.toml"], (revision) => revision === "base" ? base : head.replace('default = ["central-sync"]', 'default = []')).profiles, true);
  assert.equal(selectChecks(["src-tauri/Cargo.toml"], noRead).profiles, true);
});

test("Tauri command registration changes do not repeat release-profile builds", () => {
  const base = 'pub use sync::central::controller::enabled as central_sync_available;\n.invoke_handler(tauri::generate_handler![\n    command_a,\n])\n';
  const head = base.replace('    command_a,', '    command_a,\n    command_b,');
  const read = revision => revision === "base" ? base : head;
  assert.deepEqual(selectChecks(["src-tauri/src/lib.rs"], read), { ...unchanged, native: true });
  assert.equal(selectChecks(["src-tauri/src/lib.rs"], revision => revision === "base" ? base : head.replace("central_sync_available", "central_sync_unavailable")).profiles, true);
  assert.equal(selectChecks(["src-tauri/src/lib.rs"], noRead).profiles, true);
});

test("missing version files run checks, docs skip builds, manual runs force all routes", () => {
  assert.deepEqual(selectChecks(["src-tauri/tauri.conf.json"], noRead), { ...unchanged, native: true, profiles: true, packages: true, credentials: true });
  assert.deepEqual(selectChecks(["README.md", "src-tauri/signing/README.md"], noRead), unchanged);
  assert.deepEqual(selectChecks([], noRead, true), { frontend: true, gpui: true, native: true, profiles: true, packages: true, credentials: true, windows: true, group_compat: true });
  assert.deepEqual(selectChecks(["scripts/ci-changes.mjs"], noRead), { ...unchanged, frontend: true, gpui: true, native: true, profiles: true, credentials: true, group_compat: true });
  assert.equal(selectChecks(["scripts/validate-windows-startup.ps1"], noRead).native, true);
  assert.equal(selectChecks(["src-tauri/Cargo.lock"], noRead).credentials, true);
  assert.equal(selectChecks(["scripts/build-macos-release.sh"], noRead).credentials, true);
});

test("the archived group-order compatibility build runs only for its inputs", () => {
  assert.equal(selectChecks(["src-tauri/src/ssh/russh_engine.rs"], noRead).group_compat, false);
  for (const path of [
    "scripts/compat/group-order-v1.2.rs",
    "scripts/validate-group-order-compat.sh",
    "src-tauri/src/sync/record_groups.rs",
    "src-tauri/src/sync/record_groups/mod.rs",
    "src-tauri/src/sync/record_merge.rs",
  ]) {
    assert.equal(selectChecks([path], noRead).group_compat, true, path);
  }
});

// The Linux upgrade check, the Windows suite and the macOS credential scripts read scripts/identity.mjs; the Linux and macOS checks and
// the Rust tests read scripts/legacy-identity.json.
test("identity data and the console helper step run the checks that read them", () => {
  assert.deepEqual(selectChecks(["scripts/identity.mjs"], noRead), { ...unchanged, packages: true, credentials: true, windows: true });
  assert.deepEqual(selectChecks(["scripts/windows-console-helper.mjs"], noRead), { ...unchanged, windows: true });
  assert.deepEqual(selectChecks(["scripts/windows-console-helper.test-node.mjs", "scripts/identity.test-node.mjs"], noRead), unchanged);
  assert.deepEqual(selectChecks(["scripts/legacy-identity.json"], noRead), { ...unchanged, native: true, packages: true, credentials: true });
  assert.deepEqual(selectChecks(["scripts/validate-linux-rebrand.py"], noRead), { ...unchanged, packages: true });
  // Look-alikes of the identity data are none of it.
  for (const path of ["scripts/identity.mjs.orig", "scripts/legacy-identity.test-node.mjs", "scripts/identity-guard.mjs"]) {
    assert.equal(selectChecks([path], noRead).credentials, false, path);
  }
});

// The macOS credential checks read the frozen helpers and their sources, the values the app pins them to (identity.rs and
// legacy_identity.rs), the app identifier the production-signed test clients are signed with (tauri.conf.json) and their own scripts.
test("the frozen helpers, their pins and the app identifier run the macOS credential checks", () => {
  for (const path of [
    "src-tauri/signing/credential-helper-v2.c",
    "src-tauri/signing/credential-helper-v2.json",
    "src-tauri/signing/legacy/credential-helper-v1.bin",
    "src-tauri/signing/legacy/credential-bridge.c",
    "src-tauri/signing/macos-project.pem",
    "src-tauri/src/identity.rs",
    "src-tauri/src/legacy_identity.rs",
    "src-tauri/src/macos_credential_helper.rs",
    "scripts/validate-macos-bridge.sh",
    "scripts/macos-bridge-client.c",
    "scripts/macos-helper-client.c",
    "scripts/validate-macos-frozen-helper.sh",
    ".github/workflows/macos-keychain-check.yml",
  ]) {
    assert.equal(selectChecks([path], noRead).credentials, true, path);
  }
  assert.deepEqual(selectChecks(["src-tauri/src/identity.rs"], noRead), { ...unchanged, native: true, profiles: true, credentials: true });
  // Look-alikes and other Rust code stay with the native suites.
  for (const path of ["src-tauri/src/identity_migration/mod.rs", "src-tauri/src/identity_migration/credentials_macos.rs", "src-tauri/src/identity.rs.orig", "src-tauri/tauri.dev.conf.json"]) {
    assert.equal(selectChecks([path], noRead).credentials, false, path);
  }
});

test("release profile boundaries run only when their build inputs or assertions change", () => {
  for (const path of [
    "src-tauri/src/app_profile.rs",
    "src-tauri/src/identity.rs",
    "src-tauri/src/legacy_identity.rs",
    "src-tauri/src/write_policy.rs",
    "src-tauri/src/lib.rs",
    "src-tauri/src/sync/central/controller.rs",
    "src-tauri/tests/app_profile_build.rs",
    "src-tauri/Cargo.toml",
    "src-tauri/build.rs",
    "src-tauri/tauri.conf.json",
    "src-tauri/tauri.dev.conf.json",
    "vendor/tauri-runtime-wry/src/lib.rs",
  ]) {
    assert.equal(selectChecks([path], noRead).profiles, true, path);
  }
  for (const path of ["src-tauri/src/mcp/transfers.rs", "src-tauri/src/ssh/russh_engine.rs", "src-tauri/src/identity_migration/mod.rs"]) {
    assert.equal(selectChecks([path], noRead).profiles, false, path);
  }
  assert.equal(selectChecks(["vendor/tauri-runtime-wry/src/lib.rs"], noRead).native, true);
});

// A job whose condition reads a selection output that does not exist reads an empty string and is skipped, and a skipped required job
// reports as passing: a typo in an output's name, in the step output it passes on or in a condition would silently drop a check.
test("workflows pass each selection on under its own name, and their conditions read only those outputs", () => {
  const selections = Object.keys(selectChecks([], noRead, true));
  const workflows = readdirSync(".github/workflows").filter(name => name.endsWith(".yml"));
  const selecting = workflows.filter(name => readFileSync(`.github/workflows/${name}`, "utf8").includes("run: node scripts/ci-changes.mjs"));
  assert.deepEqual(selecting.sort(), ["macos-keychain-check.yml", "rebrand-package-check.yml", "test-engine.yml", "test-windows.yml"]);
  for (const name of workflows) {
    const text = readFileSync(`.github/workflows/${name}`, "utf8");
    const outputs = [...text.matchAll(/^ {6}([\w-]+): \$\{\{ steps\.select\.outputs\.([\w-]+) \}\}$/gm)].map(([, output, step]) => {
      assert.equal(output, step, `${name} passes the selection ${step} on as ${output}`);
      assert.ok(selections.includes(step), `${name} passes on ${step}, which scripts/ci-changes.mjs does not select`);
      return output;
    });
    assert.equal(outputs.length > 0, selecting.includes(name), `${name}: selection outputs without the selection step, or the reverse`);
    for (const [, output, comparison] of text.matchAll(/needs\.changes\.outputs\.([\w-]+)( == 'true')?/g)) {
      assert.ok(outputs.includes(output), `${name} reads needs.changes.outputs.${output}, which its selection job does not declare`);
      // Outputs are strings: a comparison with true, or none, never matches.
      assert.ok(comparison, `${name} reads needs.changes.outputs.${output} without comparing it with 'true'`);
    }
  }
  // The required Windows job runs for native changes and for the scripts its console helper step shares with the Windows builds.
  const windows = readFileSync(".github/workflows/test-windows.yml", "utf8");
  assert.deepEqual([...windows.matchAll(/^ {6}([\w-]+): \$\{\{ steps\.select\.outputs\.[\w-]+ \}\}$/gm)].map(match => match[1]), ["native", "windows"]);
  const slots = windows.split(/^(?= {2}[\w-]+:$)/m).find(job => /^ {2}slots:\r?$/m.test(job));
  assert.ok(slots, "test-windows.yml has no slots job");
  assert.match(slots, /^ {4}name: Rust, SSH and native smoke \(Windows\)$/m);
  assert.deepEqual(
    [...slots.matchAll(/^ {4}if: (.*)$/gm)].map(match => match[1]),
    ["needs.changes.outputs.native == 'true' || needs.changes.outputs.windows == 'true'"],
  );
  assert.equal(selectChecks(["scripts/windows-console-helper.mjs"], noRead).windows, true);
});

// A pull request restores a Rust cache saved by its own branch or by main. rust-cache.yml saves one on main for the three test jobs,
// which only works while all four name the same cache and compile the same build on the same runners.
test("the cache workflow on main saves what the Rust test jobs restore", () => {
  const read = name => readFileSync(`.github/workflows/${name}`, "utf8");
  const job = (name, id) => {
    const found = read(name).split(/^(?= {2}[\w-]+:\r?$)/m).find(part => new RegExp(`^ {2}${id}:\\r?$`, "m").test(part));
    assert.ok(found, `${name} has no ${id} job`);
    return found;
  };
  const cache = text => [...text.matchAll(/^ {6}- uses: Swatinem\/rust-cache@v2\r?\n(?: {8}id: \w+\r?\n)? {8}with:\r?\n((?: {10}.*\r?\n)+)/gm)].map(match => match[1].split(/\r?\n/).filter(Boolean).map(line => line.trim()));
  const seed = job("rust-cache.yml", "seed");
  assert.deepEqual(cache(seed), [['workspaces: "./src-tauri -> target"', "shared-key: rust-tests"]]);
  assert.match(seed, /^ {8}run: cargo test --locked --profile ci --lib --no-run\r?$/m);
  const runners = /^ {8}os: \[(.*)\]\r?$/m.exec(seed)?.[1].split(", ");
  for (const [name, id] of [["test-engine.yml", "macos"], ["test-engine.yml", "linux"], ["test-windows.yml", "slots"]]) {
    const tests = job(name, id);
    const [settings] = cache(tests);
    assert.deepEqual(settings.filter(line => line !== "cache-on-failure: true"), cache(seed)[0], `${name} ${id}`);
    assert.match(tests, /cargo(?: |", ")test(?: |", ")--locked(?: |", ")--profile(?: |", ")ci(?: |", ")--lib\b/, `${name} ${id}`);
    assert.ok(runners?.includes(/^ {4}runs-on: (.*?)\r?$/m.exec(tests)?.[1]), `${name} ${id} runs on a system rust-cache.yml does not fill a cache for`);
  }
  // Other builds keep caches of their own: a release build saved under the shared key would replace the test build.
  for (const name of readdirSync(".github/workflows").filter(name => name.endsWith(".yml"))) {
    assert.equal(read(name).split("shared-key: rust-tests").length - 1, { "rust-cache.yml": 1, "test-engine.yml": 2, "test-windows.yml": 1 }[name] ?? 0, name);
  }
});

test("a stale lock or release manifest fails the cheap version gate", () => {
  const read = path => readFileSync(path, "utf8");
  assert.equal(validateVersions(read), JSON.parse(read("package.json")).version);
  assert.throws(() => validateVersions(path => path === "src-tauri/Cargo.lock" ? read(path).replace(new RegExp(`(name = "${PACKAGE}"\\nversion = ")[^"]+`), "$10.0.0") : read(path)));
  assert.throws(() => validateVersions(path => path === ".release-please-manifest.json" ? '{".":"0.0.0"}' : read(path)));
});

test("native development and window checks select the GPUI workspace", () => {
  for (const path of ["scripts/dev-native-desktop.mjs", "scripts/validate-native-window.sh", "scripts/validate-native-wayland.sh"]) {
    assert.deepEqual(selectChecks([path], noRead), { ...unchanged, gpui: true }, path);
  }
});

test("terminal patches, workspace configuration and browser regressions run frontend checks", () => {
  for (const path of ["tests/browser/fixtures/ubuntu-vim-startup.json", "src/lib/color-presets.json", "src/lib/theme-notices.txt", "src/brand/product.json"]) {
    assert.deepEqual(selectChecks([path], noRead), { ...unchanged, frontend: true, gpui: true }, path);
  }
  for (const path of ["patches/@wterm__dom@0.6.0.patch", "pnpm-workspace.yaml", "tests/browser/terminal-qa.mjs", "tests/browser/terminal-harness.ts", "tests/browser/terminal.html"]) {
    assert.deepEqual(selectChecks([path], noRead), { ...unchanged, frontend: true }, path);
  }
});
