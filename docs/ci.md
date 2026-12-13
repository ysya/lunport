# CI and release checks

Application checks run on pull requests, once per revision. A newer revision cancels
obsolete checks. Merging does not repeat the same test suites; `Release - Stable`
runs Release Please and stages signed installers after the release PR is merged. The sealed draft is published from the verified tag. The
`CI - Rust cache` compiles the Rust test build without running it.

| Workflow | When | Responsibility |
| --- | --- | --- |
| CI - App | Every PR; manual full run | Version consistency, CI policy and identity tests, the identity guard and workflow syntax; frontend tests/build for UI changes; macOS and Linux Rust/SSH tests for native changes |
| CI - Windows | Every PR (Windows suites for native changes and the console helper scripts); manual | Windows Rust/SSH, console, GUI startup and one native tray smoke test |
| CI - macOS credentials | Every PR (suites for credential/signing/build scripts, the identity files the frozen helpers are pinned to, the identity data the scripts read, `tauri.conf.json` or Rust dependencies); manual | Disposable Keychain authorization, frozen helper transport/recovery, signed universal app and updater |
| CI - Rust cache | Push to main that changes Rust dependencies or cargo configuration; Mondays and Thursdays; manual | Compiles the Rust test build on the three desktop runners and saves its dependencies for the PR test jobs |
| CI - Relay | Relay paths; manual | Relay tests, deployed update script and self-host integration |
| Packages - Linux upgrade | Installer, icon, package configuration, upgrade check or identity data changes; manual | DEB/RPM packaging and upgrade from the published 1.14.4 |
| Packages - Windows upgrade (manual) | Explicit dispatch | NSIS/MSI contents and upgrade; supports reuse of verified candidates |
| Release - Stable | Push to main; manual | Release PR/tag, signed installers and update channels |
| Release - Beta (manual) | Explicit version and notes | Beta installers and update channel |
| Recovery - Beta manifest (manual) | Existing release tag | Refresh the Beta manifest after a repaired build |

## Selecting PR checks

`scripts/ci-changes.mjs` compares the PR base and head, including both sides of a
rename. It shares one policy across the app, Windows, Linux package and macOS
credential workflows. Workflow files keep their existing paths and native job IDs
so dispatch scripts and Rust caches continue to work.

- UI changes run frontend tests/build without three native suites.
- Native GPUI workspace changes build the desktop binary with the Development service embedded and run its headless Rust tests on macOS, Windows and Linux. Linux also renders the workspace under X11, checks keyboard input and session identity while docking, and sends the global quick-connect shortcut to restore a backgrounded Connections window. A manual **CI - App** run with `windows_workspace` selected runs the Windows workspace check on its own. The Windows runner sends Ctrl+Alt+K and checks visibility through Win32. A separate Linux smoke run opens the workspace on a nested Weston compositor using its native Wayland connection. Linux also opens the Development executable with an isolated library, verifies single-writer ownership and closes the window through the window manager. Changes to the shared service dependencies, session code, desktop core and the MCP server the native owner runs also select this check.
- Rust changes run native suites without rebuilding the UI. Changes spanning both
  areas run both. Rust dependency changes also run credential checks.
- Release-profile boundary builds run on all three desktop platforms when their
  profile, identity, write policy, central sync capability, library entry point,
  build configuration or test changes. Dependency-only Cargo manifest and lockfile
  changes keep the full platform debug suites and macOS credential checks, and skip
  the extra production and development release builds. Changes to the core library entry point run those profile checks.
- Docs changes run the inexpensive policy/version/workflow check.
- The Linux upgrade check runs for changes to its script and to the identity data it reads
  (`scripts/identity.mjs`, `scripts/legacy-identity.json`). The Rust tests compare
  `scripts/legacy-identity.json` with `legacy_identity`, so it runs the native suites too.
- The archived 1.2.0 group-order compatibility build runs when group-order writing
  or its compatibility harness changes. Other native changes use the current Rust
  suites without compiling the archived application again.
- `scripts/windows-console-helper.mjs` and `scripts/identity.mjs` run the Windows suite,
  whose console helper step builds the helper the way the Windows builds do.
- The macOS credential checks run for changes to the frozen helpers and their scripts, to
  the identity files that pin the helpers (`src-tauri/src/identity.rs`,
  `src-tauri/src/legacy_identity.rs`), to the identity data the scripts read
  (`scripts/identity.mjs`, `scripts/legacy-identity.json`) and to `src-tauri/tauri.conf.json`,
  whose bundle identifier the test clients are signed with.

## Rust test profile

The native jobs build and run the application's Rust tests with the `ci` profile (`[profile.ci]` in `src-tauri/Cargo.toml`):
dependencies at optimisation level 1, the application crate unoptimised as under `dev`, debug assertions and overflow checks on.
The suites are CPU-bound in debug code, so the tests take about a third less time, and the application crate, the only part a
warm cache does not hold, compiles no slower.

Every cargo command for the application in `Rust and SSH (macOS)`, `Rust, SSH and PAM (Linux)` and
`Rust, SSH and native smoke (Windows)` names `--profile ci`; a command without it compiles the whole dependency graph a second
time for `dev`. The Windows job's debug application and its console helper copy therefore
use `target/ci`. Three builds keep `dev`: the archived 1.2.0 group-order fixture, whose manifest has no such profile and which
now compiles its dependencies itself; the manual Windows native probe, whose baseline may predate the profile; and the macOS
credential checks, which compile the tests to run one probe. The release-profile boundary matrix is unaffected.

### Dependency cache

A PR run restores a Rust cache saved by its own branch or by `main`, never one saved by another PR, and the test workflows run on
PRs only. `CI - Rust cache` (`.github/workflows/rust-cache.yml`) therefore compiles the same test build on `main`, on the runners of
the three native jobs, and saves its dependencies under the cache key those jobs ask for. The key holds the shared key
`rust-tests`, the runner's system, the Rust version, the cargo configuration and the dependencies in `Cargo.toml` and `Cargo.lock`;
it holds no workflow or job name, and the application's own version does not change it.

- A PR that leaves the dependencies alone restores that cache, compiles only the application crate, and saves nothing.
- A PR that changes dependencies restores the nearest cache, compiles what changed and saves a cache for its own later revisions.
- After a merge that changes the key, and after a new stable Rust, PRs compile everything until the workflow has run on `main`:
  it starts on such a push and twice a week, and it can be dispatched. A run that finds the exact key compiles nothing; restoring
  it keeps GitHub from removing a cache that no PR has read for seven days.

The four jobs must name the same `shared-key` and `workspaces`, and compile with the same command; the policy tests compare
them. The release-profile matrix, the manual Windows native probe, the macOS credential checks and the release builds keep caches
keyed by their own job.

### Test threads

The complete suites run with `--test-threads=2`, set when central sync arrived so that crypto and scratch OpenSSH tests do not
contend for a runner's three or four cores: sync rounds in the tests keep their production request deadlines. Four threads
passed repeatedly on an 18-core machine, which does not show they are safe on a runner; raise the value only after repeated
runs on the runners themselves.

## Required checks and auto-merge

`main` requires the checks that report on every PR: `Policy, versions and workflow lint`,
`Frontend tests and build`, `Rust and SSH (macOS)`, `Rust, SSH and PAM (Linux)`,
`Rust, SSH and native smoke (Windows)`, `Helper authorization protocol`,
`Frozen helper and Rust transport` and `Signed universal app and updater`. A job its
selection step skips reports as passing, so each of them can be required. CI - Windows
and CI - macOS credentials therefore run their selection job on every PR instead of
filtering by path. The `Production and Development boundaries` matrix is not required:
GitHub reports a skipped matrix job under its unexpanded name. Auto-merge is allowed and
merges a PR once every required check passes; administrators can still merge past them.
- Pure application version changes in package.json, Tauri config, Cargo.toml and
  the root Cargo.lock package skip compilation. Dependency, capability, installer
  or configuration edits in the same PR still run their relevant checks.
- All five version carriers, including release-please's manifest and Cargo.lock,
  must agree. Missing or malformed files fail the gate; they cannot silently skip
  validation.
- A manual application/package/credential dispatch runs its full scope. For a
  deliberate direct push without a PR, dispatch the affected checks explicitly.

The policy has Node-only regression tests, including release version changes,
dependency/configuration changes, missing files and manual runs. They also check that each
workflow passes the selection on under its own name and that every job condition reads one
it declares, since a misspelt output skips the job and a skipped required job reports as
passing, and that `CI - Rust cache` and the three native test jobs name the same cache and
build:

```sh
node --test scripts/ci-changes.test-node.mjs
```

The same job keeps identity values in one place. `scripts/identity-guard.test-node.mjs`
scans every file git tracks and fails on a name from before 2.0 outside the places
`scripts/identity-guard.mjs` allows.
`scripts/note-citation-guard.test-node.mjs` scans the same files and fails on a citation of a
planning document that is not in the repository: a section, task, requirement or review-round
number of a spec, plan or design, or a design named by its date. `scripts/note-citation-guard.mjs`
lists each form and the files that may hold one.
`scripts/identity.test-node.mjs` checks what `scripts/identity.mjs` reads from the Tauri
configurations, the console helper's crate, `src-tauri/src/identity.rs` and the frozen helper
manifests;
`scripts/windows-console-helper.test-node.mjs` checks the step every Windows build uses to
bundle the console helper; `scripts/legacy-identity.test-node.mjs` checks that the NSIS
and WiX includes and `scripts/legacy-identity.json` hold the same earlier installer
identity for both profiles. `scripts/native-dependencies.test-node.mjs` checks that the desktop
lockfiles and the reference frontend hold no Tauri desktop or WebView framework and that the
release and verification workflows package with the standalone scripts;
`scripts/native-release-assets.test-node.mjs` checks the release asset names, the update
manifest's aliases and the rule for stable versions. Every Node script test runs locally with:

```sh
node --test scripts/*.test-node.mjs
```

## Update endpoints

The native updater asks both HTTPS endpoints of the configured channel and takes
the newest release either one offers, so an endpoint that answers with nothing,
or with an older manifest, cannot hide an update. Stable asks
`https://lunport.ysya.dev/update/stable.json` and
`https://github.com/ysya/lunport/releases/latest/download/latest.json`.
Beta asks `https://lunport.ysya.dev/update/beta.json` and
`https://github.com/ysya/lunport/releases/download/updater-beta/latest.json`.
The two domain endpoints redirect to those GitHub manifests. Older installs
that go directly to GitHub use the same manifests and pinned Minisign key.

Stable takes no prerelease. A package is installed only when its file name
carries the version it was offered as and the signed comment of its signature
names that file, so a valid signature of an older release does not pass for a
newer one. Keep the version where the release names put it,
`Lunport_<version>_...` and `Lunport-<version>-1.<arch>.rpm`: installed copies
read it from there.

Publishing validates all 17 platform aliases against the nine signed updater
payloads. The installer kind chooses the correct Windows or Linux payload.
Stable drafts stay off the update channel while packaging and verification run.
Keep the domain registered and the redirect rules in place for installed clients.

## Tray and Keychain regressions

The normal Windows job runs the native tray regression in **one process**. The
existing test still exercises startup and concurrent updates. For an intermittent
native regression, dispatch `CI - Windows` with `native_probe=true`, choose `tray`
or `handles`, and supply `baseline_ref`. Only that explicit comparison runs ten
independent processes for each source; it does not run the full application suite.

Keychain probes run only in their dedicated workflow on disposable macOS runners.
The helper Rust job includes the partition regression;
the separate identity job is reserved for `identity_only=true` or fork PRs without
signing secrets. Ordinary releases verify and embed the frozen helper; they never
rebuild it. `freeze_helper` remains an explicit candidate-generation operation.

Workflow syntax is checked on every PR with the existing pinned actionlint image.
The relay's deployed workflow retains its separate shellcheck validation.

## Action versions and runtime

Audited against upstream stable releases on 2026-10-18. Workflows use the
maintained major tags, except pnpm, whose `v6` tag trails v6.1.0; that Action uses
the explicit stable release. `dtolnay/rust-toolchain@stable` deliberately tracks the
stable Rust channel. The deployed relay workflow follows the same versions.

| Action | Workflow ref | Stable release checked | Action runtime |
| --- | --- | --- | --- |
| actions/checkout | v7 | [v7.0.1](https://github.com/actions/checkout/releases/tag/v7.0.1) | Node 24 |
| actions/setup-node | v7 | [v7.1.0](https://github.com/actions/setup-node/releases/tag/v7.1.0) | Node 24 |
| actions/upload-artifact | v7 | [v7.0.2](https://github.com/actions/upload-artifact/releases/tag/v7.0.2) | Node 24 |
| pnpm/action-setup | v6.1.0 | [v6.1.0](https://github.com/pnpm/action-setup/releases/tag/v6.1.0) | Node 24 |
| googleapis/release-please-action | v5 | [v5.0.0](https://github.com/googleapis/release-please-action/releases/tag/v5.0.0) | Node 24 |
| Swatinem/rust-cache | v2 | [v2.9.2](https://github.com/Swatinem/rust-cache/releases/tag/v2.9.2) | Node 24 |
| dtolnay/rust-toolchain | stable | stable channel | Composite; no Node runtime |
| rhysd/actionlint (Docker) | 1.7.12 | [v1.7.12](https://github.com/rhysd/actionlint/releases/tag/v1.7.12) | Container; no Node runtime |

`setup-node`'s `node-version: lts/*` selects Node for project commands; it does not
change the runtime declared inside another Action. Node 24 Actions require runner
v2.327.1 or newer; these workflows use GitHub-hosted runners.

The platform jobs build the same candidate revision and return artifacts to a
single signing and manifest job. Published URLs use the release tag. For a
Stable release, compare the draft's signed assets with the exact candidate
used in the upgrade tests before promotion. The existing manifests retain the
format older clients understand.

A Stable version needs a higher X.Y.Z than the Beta channel offers: Linux packages
rank `2.5.0-7` above `2.5.0`, so Stable 2.5.0 would not reach those Beta users. The
release PR's Policy job and the release workflow compare the two before anything is
built. When the check refuses a version, give the next one with a `Release-As: X.Y.Z`
footer in a commit on `main`.

Workflow artifacts explicitly retain ZIP archiving for the existing `gh run
download` consumers. Windows candidate provenance checks use the workflow file
path, so display-name changes do not invalidate candidates.
