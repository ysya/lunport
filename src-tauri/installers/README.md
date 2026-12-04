# Windows installer identity

The standalone NSIS and WiX definitions preserve the installed identities. The templates and their shortcut helpers derive from the MIT-licensed installer definitions in Tauri CLI 2.11.2. See `LICENSE_TAURI_MIT` for attribution.

`scripts/bundle-native-desktop.mjs` passes the selected profile's app ID, publisher, product name, executable names and pinned MSI UpgradeCode into the installer tools. Both installers include the native desktop and console helper side by side. Each desktop binary carries the package family used for subsequent updates.

Installers before 2.0 registered their own identity. `legacy.nsh` (NSIS) and `legacy.wxi` (WiX) select it from the current bundle ID. `scripts/legacy-identity.test-node.mjs` checks those definitions against the upgrade fixtures.

## NSIS upgrades

NSIS keeps the existing installation directory and supports the updater's `/P /UPDATE` flags and optional `/R /ARGS` handoff. If the current registry key has no location, it resolves the old manufacturer or uninstall key. It closes matching processes in the current Windows account before replacing their executables, and moves old shortcuts to the current application identity. Existing application data, credentials and startup settings remain available to the application's first-run migration.

## MSI upgrades

The MSI major-upgrades the existing product with the same UpgradeCode. Registry searches prefer a current installation directory, falling back to the keys used by releases before 2.0. The installer removes superseded shortcuts and preserves application data.

## Verification

The Windows package check builds both installers, inspects their identity and contents, exercises the installed console helper and upgrades published 1.14.4 on a clean runner. The release build also upgrades the candidate's packages from the published Stable and Native Beta baselines before the release asset job can run.
