<div align="center">
  <img src="public/lunport-icon.svg" width="96" height="96" alt="Lunport Folded L icon" />
  <h1>Lunport</h1>
  <p><strong>Your SSH workspace.</strong></p>
  <p>Keep your hosts, keys and Groups together.<br />Connect in the app or your preferred terminal. Give AI agents controlled SSH access through MCP.<br />Bring your library to your other devices with encrypted sync.</p>
  <p><a href="https://github.com/ysya/lunport/releases/latest">Download</a> · <a href="docs/usage.md">User guide</a> · <a href="docs/development.md">Development</a> · <a href="https://github.com/ysya/lunport/issues">Issues</a></p>
</div>

Lunport is a desktop SSH workspace for **macOS, Windows and Linux**. It combines a local host library, a private-key vault and a built-in SSH engine with optional encrypted sync and controlled AI access through a built-in **MCP (Model Context Protocol) server**.

## A workspace for your connections

- **Hosts and Groups** — organize connections with nested Groups, shared defaults and tags. Search the library, revisit recent hosts and connect with Quick connect.
- **Cloud hosts** — reach Compute Engine over [Google Cloud IAP](docs/usage.md#google-cloud-iap-and-os-login) or browse EC2 and connect over [AWS Systems Manager](docs/usage.md#aws-ec2-and-session-manager). AWS sign-in and SSH tunnels are built in.
- **SSH terminal in the app** — open session tabs in Lunport or your preferred external terminal, reconnect dropped sessions in the same tab while keeping previous output, search retained output, adjust terminal text size, verify server fingerprints and enter passwords or authentication codes in Lunport. Save SSH passwords securely and include them in encrypted library sync when enabled. Jump hosts use `ProxyJump`.
- **SSH tunnels** — save Local, Remote and SOCKS5 forwarding rules. Rules sync with your account; each device starts and stops its own connections.
- **Databases** — browse [Amazon RDS and Aurora PostgreSQL](docs/usage.md#amazon-rds-and-aurora-postgresql), save Cloud SQL instances or add a PostgreSQL server. Run queries in a read-only console beside your terminal tabs. Inspect individual rows and [navigate results with the keyboard](docs/usage.md#queries-and-results). Cloud SQL and RDS can open a local port for other apps.
- **Keys in one place** — generate keys or import an OpenSSH private key with the system file picker or by pasting. Imports copy into the local vault and preserve the source file. Managed private keys are included when you approve encrypted library sync.
- **Encrypted library sync** — create an email-named account on your own server (no email verification or email recovery), sign in with a Passkey and set a sync unlock password. Enter the same password once on each new device; hosts, Groups, tunnel rules, saved SSH passwords and managed SSH private keys then sync automatically with end-to-end encryption. Saved passwords remain bound to their host identity and never enter public settings exports. Cloudflare and Docker self-hosting are supported; OIDC is optional.
- **AI access through MCP** — add Codex, Claude Code, Claude Desktop, Cursor or VS Code from Settings, or export configuration for another local agent. Allow individual hosts or Groups, review proposed connections and choose Ask or explicitly acknowledged Auto-log for remote commands. Auto-log only skips command review: in both modes, credentials, a new or changed server key and a Privileged Access Manager grant are asked in Lunport’s native windows, which name the AI client. See what AI clients did through Lunport, and whether it worked, on the **AI activity** page.
- **Preferences** — choose English, Japanese, Korean, Traditional Chinese or Simplified Chinese. Search settings, choose a terminal palette independently of the app's appearance and manage signed Stable or Beta updates. **Settings → About** collects the installed version, project links and license.

## Install

Choose an installer from [Releases](https://github.com/ysya/lunport/releases/latest). Files ending in `.sig` are updater signatures, not installers.

If the workspace cannot open, use the update controls on the error screen to check for and install a signed update. If Lunport itself cannot start or its updater fails, install the latest release over the existing installation; keep the local data directory intact.

| Platform | Download |
| --- | --- |
| macOS, Apple Silicon or Intel | Universal `.dmg` |
| Windows x64 | `.exe` installer |
| Linux x64 or ARM64 | `.AppImage`, `.deb` or `.rpm` for your architecture |

**macOS:** builds use a fixed project signing certificate and a fixed **Lunport Credential Helper** for protected credentials. Ordinary App updates retain the same helper. The first use of existing credentials can require **Always Allow** for the helper; a deliberate helper update or changed Keychain policy can require authorization again. This is not an Apple Developer ID; builds are not yet notarized. Drag Lunport into Applications and, if Gatekeeper blocks it, run:

```bash
xattr -dr com.apple.quarantine /Applications/Lunport.app
```

Subsequent in-app updates do not require this step again.

**Windows:** the installer is not code-signed, so SmartScreen may show a warning. Choose **More info → Run anyway** to proceed. In-app sessions work directly in Lunport. External connections use the installed console helper and Windows Terminal when available, otherwise Command Prompt. See [Windows integrations](docs/usage.md#windows-integrations).

## Get started

Choose your interface language in **Settings → General → Language**.

1. Open the app and use it locally without signing in or creating an account. A new library works without an existing `~/.ssh/config`.
2. Add a host, or open **Import** to review and copy entries from an existing SSH configuration.
3. Open **Keys → Import private key → From a file** to choose a key. Pasting a supported OpenSSH private key is also available.
4. Select the host's login key, verify its server fingerprint against a trusted source and double-click the host to connect. Choose **Lunport (in app)** in **Settings → Connections** to use session tabs; existing terminal preferences are preserved.
5. Optionally open **Sync** to connect your devices, or **Settings → AI access → Connect an AI tool** to add your agent and allow selected hosts.

An installation that still holds a workspace from an older Lunport, which edited your OpenSSH files directly, opens on a migration review. It copies the hosts and keys you choose into the library and leaves the original files in place.

## Self-host sync

Public installers start with a blank Server URL. Deploy your own encrypted sync service with [Cloudflare Workers](relay/security/README.md) or [Docker Compose](relay/selfhost/central/README.md), then enter its HTTPS URL in Sync. See [server configuration](docs/central-server-configuration.md) for first sign-in and changing servers.

The account API uses `/v1/*`. Update the app and both server components together when upgrading an existing installation.

Before enabling central sync in production:

- Use one stable HTTPS origin. Expose only the security gateway or its trusted reverse proxy; keep the private core's routes, preview URL and workerd socket inaccessible to clients. Have the proxy replace client-supplied forwarding headers.
- Review updates to **both** the security service and private core. The deployed core must have only local chain and limiter bindings; verify that it has no account, Vault, Passkey or retirement binding. Pin reviewed artifacts, restrict deployment credentials, and require approval before either component is updated. Do not automatically deploy unreviewed pushes.
- Preserve security storage, namespace identities, revocations, the backend floor and permanent retirement state in consistent backups. Verify an independently trusted current checkpoint before restoring older data; leave the service unavailable if current security state cannot be established.
- Keep `CENTRAL_ENABLED=0` until the deployment-specific route, TLS, identity, backup and restore checks in the linked guides have passed.

## Learn more

- [User guide](docs/usage.md) — connections, keys, sync, MCP and moving an older workspace into the library.
- [Development and release workflow](docs/development.md) — local setup, profile isolation, checks and publishing.
- [Self-host encrypted sync](docs/central-server-configuration.md) — Cloudflare Workers or Docker Compose. The server URL starts blank; use your own deployment.
- [Release notes](https://github.com/ysya/lunport/releases) and [changelog](CHANGELOG.md).
- [Installer identity and upgrades](src-tauri/installers/README.md).

## License

[PolyForm Noncommercial 1.0.0](LICENSE). Copyright © 2026 Frank Sung.
