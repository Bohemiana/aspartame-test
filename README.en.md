[简体中文](README.md) | English

# Aspartame

**A lightweight, private, ready-to-use multi-language WebShell management and security testing workbench**

<!-- If the public repository is not Bohemiana/aspartame-test, replace the name globally -->

[![Release](https://img.shields.io/github/v/release/Bohemiana/aspartame-test?include_prereleases&label=release&color=2f6feb)](https://github.com/Bohemiana/aspartame-test/releases)
[![Last commit](https://img.shields.io/github/last-commit/Bohemiana/aspartame-test?label=last%20commit)](https://github.com/Bohemiana/aspartame-test/commits/main)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20macOS%20%7C%20Linux-2f6feb.svg)](#download-and-installation)
[![Status](https://img.shields.io/badge/status-Beta-f59e0b.svg)](#beta-notes)

## Development Motivation

- **Lightweight**: Traditional solutions often rely on Nginx / Apache / IIS plugins, which bring high coupling and long troubleshooting chains. Aspartame embeds the service and UI into a single binary — double-click on Windows, or run one binary as the Linux web edition.
- **Private deployment**: Cloud protection and management platforms can be costly for small teams and individuals. Aspartame runs entirely locally with no cloud dependency, making it suitable for intranets, isolated networks and self-hosted servers.
- **Privacy first**: Cards, settings and session records stay in a local SQLite database. The local service binds to loopback only with a one-time launch token, while client-to-target communication supports multiple encrypted protocols.
- **All-in-one workspace**: File management, terminal, database workbench, system information, generators, proxy tunnels and common tools are integrated into one interface instead of switching between many utilities.
- **Smooth migration**: Data structures remain compatible with the legacy Java edition, with one-click detection and import plus automatic backup before writing.

## Software Introduction

Aspartame is a multi-language WebShell management workbench for **authorized security testing and daily operations troubleshooting**. It supports PHP / JSP / ASP / ASPX / ASHX / ASMX and more. Rewritten in Go + Vue 3, one codebase delivers the Windows desktop app, macOS desktop app and Linux server edition with a shared UI and interaction model.

The application embeds the Web UI and common components by default and stores data in embedded SQLite, requiring no external database or runtime. The desktop editions use the native system WebView, while the Linux edition is accessed through a browser and ships with a systemd template. The UI supports Simplified Chinese / English, encrypted session protocols (ECDH / MAGIC / MAGIC_XOR), file management, an interactive terminal, a database workbench, system and intranet panels, a WebShell generator, an HTTP Agent tunnel, auto-update and more.

> This is a **Beta** release. The source code is open under Apache-2.0, and compiled packages and documentation are published through Releases. Use it only in legally authorized environments.

## Key Features

### Connections and communication

- Multi-type WebShell card management: create, edit, group, favorite, search, import / export, connection test and multi-session tabs.
- Encrypted protocols: ECDH (AES-256-GCM), MAGIC v3 (AES-256-CTR with ratchet / one-time DH re-root), MAGIC_XOR (HMAC keystream with one-time DH re-root) and basic encoding / encryption modes.
- Unified workspace: command palette, tabs, transfer panel, status bar and offline demo mode.
- Chinese / English UI with persisted language preference.

### Files and terminal

- File management: directory browsing, upload / download, online editing, search, compress / extract, attributes, hex preview and local file picker.
- Interactive terminal: xterm.js based, with pipe semi-interactive mode, Windows PTY support and a host terminal in the Linux server edition.
- Transfer task panel: progress display, retry on failure and notifications.

### Database and information panels

- Database workbench: executes SQL through the target WebShell's script runtime, supporting MySQL / PostgreSQL / SQL Server / Oracle / SQLite connections, data browsing, schema design and CSV / JSON / SQL export.
- System information: system overview, network egress detection, processes and ports.
- Extended panels: domain information collection, security checks, privilege escalation information collection and one-click upload of custom tools.

### Generators and proxy

- WebShell generator: generate source by language and encryptor, with copy, download, one-click upload and direct card connection.
- Reverse shell generator: multiple listener types and obfuscation options, command copying, listener snippets and history.
- HTTP Agent tunnel: PHP / JSP / ASP / ASPX / ASHX / ASMX support with local SOCKS5 / HTTP proxy and event logs.
- Memory shell management: Filter memory shell injection and removal for JSP / Tomcat environments.

### Data and updates

- Single local SQLite database with one-click migration and automatic backup for legacy Java data.
- Configurable update source (GitHub Release or custom `update.json`) with built-in version check, download and verification.
- UI zoom, splash screen, proxy templates, login and security settings and other personalization options.

## Download and Installation

Download the latest Beta package for your platform from [Releases](../../releases), and verify it against the `SHA256SUMS.txt` file attached to the same release.

Pre-release package naming:

| Platform | Package |
|---|---|
| Windows | `Aspartame-<version>-windows-amd64.exe` |
| macOS | `Aspartame-<version>-macos.zip` or `Aspartame-<version>-macos-<arch>-electron.zip` |
| Linux | `aspartame-<version>-linux-amd64.tar.gz` |

### Windows desktop

1. Download `Aspartame-<version>-windows-amd64.exe` and double-click to run.
2. The data directory defaults to the program directory (portable mode); use `--data-dir` to choose another location.
3. On first launch, the legacy `%APPDATA%\Aspartame\aspartame.db` is detected and migrated automatically.

### macOS desktop

1. Extract the zip and drag `Aspartame.app` into Applications.
2. Unsigned / unnotarized first launch: right-click → Open → Open again.
3. If macOS reports the app is damaged, run:

   ```bash
   xattr -dr com.apple.quarantine /Applications/Aspartame.app
   ```

> The native macOS `.app` requires macOS 11 or later. If the release provides the Electron fallback package, follow the instructions inside the archive.

### Linux server edition (web edition)

```bash
tar xzf aspartame-<version>-linux-amd64.tar.gz
sudo cp aspartame /usr/local/bin/
sudo mkdir -p /var/lib/aspartame
sudo aspartame serve --addr 0.0.0.0:9876 --data-dir /var/lib/aspartame
```

- The archive includes an `aspartame.service` systemd template and `README.txt` deployment notes.
- Default data directory is `~/.config/aspartame/`; override with `--data-dir` or `--portable`.
- Binding to a non-loopback address enforces password login. The first random password is printed to the terminal once; reset it with `--reset-password` or preset it with the `ASPARTAME_PASSWORD` environment variable.
- Put it behind an Nginx / Caddy reverse proxy with TLS; the terminal WebSocket requires forwarding the `Upgrade` header, and access should be limited to the intranet / VPN.

## Security and Privacy

- **Local service security**: Desktop editions bind only to `127.0.0.1` on a random port and generate a one-time access token per launch kept in memory; `Origin` / `Host` are validated, no CORS headers are sent, and security headers are enabled.
- **Server login protection**: Non-loopback binding automatically enables mandatory login; failed logins are rate-limited (5 per minute); session cookies use HttpOnly + SameSite=Lax with a 12-hour default lifetime (adjustable from 1 to 720 hours); changing the password invalidates other sessions immediately.
- **Encrypted communication**: ECDH / MAGIC / MAGIC_XOR and other encrypted protocols are supported, with keys isolated per card.
- **Local data**: Embedded SQLite stores data in a single file; no database server drivers are linked and nothing is uploaded to the cloud. The app only contacts an update source after you configure one.

## Data and Migration

- The main database is `aspartame.db`; its schema matches the legacy Java project for direct table-level or full migration.
- Built-in migration: `aspartame migrate` detects legacy databases and `--import` performs the import; the legacy database is backed up automatically as `*.bak-<timestamp>`, opened read-only, and repeated imports are idempotent.
- Default Linux server data directory: `~/.config/aspartame/`; desktop editions default to portable mode (data next to the program). Both can be overridden with `--data-dir`.

## Beta Notes

- This Beta pre-release may still change in features and protocols. Back up `aspartame.db` and the data directory before upgrading.
- **MAGIC v3 is a breaking upgrade**: legacy MAGIC v1 / v2 / v2.3 shells are no longer supported; regenerate and deploy v3 shells and keep client and shell versions matched.
- Packages are not yet code-signed on Windows or notarized on Apple; SmartScreen / Gatekeeper may block first launch. Verify the download source and checksum before allowing it.
- Some embedded third-party tools follow their own licenses; confirm authorization and compliance requirements for the target environment before use.

## Feedback and Contributing

- Bug reports and feature requests: open a GitHub Issue with the version, OS and reproduction steps (do not upload keys, databases or sensitive target information).
- Security issues: report privately through GitHub Security Advisories instead of public Issues.
- Issues, discussions and Pull Requests are welcome.

## License and Compliance

- The source code of this project is licensed under the [Apache License 2.0](LICENSE).
- Embedded third-party components and tools (such as winpty, Mimikatz and the Potato family) remain under their respective licenses and are not covered by this project's Apache-2.0 license. Verify their licensing requirements before redistributing.
- **This software is intended only for legally authorized security testing, penetration testing and operations troubleshooting.** Users must ensure explicit authorization for target systems and comply with applicable laws and regulations. Unauthorized access, attacks or damage are strictly prohibited; users bear full responsibility for any consequences of use.
