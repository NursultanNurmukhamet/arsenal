<p align="center"><img src="promo/logo/arsenal-icon-1024.png" width="96" alt="Arsenal"></p>

# Arsenal

**English** · [Русский](README.ru.md)

A local desktop manager for secrets and SSH keys. Everything lives in a single `.kdbx` file that KeePassXC can open too. No cloud, no account, no telemetry.

[![CI](https://github.com/NursultanNurmukhamet/arsenal/actions/workflows/ci.yml/badge.svg)](https://github.com/NursultanNurmukhamet/arsenal/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/NursultanNurmukhamet/arsenal)](https://github.com/NursultanNurmukhamet/arsenal/releases/latest)
[![License: GPL v3](https://img.shields.io/badge/license-GPLv3-blue.svg)](LICENSE)

![Library of servers, keys and passwords](promo/1-library.png)

## Why

Server access tends to be scattered: keys in `~/.ssh`, passwords in a browser, tokens in a notes file, and now AI agents that want all of them. Arsenal keeps these in one encrypted file on your machine and lets tools use a secret without handing it over.

## Features

- **Servers and SSH.** Connect in one click. Keys are served by a built-in ssh-agent: in memory only, for a limited time, never written to disk.
- **AI agents without the secrets.** Claude, Cursor and other MCP clients can run commands on your servers or call an API on your behalf. Arsenal performs the request and inserts the credential itself; the agent never sees it. Every permission is per entry, time-limited, logged, and anything that changes data needs your approval.
- **Ansible.** Inventory, vault passwords and lookups come straight from Arsenal. No key files or plaintext vault passwords on disk.
- **2FA codes, version history, groups.** TOTP in the entry card, every change kept and reversible.
- **Browser extension.** Fills passwords from Arsenal, only on an exact address match and a real user action.
- **Import.** KeePass, Bitwarden, 1Password, LastPass, browsers, `~/.ssh`, PuTTY, Ansible, `.env`, and CI/CD variables straight from GitLab.
- **Open format.** Standard KDBX 4 with Argon2id. Your data is not locked into this app.

| AI agent permissions per entry | 2FA codes |
|---|---|
| ![AI access](promo/4-ai-access.png) | ![TOTP](promo/2-totp.png) |

The interface is available in English and Russian (screenshots show the Russian one).

## Download

Latest version: **0.1.3**. Click the file for your system:

| System | File |
|---|---|
| **Windows 10/11** | [Arsenal_0.1.3_x64-setup.exe](https://github.com/NursultanNurmukhamet/arsenal/releases/download/v0.1.3/Arsenal_0.1.3_x64-setup.exe) |
| Debian, Ubuntu | [Arsenal_0.1.3_amd64.deb](https://github.com/NursultanNurmukhamet/arsenal/releases/download/v0.1.3/Arsenal_0.1.3_amd64.deb) |
| Fedora, RHEL | [Arsenal-0.1.3-1.x86_64.rpm](https://github.com/NursultanNurmukhamet/arsenal/releases/download/v0.1.3/Arsenal-0.1.3-1.x86_64.rpm) |
| Other Linux | [Arsenal_0.1.3_amd64.AppImage](https://github.com/NursultanNurmukhamet/arsenal/releases/download/v0.1.3/Arsenal_0.1.3_amd64.AppImage) |
| macOS (Apple Silicon and Intel) | [Arsenal_0.1.3_universal.dmg](https://github.com/NursultanNurmukhamet/arsenal/releases/download/v0.1.3/Arsenal_0.1.3_universal.dmg) |

All builds are produced by GitHub Actions from this repository; checksums are in `SHA256SUMS` on the [releases page](https://github.com/NursultanNurmukhamet/arsenal/releases/latest). The app updates itself afterwards.

Builds are **not code-signed yet**. Windows SmartScreen may warn on first run ("More info" → "Run anyway"); on macOS use System Settings → Privacy & Security → "Open Anyway". The macOS build is experimental.

## Security

- The threat model, what is and is not protected, and known limitations are written down in [docs/security.md](docs/security.md) (Russian).
- Found a vulnerability? Please report it privately: see [SECURITY.md](SECURITY.md).
- Version 0.1.2 and later include fixes from an application security review of 0.1.1.

## Documentation

Most documentation is currently in Russian; translations are welcome.

| Document | About |
|---|---|
| [Guide](docs/guide.md) | using the app, recovering access |
| [AI agents](docs/ai-agents.md) | connecting, permissions, allow-list |
| [Ansible](integrations/ansible/README.md) | plugins, inventory, WSL |
| [Security](docs/security.md) | threat model |
| [Status](docs/status.md) | what is done, what is untested, per-OS limitations |
| [Internal API](docs/api.md) | core methods, the `arsenal` CLI, exit codes |

## Building

Rust core, React interface, Tauri 2 window. You need Docker: builds and tests run in a Linux container.

```sh
docker build -t arsenal-dev -f dev/Dockerfile dev
dev/test.sh --workspace                 # all Rust tests, including scenarios with a real sshd
pnpm --dir apps/desktop dev             # interface in a browser with demo data
pnpm --dir apps/desktop test            # interface tests
dev/package-linux.sh                    # .deb, .rpm, .AppImage into dist/
```

More commands and the layout of the workspace are in the [Russian README](README.ru.md#разработка).

## Contributing

Bug reports, ideas and pull requests are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md). Good places to start are translations of the documentation, importers for other password managers, and testing on macOS.

## License

[GNU GPL v3](LICENSE) or later.
