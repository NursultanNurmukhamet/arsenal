# Contributing to Arsenal

Thank you for taking the time. Issues and pull requests are welcome in English or Russian.

## Reporting

- **Bugs and ideas:** open an issue. Say which system and version you use and what you expected to happen.
- **Security problems:** do not open a public issue. Follow [SECURITY.md](SECURITY.md).
- Never paste real passwords, keys or tokens into an issue, even expired ones.

## Building and testing

Builds and tests run in a Linux container, so Docker is the only hard requirement for the Rust part.

```sh
docker build -t arsenal-dev -f dev/Dockerfile dev
dev/run.sh cargo fmt --all --check
dev/run.sh cargo clippy --workspace --all-targets --locked -- -D warnings
dev/test.sh --workspace
```

The interface needs Node 24 and pnpm 10:

```sh
pnpm --dir apps/desktop install
pnpm --dir apps/desktop dev        # browser preview with demo data, no backend needed
pnpm --dir apps/desktop typecheck
pnpm --dir apps/desktop test
```

CI runs the same commands; a pull request should pass them.

## Conventions

- Every user-visible string goes through the locale files `apps/desktop/src/locales/ru.json` and `en.json`. Add both.
- A change in behaviour comes with a test. Security-relevant changes also update `docs/security.md`.
- Secret values must not reach logs, error messages or the audit journal. Tests assert this; please keep doing so.
- Code comments and commit messages in this repository are in Russian. English is fine for contributions; do not worry about matching.

## Good first contributions

- Translating documents in `docs/` into English.
- Importers for other password managers (`crates/arsenal-io`).
- Trying the app on macOS or a Linux distribution we have not tested and reporting what breaks (`docs/status.md` lists what is untested).

## License

By contributing you agree that your contribution is licensed under GPL-3.0-or-later, like the rest of the project.
