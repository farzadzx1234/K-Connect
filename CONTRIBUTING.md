# Contributing to K-Connect

Thank you for your interest in K-Connect!

## Ground Rules

- All contributions are licensed under the [Apache License 2.0](LICENSE).
- Never commit secrets, TLS keys (`*.pem`, `*.key`), access tokens, VPS domains/IPs, or runtime logs (`*.log`).
- Preserve **zero default servers** — never hardcode a third-party relay host or IP.
- Keep **Persian (`fa`, RTL)** and **English (`en`, LTR)** translations in sync in `apps/desktop/src/lib/i18n.tsx`.
- Keep **Host-Authoritative** security invariants (sensitive permissions default to OFF and are enforced on the host side in Rust).

## Development & Verification

```bash
# Run Rust workspace tests (excluding env-gated live staging E2E)
cargo test --workspace --lib
cargo test -p kconnect-proto --test adversarial_wire

# Build & typecheck desktop UI
npm --prefix apps/desktop ci
npm --prefix apps/desktop run build

# Build self-hosted server
cargo build --release -p kconnect-server

# Build Windows desktop app
cargo build --release -p kconnect-desktop
```

## Pull Request Checklist

- [ ] Small, focused diff scoped to the issue or feature.
- [ ] Tests pass locally (`cargo test` & `npm run build`).
- [ ] No hardcoded secrets, tokens, or personal hostnames/IPs.
- [ ] Updated EN/FA UI text if user-facing strings changed.

For UI regression checks, install Chrome and run `npm --prefix apps/desktop run test:ui` after building. See [the two-guest Windows test](docs/WINDOWS-PAIR.md) for a native session check.
