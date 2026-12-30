# Security Policy

> For the detailed cryptographic specification and threat model, see [docs/SECURITY.md](docs/SECURITY.md) and [docs/PROTOCOL.md](docs/PROTOCOL.md).

## Supported Versions

K-Connect is an open-source self-hosted project published as-is under [Apache-2.0](LICENSE). Security fixes target the latest commit on the `main` branch.

## Reporting a Vulnerability

Please **do not** disclose security vulnerabilities in public issues.

1. Open a **private Security Advisory** via GitHub's *Security → Report a vulnerability* tab on this repository.
2. Include clear reproduction steps, affected component (`kconnect-server`, `kconnect-crypto`, `kconnect-core`, `kconnect-win-media`, or `apps/desktop`), and potential impact.
3. Never attach real `key.pem` files, access tokens, VPS credentials, or personal device fingerprints.

## Operator Responsibilities

- K-Connect ships with **no default public server**.
- Always run `kconnect-server` in **`private` mode** (default) for personal/team deployments and rotate tokens immediately if an invite URI leaks (`kconnect-server rotate-token`).
- Back up `/var/lib/kconnect` (`cert.pem`, `key.pem`, `token.hash`, `invite.token`) securely and keep file permissions at `0600`.
- Keep **Full Drive Access (`full_drive_access`)** and **TCP Tunneling (`tcp_tunnel`)** disabled unless explicitly required for a trusted session.
