# Changelog

## 0.2.0-rc.1 - 2026-12-29

- Upgrade `cryptography` requirement to `>=50.0.2,<51`.
- Add root `SECURITY.md`, `TECHNICAL_PREVIEW` MVP status in `README.md`, and `.github/workflows/release.yml` for `sdist`/`wheel`, SBOM, and `SHA256SUMS.release`.
- Refresh `SHA256SUMS` after filesystem, symlink, and HTTP header hardening (`15be4d4`).

## 0.1.1

- Initial local-first Zero Trust policy decision engine, SQLite store, Ed25519 signing foundation, identity registry, and 54 unit tests.
