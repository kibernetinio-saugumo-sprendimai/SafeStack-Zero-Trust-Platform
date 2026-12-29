# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.2.0-rc.1` (`0.2.x` MVP) | Yes |
| `< 0.2.0` | No |

## Reporting a Vulnerability

Do **not** open a public issue with unpatched vulnerabilities, private keys, SQLite database dumps, or API tokens.

1. Report vulnerabilities privately to the SafeStack maintainers with:
   - Affected commit or tag (`git rev-parse HEAD` / version)
   - Reproduction steps
   - Affected trust boundary (`zt/engine.py`, `zt/store.py`, `zt/api.py`, `zt/signing.py`, or `zt/common.py`)
   - Minimal remediation proposal (if available)
2. Allow time for verification and fix before public disclosure.

## Threat Model & Scope Limits

This MVP is a local policy decision engine; it does **not** enforce OS firewall rules or grant OS privileges. See [`docs/THREAT-MODEL.md`](docs/THREAT-MODEL.md) for the full threat model.
