# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in this project, please report it responsibly.

**Do NOT open a public GitHub issue for security vulnerabilities.**

Instead, please email: **security@moffcorplabs.com**

Include:
- Description of the vulnerability
- Steps to reproduce
- Potential impact
- Suggested fix (if any)

We will acknowledge your report within 48 hours and provide a timeline for a fix.

## Supported Versions

| Version | Supported |
|---------|-----------|
| 2.x (Go, container) | Yes (alpha) |
| 1.x (PowerShell, branch `v1-powershell`) | Security fixes only |

## Security Design

This tool handles sensitive data (1Password vault exports). Key security properties:

- **Encryption at rest**: All backups are encrypted and authenticated with [age](https://age-encryption.org)
- **Key separation**: The backup host holds only the public key; the private key is stored in a physical safe
- **No plaintext on disk**: The export is streamed into the encrypted archive in memory
- **Minimal container**: Non-root, no shell, read-only root filesystem, base images pinned by digest
- **No secrets in code or logs**: Zero hardcoded credentials; logs hold IDs and counts only

## Scope

The following are in scope for security reports:
- Cryptographic weaknesses in the backup/restore encryption
- Credential exposure (token leaks, insecure temp file handling)
- Path traversal or injection in file operations
- Escape from, or privilege escalation in, the container

The following are out of scope:
- Vulnerabilities in the 1Password CLI itself (report to [1Password](https://bugcrowd.com/agilebits))
- Issues requiring pre-existing root access to the backup host
- Social engineering of the physical safe containing the recovery key
