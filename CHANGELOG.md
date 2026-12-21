# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [1.1.0] - Unreleased

### Added
- `Sync-VaultAccess.ps1` -- Detect and fix service account vault coverage gaps automatically
  - Compares admin-visible org vaults with SA-accessible vaults
  - Creates a new service account with full vault access when gaps are found
  - Stores new token in DPAPI automatically (reuses Initialize-Credential pattern)
  - Supports `-WhatIf` for gap analysis without changes
  - Filters non-grantable vault types (Personal, Everyone, Employee)
  - Validates op CLI v2.26.0+ requirement
  - Verifies new SA access after creation
- Backup now exports files attached to non-document items (`attachments/<item-id>/<file-id>/`)
- Backup now exports archived items

### Security
- Archives now carry an HMAC-SHA256 (encrypt-then-MAC). Restore checks it before it decrypts and rejects a changed archive. Archives of the older format still restore, with a warning
- The CMS key envelope now uses AES-256. The .NET Framework default was 3DES
- `New-BackupCertificate.ps1` now deletes the private key file from the backup host (`-DeleteKey`). Before, only the store entry was removed and the key stayed on disk
- `New-BackupCertificate.ps1` exports the `.pfx` with AES-256 where Windows has it
- Restore checks each zip entry path before extraction. The old check ran after extraction and could not see a file that escaped
- Restore checks the `.sha256` file when it is present
- `op` is started by its full path from `PATH`, not from the current directory

### Changed
- The four copies of `Invoke-OpCli` are now one file, `scripts/OpCli.ps1`
- `tests/Run-Tests.ps1` replaces `tests/Test-Export.ps1`, and CI runs it on Windows PowerShell 5.1 and PowerShell 7

### Fixed
- `op` output is read as UTF-8. Windows PowerShell 5.1 used the OEM code page and corrupted each non-ASCII character in the backup
- `Invoke-OpCli` no longer blocks when `op` writes much stderr output
- Argument quoting is now correct for a trailing backslash, an embedded quote and an empty value
- `Sync-VaultAccess.ps1` no longer puts literal quotes in the service account name
- A backup after a killed run no longer fails on the abandoned mutex
- A failed encryption no longer leaves a partial `.zip.cms` file
- Restore stops when it cannot list the vaults. Before, it created each vault a second time
- `Test-VaultCoverage.ps1` reports a vault whose items it cannot list and exits with code 1
- A backup with a failed vault, item or file no longer reports success: it exits with code 2, records `FailureCount` in the manifest and does not prune older backups

## [1.0.0] - 2026-03-10

### Added
- `Backup-1Password.ps1` -- Automated vault export with hybrid AES-256 + CMS encryption
- `Restore-1Password.ps1` -- Decrypt and restore from encrypted backups (extract-only or full restore)
- `New-BackupCertificate.ps1` -- Self-signed Document Encryption certificate generation
- `Initialize-Credential.ps1` -- DPAPI-encrypted service account token storage
- `Install-ScheduledTask.ps1` -- Windows Task Scheduler setup for daily backups
- `Test-VaultCoverage.ps1` -- Audit which vaults the service account can access
- Hybrid encryption: streaming AES-256-CBC for data + CMS/PKCS#7 envelope for key material
- SHA-256 integrity sidecar files for each backup
- Configurable retention with timestamp-based pruning
- Secure temp file wiping (random overwrite before delete)
- Concurrency guard via named mutex
- Full setup guide, recovery runbook, and service account SOP

### Fixed
- PowerShell 5.1 compatibility: UTF-8 em dashes read as Windows-1252 smart quotes
- PowerShell 5.1 compatibility: `op whoami` duplicate JSON keys (`url`/`URL`)
- PowerShell 5.1 compatibility: `ConvertFrom-Json` array flattening
- PowerShell 5.1 compatibility: `.Count` on single `FileInfo` objects
- PowerShell 5.1 compatibility: `ProcessStartInfo.EnvironmentVariables` corruption
- StrictMode crash in restore `finally` block when decryption fails early
