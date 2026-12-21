# 1Password BackerUpper

Data label: internal
Vault: none. The repo holds no secrets and no `op://` references.
Linear: none.

- PowerShell scripts for Windows. They must run on PowerShell 5.1 and 7.
- Test: `docker run --rm -v "$PWD":/repo -w /repo mcr.microsoft.com/powershell:lts-debian-12 pwsh -NoProfile -File tests/Run-Tests.ps1`
- The test uses a fake `op`. CI (`.github/workflows/test.yml`) runs it on Linux and on Windows with PowerShell 5.1 and 7.
- Not covered by a test: the certificate store flow, the scheduled task, DPAPI and a real 1Password account.
- Keep `scripts/*.ps1` and `tests/*.ps1` ASCII only: Windows PowerShell reads a file with no BOM as Windows-1252.
