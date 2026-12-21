# 1Password BackerUpper

Data label: internal
Vault: none. The repo holds no secrets and no `op://` references.
Linear: none.

- PowerShell scripts for Windows. They must run on PowerShell 5.1 and 7.
- Test: `docker run --rm -v "$PWD":/repo -w /repo mcr.microsoft.com/powershell:lts-debian-12 pwsh -NoProfile -File tests/Test-Export.ps1`
- The test uses a fake `op`. It does not cover the certificate, encryption or scheduled-task code: those need Windows.
