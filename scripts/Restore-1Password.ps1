#Requires -Version 5.1
<#
.SYNOPSIS
    Restores 1Password items from a CMS-encrypted BCDR backup archive.

.DESCRIPTION
    Verifies and decrypts a backup archive (AES-256-CBC + HMAC-SHA256, CMS key envelope)
    using the recovery certificate (.pfx), then optionally restores items to
    1Password vaults via the op CLI.

    This script supports two modes:
    - Extract only: Decrypt and extract for manual review (default).
    - Restore: Recreate items in 1Password (requires -Restore flag).

    IMPORTANT: The .pfx file and its password must be retrieved from the
    physical safe before running this script.

.PARAMETER ArchivePath
    Path to the .zip.cms encrypted backup file.

.PARAMETER PfxPath
    Path to the .pfx certificate file (private key, from physical safe).

.PARAMETER PfxPassword
    Password for the .pfx file. If not provided, you will be prompted interactively.

.PARAMETER OutputPath
    Directory to extract backup contents into. Default: .\restore_<timestamp>

.PARAMETER Restore
    Actually restore items to 1Password. Without this flag, only extracts.

.PARAMETER TargetVault
    Restore all items into a specific vault (useful for DR scenarios).
    If not specified, items restore to their original vaults.

.PARAMETER Force
    Skip interactive confirmation prompt (required for non-interactive/automated restores).

.EXAMPLE
    # Extract and review only (safe)
    .\Restore-1Password.ps1 -ArchivePath "C:\Backups\BCDR_1PW_20260309.zip.cms" -PfxPath ".\backup-key.pfx"

    # Full restore to original vaults
    .\Restore-1Password.ps1 -ArchivePath "C:\Backups\BCDR_1PW_20260309.zip.cms" -PfxPath ".\backup-key.pfx" -Restore

    # Restore to a single recovery vault, non-interactive
    .\Restore-1Password.ps1 -ArchivePath "..." -PfxPath "..." -Restore -TargetVault "DR-Recovery" -Force
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)]
    [string]$ArchivePath,

    [Parameter(Mandatory)]
    [string]$PfxPath,

    [Parameter()]
    [securestring]$PfxPassword,

    [Parameter()]
    [string]$OutputPath,

    [Parameter()]
    [switch]$Restore,

    [Parameter()]
    [string]$TargetVault,

    [Parameter()]
    [switch]$Force
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Security
Add-Type -AssemblyName System.IO.Compression.FileSystem

# --- Script state --------------------------------------------------------------

$script:RestoreTempDir = $null
$script:LogPath = $null
$script:CertImported = $false
$script:CertThumbprint = $null

# --- Secure Temp Cleanup ------------------------------------------------------

function Remove-SecureTemp {
    <#
    .NOTES
        Overwrites file contents with random data before deletion. On SSDs this
        is best-effort due to wear-leveling -- the real security boundary is the
        CMS encryption. The temp directory is the last line of defense.
    #>
    param(
        [Parameter(Mandatory)]
        [string]$Path
    )

    if (-not (Test-Path $Path)) { return }

    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        Get-ChildItem -Path $Path -Recurse -File -ErrorAction SilentlyContinue | ForEach-Object {
            try {
                if ($_.Length -gt 0) {
                    $bytes = [byte[]]::new($_.Length)
                    $rng.GetBytes($bytes)
                    [System.IO.File]::WriteAllBytes($_.FullName, $bytes)
                    [Array]::Clear($bytes, 0, $bytes.Length)
                }
            }
            catch {
                # Best-effort wipe -- continue even if individual file fails
            }
        }
    }
    finally {
        $rng.Dispose()
    }

    Remove-Item -Path $Path -Recurse -Force
}

# --- Logging -------------------------------------------------------------------

function Write-Log {
    param(
        [Parameter(Mandatory)]
        [string]$Message,

        [ValidateSet('INFO', 'WARN', 'ERROR')]
        [string]$Level = 'INFO'
    )

    $timestamp = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
    $entry = "$timestamp [$Level] $Message"

    if ($script:LogPath) {
        try { Add-Content -Path $script:LogPath -Value $entry -ErrorAction Stop }
        catch { Write-Warning "Log write failed: $_" }
    }

    switch ($Level) {
        'ERROR' { Write-Warning "[ERROR] $Message" }
        'WARN'  { Write-Warning $Message }
        default { Write-Verbose $entry }
    }
}

# --- op CLI helper -------------------------------------------------------------

# Shared op CLI helpers (Invoke-OpCli, ConvertFrom-JsonArray)
. (Join-Path $PSScriptRoot 'OpCli.ps1')

# --- JSON Transform for op item create -----------------------------------------

function ConvertTo-CreateTemplate {
    <#
    .SYNOPSIS
        Transforms an op item get export into a format compatible with op item create.
        Strips server-generated read-only fields that op rejects.
    #>
    param([string]$ItemJson)

    $item = $ItemJson | ConvertFrom-Json

    # Fields that op item create rejects (server-generated / read-only)
    $readOnlyProps = @('id', 'created_at', 'updated_at', 'last_edited_by',
                       'version', 'vault', 'additional_information')

    # Build a clean object
    $clean = [ordered]@{}
    foreach ($prop in $item.PSObject.Properties) {
        if ($readOnlyProps -contains $prop.Name) { continue }

        if ($prop.Name -eq 'fields' -and $prop.Value) {
            # Strip read-only field properties
            $cleanFields = @()
            foreach ($field in $prop.Value) {
                $cleanField = [ordered]@{}
                foreach ($fp in $field.PSObject.Properties) {
                    if (@('id', 'reference') -contains $fp.Name) { continue }
                    $cleanField[$fp.Name] = $fp.Value
                }
                $cleanFields += $cleanField
            }
            $clean['fields'] = $cleanFields
        }
        else {
            $clean[$prop.Name] = $prop.Value
        }
    }

    return ($clean | ConvertTo-Json -Depth 20)
}

# --- Archive decryption and validation -----------------------------------------

function Unprotect-BackupFile {
    <#
    .SYNOPSIS
        Verifies and decrypts an archive made by Backup-1Password.ps1.
        Returns $true when the archive has a valid HMAC, $false for a legacy
        archive (48-byte key material, no HMAC). Throws when the HMAC is wrong.

    .DESCRIPTION
        Format: [4-byte envelope length][CMS envelope][AES ciphertext][32-byte HMAC]
        The HMAC is checked before any byte is decrypted.
    #>
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$Destination,
        [Parameter(Mandatory)][System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate
    )

    $fsIn = $null; $fsOut = $null; $cs = $null; $aes = $null; $decryptor = $null; $hmac = $null
    $keyMaterial = $null; $aesKey = $null; $aesIV = $null; $macKey = $null
    try {
        $fsIn = [System.IO.File]::OpenRead([System.IO.Path]::GetFullPath($Path))

        $lenBytes = New-Object byte[] 4
        if ($fsIn.Read($lenBytes, 0, 4) -ne 4) { throw "File is too short. Not a BCDR archive." }
        $envelopeLen = [BitConverter]::ToInt32($lenBytes, 0)
        if ($envelopeLen -le 0 -or $envelopeLen -gt 32KB -or $envelopeLen -gt ($fsIn.Length - 4)) {
            throw "Invalid envelope length: $envelopeLen. File may be corrupt or not a BCDR archive."
        }

        # Decrypt the CMS envelope to recover the keys
        $envelopeBytes = New-Object byte[] $envelopeLen
        if ($fsIn.Read($envelopeBytes, 0, $envelopeLen) -ne $envelopeLen) { throw "Archive is truncated." }
        $cms = New-Object System.Security.Cryptography.Pkcs.EnvelopedCms
        $cms.Decode($envelopeBytes)
        $certCollection = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2Collection
        $certCollection.Add($Certificate) | Out-Null
        $cms.Decrypt($certCollection)
        $keyMaterial = $cms.ContentInfo.Content

        $cipherStart = 4 + $envelopeLen
        $cipherEnd = $fsIn.Length
        $buffer = New-Object byte[] 81920
        $authenticated = $false

        if ($keyMaterial.Length -eq 80) {
            $cipherEnd -= 32
            if ($cipherEnd -lt $cipherStart) { throw "Archive is truncated." }

            $macKey = New-Object byte[] 32
            [Array]::Copy($keyMaterial, 48, $macKey, 0, 32)
            $hmac = New-Object System.Security.Cryptography.HMACSHA256(, $macKey)

            $fsIn.Position = 0
            $remaining = $cipherEnd
            while ($remaining -gt 0) {
                $read = $fsIn.Read($buffer, 0, [Math]::Min([long]$buffer.Length, $remaining))
                if ($read -le 0) { throw "Archive is truncated." }
                $null = $hmac.TransformBlock($buffer, 0, $read, $null, 0)
                $remaining -= $read
            }
            $null = $hmac.TransformFinalBlock($buffer, 0, 0)
            $expected = $hmac.Hash

            $actual = New-Object byte[] 32
            if ($fsIn.Read($actual, 0, 32) -ne 32) { throw "Archive is truncated." }
            $diff = 0
            for ($i = 0; $i -lt 32; $i++) { $diff = $diff -bor ($expected[$i] -bxor $actual[$i]) }
            if ($diff -ne 0) {
                throw "Archive failed the HMAC check: it was changed or damaged after the backup. Nothing was decrypted."
            }
            $authenticated = $true
        }
        elseif ($keyMaterial.Length -ne 48) {
            throw "Invalid key material length: $($keyMaterial.Length). Expected 48 or 80 bytes."
        }

        $aesKey = New-Object byte[] 32
        $aesIV = New-Object byte[] 16
        [Array]::Copy($keyMaterial, 0, $aesKey, 0, 32)
        [Array]::Copy($keyMaterial, 32, $aesIV, 0, 16)

        $aes = [System.Security.Cryptography.Aes]::Create()
        $aes.KeySize = 256
        $aes.Mode = [System.Security.Cryptography.CipherMode]::CBC
        $aes.Padding = [System.Security.Cryptography.PaddingMode]::PKCS7
        $aes.Key = $aesKey
        $aes.IV = $aesIV

        # Write-mode CryptoStream: the read stops at $cipherEnd, before the HMAC.
        $decryptor = $aes.CreateDecryptor()
        $fsOut = [System.IO.File]::Create($Destination)
        $cs = New-Object System.Security.Cryptography.CryptoStream($fsOut, $decryptor, [System.Security.Cryptography.CryptoStreamMode]::Write)
        $fsIn.Position = $cipherStart
        $remaining = $cipherEnd - $cipherStart
        while ($remaining -gt 0) {
            $read = $fsIn.Read($buffer, 0, [Math]::Min([long]$buffer.Length, $remaining))
            if ($read -le 0) { throw "Archive is truncated." }
            $cs.Write($buffer, 0, $read)
            $remaining -= $read
        }
        $cs.FlushFinalBlock()

        return $authenticated
    }
    finally {
        if ($cs) { $cs.Dispose() }
        if ($fsOut) { $fsOut.Dispose() }
        if ($fsIn) { $fsIn.Dispose() }
        if ($decryptor) { $decryptor.Dispose() }
        if ($hmac) { $hmac.Dispose() }
        if ($aes) { $aes.Dispose() }
        # Zero key material
        foreach ($k in @($keyMaterial, $aesKey, $aesIV, $macKey)) {
            if ($k) { [Array]::Clear($k, 0, $k.Length) }
        }
    }
}

function Assert-SafeZip {
    <#
    .SYNOPSIS
        Throws when a zip entry would extract outside the destination (zip-slip).
        Runs before extraction: a check after it cannot see a file that escaped.
    #>
    param(
        [Parameter(Mandatory)][string]$ZipPath,
        [Parameter(Mandatory)][string]$Destination
    )

    $sep  = [System.IO.Path]::DirectorySeparatorChar
    $root = [System.IO.Path]::GetFullPath($Destination).TrimEnd($sep) + $sep
    $zip  = [System.IO.Compression.ZipFile]::OpenRead($ZipPath)
    try {
        foreach ($entry in $zip.Entries) {
            $target = [System.IO.Path]::GetFullPath([System.IO.Path]::Combine($root, $entry.FullName))
            if (-not $target.StartsWith($root, [System.StringComparison]::OrdinalIgnoreCase)) {
                throw "Zip-slip detected: entry '$($entry.FullName)' resolves outside the output directory. Archive may be tampered."
            }
        }
    }
    finally {
        $zip.Dispose()
    }
}

# --- Validation ----------------------------------------------------------------

if (-not (Test-Path $ArchivePath)) {
    throw "Archive not found: $ArchivePath"
}
if (-not (Test-Path $PfxPath)) {
    throw "PFX certificate not found: $PfxPath"
}

# Prompt for PFX password if not provided
if (-not $PfxPassword) {
    if (-not [Environment]::UserInteractive) {
        throw "PfxPassword is required in non-interactive mode."
    }
    $PfxPassword = Read-Host -AsSecureString "PFX Password"
}

if (-not $OutputPath) {
    $OutputPath = Join-Path (Get-Location) "restore_$(Get-Date -Format 'yyyyMMdd_HHmmss')"
}
New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null

# Lock down output directory to current user only (contains decrypted secrets)
try {
    $acl = Get-Acl $OutputPath
    $acl.SetAccessRuleProtection($true, $false)  # Disable inheritance, remove inherited rules
    $rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
        [System.Security.Principal.WindowsIdentity]::GetCurrent().Name,
        'FullControl',
        'ContainerInherit,ObjectInherit',
        'None',
        'Allow'
    )
    $acl.AddAccessRule($rule)
    Set-Acl -Path $OutputPath -AclObject $acl
}
catch {
    Write-Warning "Could not restrict ACL on output directory. Ensure only authorized users can access: $OutputPath"
}

# Set up restore log
$script:LogPath = Join-Path $OutputPath "restore_$(Get-Date -Format 'yyyyMMdd_HHmmss').log"

# Create a secure temp directory for intermediate files
$script:RestoreTempDir = Join-Path ([System.IO.Path]::GetTempPath()) "1pw_restore_$([guid]::NewGuid().ToString('N'))"
New-Item -ItemType Directory -Path $script:RestoreTempDir -Force | Out-Null

$exitCode = 0
try {
    # --- Load Certificate ------------------------------------------------------

    Write-Host "`n1Password BCDR -- Restore" -ForegroundColor Cyan
    Write-Host ("=" * 50)
    Write-Log "=== 1Password BCDR Restore Started ==="

    Write-Host "Loading certificate from PFX..."
    $pfxFullPath = [System.IO.Path]::GetFullPath($PfxPath)
    try {
        $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2(
            $pfxFullPath,
            $PfxPassword,
            [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::Exportable
        )
    }
    catch {
        throw "Failed to load PFX. Check the file and password. Error: $_"
    }
    Write-Host "  Certificate: $($cert.Subject)" -ForegroundColor Green
    Write-Host "  Thumbprint : $($cert.Thumbprint)"
    Write-Log "Certificate loaded: $($cert.Subject) ($($cert.Thumbprint))"

    # .NET Framework's EnvelopedCms.Decrypt() uses the legacy CAPI layer which
    # cannot access private keys loaded directly from PFX into memory. The cert
    # must be in a Windows certificate store for CAPI to find the private key.
    # Import temporarily; cleaned up in the finally block.
    $script:CertThumbprint = $cert.Thumbprint
    $store = New-Object System.Security.Cryptography.X509Certificates.X509Store('My', 'CurrentUser')
    try {
        $store.Open('ReadWrite')
        $store.Add($cert)
        $script:CertImported = $true
        Write-Log "Certificate temporarily imported to CurrentUser\My for CAPI decryption"
    }
    finally {
        $store.Close()
    }

    # --- Decrypt (hybrid AES+CMS) ---------------------------------------------

    $zipPath = Join-Path $script:RestoreTempDir "backup.zip"

    Write-Host "Decrypting archive..."
    Write-Log "Decrypting: $ArchivePath"

    # The sidecar hash finds a damaged file. It is not a tamper check.
    $sidecar = "$ArchivePath.sha256"
    if (Test-Path $sidecar) {
        $expectedHash = ((Get-Content $sidecar -Raw) -split '\s+')[0]
        if ((Get-FileHash -Path $ArchivePath -Algorithm SHA256).Hash -ne $expectedHash) {
            throw "Archive does not match its .sha256 file. The file is damaged or changed."
        }
        Write-Log "SHA-256 sidecar verified"
    }

    $authenticated = Unprotect-BackupFile -Path $ArchivePath -Destination $zipPath -Certificate $cert
    if ($authenticated) {
        Write-Host "  HMAC verified. Decryption successful." -ForegroundColor Green
        Write-Log "HMAC verified, decryption successful"
    }
    else {
        Write-Log "Legacy archive (v1.1.0 or older): it has no HMAC, so a changed archive cannot be detected." -Level WARN
        Write-Host "  Decryption successful (legacy archive, no HMAC)." -ForegroundColor Yellow
    }

    # --- Extract ---------------------------------------------------------------

    Write-Host "Extracting to: $OutputPath"
    Write-Log "Extracting to: $OutputPath"
    Assert-SafeZip -ZipPath $zipPath -Destination $OutputPath
    Expand-Archive -Path $zipPath -DestinationPath $OutputPath -Force

    # --- Read Manifest ---------------------------------------------------------

    $manifestPath = Join-Path $OutputPath 'manifest.json'
    if (-not (Test-Path $manifestPath)) {
        throw "Manifest not found in backup. Archive may be corrupt."
    }

    $manifest = Get-Content $manifestPath -Raw -Encoding UTF8 | ConvertFrom-Json

    Write-Host "`nBackup Details:" -ForegroundColor Green
    Write-Host "  Timestamp : $($manifest.BackupTimestamp)"
    Write-Host "  Source    : $($manifest.HostName)"
    Write-Host "  Vaults    : $($manifest.VaultCount)"
    Write-Host "  Items     : $($manifest.TotalItems)"
    Write-Host "  Documents : $($manifest.TotalDocuments)"
    Write-Host ""
    Write-Log "Backup: $($manifest.BackupTimestamp) from $($manifest.HostName) -- $($manifest.VaultCount) vaults, $($manifest.TotalItems) items"

    if ($manifest.PSObject.Properties['FailureCount'] -and $manifest.FailureCount -gt 0) {
        Write-Host "  WARNING: this backup is INCOMPLETE: $($manifest.FailureCount) export failure(s)." -ForegroundColor Red
        Write-Log "Backup is incomplete: $($manifest.FailureCount) export failure(s)" -Level WARN
    }

    foreach ($v in $manifest.Vaults) {
        Write-Host "  [$($v.Name)] $($v.ItemCount) items, $($v.DocumentCount) documents"
    }

    # --- Extract Only Mode -----------------------------------------------------

    if (-not $Restore) {
        Write-Host "`nExtraction complete. Files available at:" -ForegroundColor Green
        Write-Host "  $OutputPath"
        Write-Host "`nTo restore items to 1Password, re-run with -Restore flag."
        Write-Host "Review the extracted JSON files first to verify backup integrity."
        Write-Log "Extract-only mode complete"
        # Fall through to finally for cleanup
    }

    # --- Restore Mode ---------------------------------------------------------

    if ($Restore) {
        Write-Host "`nRESTORE MODE" -ForegroundColor Red
        Write-Host "This will create items in 1Password." -ForegroundColor Red

        $opCmd = Get-Command 'op' -ErrorAction SilentlyContinue
        if (-not $opCmd) {
            throw "1Password CLI (op) not found. Required for restore."
        }

        # Verify authentication
        $whoami = Invoke-OpCli @('whoami')
        if ($whoami.ExitCode -ne 0) {
            throw "op CLI not authenticated. Sign in first: op signin"
        }

        # Confirm
        if (-not $Force) {
            if (-not [Environment]::UserInteractive) {
                throw "Cannot prompt for confirmation in non-interactive mode. Use -Force."
            }
            $confirm = Read-Host "`nProceed with restore? (type YES to confirm)"
            if ($confirm -ne 'YES') {
                Write-Host "Restore cancelled." -ForegroundColor Yellow
                Write-Log "Restore cancelled by user"
                # Fall through to finally
                $Restore = $false
            }
        }
    }

    if ($Restore) {
        # Cache vault list (one API call instead of N)
        $vaultListResult = Invoke-OpCli @('vault', 'list', '--format', 'json')
        if ($vaultListResult.ExitCode -ne 0) {
            # With no list, each vault looks absent and is created a second time.
            throw "Failed to list vaults: $($vaultListResult.Error)"
        }
        $existingVaults = ConvertFrom-JsonArray -Json $vaultListResult.Output

        $vaultsDir = Join-Path $OutputPath 'vaults'
        $restored = 0
        $failed = 0

        foreach ($vaultDir in (Get-ChildItem -Path $vaultsDir -Directory)) {
            $vaultMeta = Get-Content (Join-Path $vaultDir.FullName 'vault.json') -Raw -Encoding UTF8 | ConvertFrom-Json
            $vaultTarget = $vaultMeta.name
            if ($TargetVault) { $vaultTarget = $TargetVault }

            Write-Host "`nRestoring vault: $($vaultMeta.name) -> $vaultTarget" -ForegroundColor Cyan
            Write-Log "Restoring vault: $($vaultMeta.name) -> $vaultTarget"

            # Check if target vault exists (from cache)
            $matchedVault = $existingVaults | Where-Object { $_.name -eq $vaultTarget }

            if (-not $matchedVault) {
                Write-Host "  Creating vault: $vaultTarget"
                $createResult = Invoke-OpCli @('vault', 'create', $vaultTarget, '--format', 'json')
                if ($createResult.ExitCode -ne 0) {
                    Write-Host "  ERROR: Failed to create vault '$vaultTarget'. Skipping." -ForegroundColor Red
                    Write-Log "ERROR: Failed to create vault '$vaultTarget': $($createResult.Error)" -Level ERROR
                    $failed++
                    continue
                }
                # Add to cache
                $existingVaults += ConvertFrom-JsonArray -Json $createResult.Output
            }

            # Restore items
            $itemsDir = Join-Path $vaultDir.FullName 'items'
            if (-not (Test-Path $itemsDir)) { continue }

            foreach ($itemFile in (Get-ChildItem -Path $itemsDir -Filter '*.json')) {
                $templateFile = $null
                try {
                    $itemJson = Get-Content $itemFile.FullName -Raw -Encoding UTF8
                    $item = $itemJson | ConvertFrom-Json

                    # Documents need special handling
                    if ($item.category -eq 'DOCUMENT') {
                        $docDir = Join-Path $vaultDir.FullName "documents\$($item.id)"
                        if (Test-Path $docDir) {
                            $docFile = Get-ChildItem -Path $docDir -File | Select-Object -First 1
                            if ($docFile) {
                                $docResult = Invoke-OpCli @('document', 'create', $docFile.FullName, '--vault', $vaultTarget, '--title', $item.title)
                                if ($docResult.ExitCode -eq 0) {
                                    $restored++
                                    Write-Host "  + [DOC] $($item.title)" -ForegroundColor Gray
                                    Write-Log "Restored: [DOC] $($item.title)"
                                }
                                else {
                                    Write-Host "  ! [DOC] $($item.title) -- failed" -ForegroundColor Yellow
                                    Write-Log "FAILED: [DOC] $($item.title): $($docResult.Error)" -Level WARN
                                    $failed++
                                }
                            }
                        }
                        continue
                    }

                    # Transform export JSON to create-compatible template
                    $cleanJson = ConvertTo-CreateTemplate -ItemJson $itemJson
                    $templateFile = Join-Path $script:RestoreTempDir "item_$([guid]::NewGuid().ToString('N')).json"
                    $cleanJson | Set-Content $templateFile -Encoding UTF8

                    $createResult = Invoke-OpCli @('item', 'create', '--vault', $vaultTarget, '--template', $templateFile)
                    if ($createResult.ExitCode -eq 0) {
                        $restored++
                        Write-Host "  + [$($item.category)] $($item.title)" -ForegroundColor Gray
                        Write-Log "Restored: [$($item.category)] $($item.title)"
                    }
                    else {
                        Write-Host "  ! [$($item.category)] $($item.title) -- failed" -ForegroundColor Yellow
                        Write-Log "FAILED: [$($item.category)] $($item.title): $($createResult.Error)" -Level WARN
                        $failed++
                    }
                }
                catch {
                    Write-Host "  ! Error restoring $($itemFile.Name): $_" -ForegroundColor Yellow
                    Write-Log "FAILED: $($itemFile.Name): $_" -Level WARN
                    $failed++
                }
                finally {
                    if ($templateFile -and (Test-Path $templateFile -ErrorAction SilentlyContinue)) {
                        Remove-Item $templateFile -Force -ErrorAction SilentlyContinue
                    }
                }
            }
        }

        # Summary
        Write-Host ""
        Write-Host ("=" * 50) -ForegroundColor Cyan
        Write-Host "Restore Complete" -ForegroundColor Green
        Write-Host "  Restored : $restored"
        Write-Host "  Failed   : $failed"
        Write-Host "  Source   : $ArchivePath"
        Write-Host "  Log      : $($script:LogPath)"
        Write-Host ""
        Write-Log "=== Restore Complete: $restored restored, $failed failed ==="

        if ($failed -gt 0) {
            Write-Host "Some items failed to restore. Review the log and manually" -ForegroundColor Yellow
            Write-Host "import failed items from the extracted JSON in: $OutputPath" -ForegroundColor Yellow
            $exitCode = 1
        }
    }

    Write-Host "`nIMPORTANT: Securely delete the extracted backup and PFX when done:" -ForegroundColor Red
    Write-Host "  Remove-Item -Path '$OutputPath' -Recurse -Force"
    Write-Host ""
}
catch {
    $exitCode = 1
    Write-Log "FATAL: $($_.Exception.Message)" -Level ERROR
    Write-Host "ERROR: $($_.Exception.Message)" -ForegroundColor Red
}
finally {
    # Remove temporarily imported certificate from the user store
    if ($script:CertImported -and $script:CertThumbprint) {
        try {
            $store = New-Object System.Security.Cryptography.X509Certificates.X509Store('My', 'CurrentUser')
            $store.Open('ReadWrite')
            $found = $store.Certificates | Where-Object { $_.Thumbprint -eq $script:CertThumbprint }
            if ($found) {
                foreach ($c in $found) { $store.Remove($c) }
                Write-Log "Removed temporary certificate from CurrentUser\My store"
            }
            $store.Close()
        }
        catch {
            Write-Warning "Could not remove temporary certificate from store. Manually remove thumbprint $($script:CertThumbprint) from Cert:\CurrentUser\My"
        }
    }

    # Securely wipe temp directory (contains decrypted zip + any template files)
    if ($script:RestoreTempDir -and (Test-Path $script:RestoreTempDir -ErrorAction SilentlyContinue)) {
        try { Remove-SecureTemp -Path $script:RestoreTempDir }
        catch { Remove-Item -Path $script:RestoreTempDir -Recurse -Force -ErrorAction SilentlyContinue }
    }
}

exit $exitCode
