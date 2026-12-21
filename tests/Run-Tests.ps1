<#
.SYNOPSIS
    Tests for the op helper, the vault export, the archive encryption and the zip check.
    Uses a fake op CLI (tests/fake-op.ps1). Runs on Windows PowerShell 5.1 and on
    PowerShell 7 (Windows, Linux, macOS). See CLAUDE.md for the command.
    ASCII only: Windows PowerShell reads this file as Windows-1252.
#>
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Security
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem

$onWindows = $env:OS -eq 'Windows_NT'
$scripts   = Join-Path (Split-Path $PSScriptRoot) 'scripts'

# Load only the functions of the scripts: the scripts themselves run a backup or a restore.
. (Join-Path $scripts 'OpCli.ps1')
foreach ($name in 'Backup-1Password.ps1', 'Restore-1Password.ps1') {
    $ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $scripts $name), [ref]$null, [ref]$null)
    foreach ($fn in $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $false)) {
        . ([scriptblock]::Create($fn.Extent.Text))
    }
}

$script:LogPath = $null
$script:Config  = [PSCustomObject]@{ RateLimitDelayMs = 1 }
$script:Results = @()

function Test-That {
    param([string]$Name, [scriptblock]$Check)
    $ok = $false; $detail = ''
    try { $ok = [bool](& $Check) } catch { $detail = " ($_)" }
    $script:Results += $ok
    '{0} {1}{2}' -f $(if ($ok) { 'PASS' } else { 'FAIL' }), $Name, $detail
}

function Test-Throws {
    param([scriptblock]$Action, [string]$Pattern)
    try { & $Action | Out-Null } catch { return "$_" -match $Pattern }
    return $false
}

# --- Work folder and fake op on PATH ----------------------------------------------

$work = Join-Path ([System.IO.Path]::GetTempPath()) "1pw_test_$([guid]::NewGuid().ToString('N'))"
$bin  = Join-Path $work 'bin'
$out  = Join-Path $work 'export'
New-Item -ItemType Directory -Path $bin, $out -Force | Out-Null

$psExe = (Get-Process -Id $PID).Path
$fake  = Join-Path $PSScriptRoot 'fake-op.ps1'
if ($onWindows) {
    Set-Content (Join-Path $bin 'op.cmd') "@`"$psExe`" -NoProfile -ExecutionPolicy Bypass -File `"$fake`" %*" -Encoding ASCII
}
else {
    Set-Content (Join-Path $bin 'op') "#!/bin/sh`nexec '$psExe' -NoProfile -File '$fake' `"`$@`""
    chmod +x (Join-Path $bin 'op')
}
$env:PATH = "$bin$([System.IO.Path]::PathSeparator)$env:PATH"

$cert = $null
try {
    # --- Invoke-OpCli -------------------------------------------------------------

    $quoteCases = [ordered]@{
        'abc'                 = 'abc'
        'C:\plain\'           = 'C:\plain\'
        ''                    = '""'
        'a b'                 = '"a b"'
        'a"b'                 = '"a\"b"'
        'a\"b'                = '"a\\\"b"'
        'C:\dir with space\'  = '"C:\dir with space\\"'
    }
    Test-That 'arguments are quoted by the Windows rules' {
        @($quoteCases.Keys | Where-Object { [BackerUpper.OpProcess]::Quote($_) -cne $quoteCases[$_] }).Count -eq 0
    }
    if (-not $onWindows) {
        # cmd.exe changes quotes on the way to the fake op, so this check is for sh only.
        Test-That 'arguments arrive unchanged at the process' {
            $sent = @($quoteCases.Keys) + '--flag=x y'
            $got  = (Invoke-OpCli (@('echo-args') + $sent)).Output | ConvertFrom-Json
            (Compare-Object $sent @($got) -CaseSensitive -SyncWindow 0) -eq $null
        }
    }
    Test-That 'large stderr does not block' {
        $r = Invoke-OpCli @('flood', 'x')
        $r.Output.Trim() -eq 'done' -and $r.Error.Length -eq 200000
    }
    Test-That 'stdout is read as UTF-8' {
        (Invoke-OpCli @('utf8', 'x')).Output.Trim() -ceq ('p' + [char]0xE4 + 'ss')
    }
    Test-That 'exit code is returned' { (Invoke-OpCli @('item', 'get', 'i2')).ExitCode -eq 1 }

    # --- Export-AllVaults ---------------------------------------------------------

    $m = Export-AllVaults -OutputPath $out 3>$null
    Test-That 'items exported'           { $m.TotalItems -eq 3 }
    Test-That 'documents exported'       { $m.TotalDocuments -eq 1 }
    Test-That 'attachments exported'     { $m.TotalAttachments -eq 1 }
    Test-That 'failures counted'         { $m.FailureCount -eq 2 }   # vault v2 list + item i2 get
    Test-That 'failed vault in manifest' { @($m.Vaults | Where-Object { $_.Id -eq 'v2' -and $_.FailureCount -eq 1 }).Count -eq 1 }
    Test-That 'attachment file written'  { Test-Path (Join-Path $out 'vaults/v1/attachments/i4/f1/a.txt') }
    Test-That 'document file written'    { Test-Path (Join-Path $out 'vaults/v1/documents/i3/Doc') }
    Test-That 'manifest file has count'  { (Get-Content (Join-Path $out 'manifest.json') -Raw | ConvertFrom-Json).FailureCount -eq 2 }

    # --- Archive encryption -------------------------------------------------------

    if ($onWindows) {
        # Same certificate type and store as New-BackupCertificate.ps1.
        $cert = New-SelfSignedCertificate -Subject 'CN=BackerUpper Test' -Type DocumentEncryptionCert `
            -KeyUsage KeyEncipherment, DataEncipherment -KeyAlgorithm RSA -KeyLength 2048 `
            -NotAfter (Get-Date).AddDays(1) -CertStoreLocation 'Cert:\CurrentUser\My'
    }
    else {
        $rsa = [System.Security.Cryptography.RSA]::Create(2048)
        $req = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
            'CN=BackerUpper Test', $rsa,
            [System.Security.Cryptography.HashAlgorithmName]::SHA256,
            [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
        $req.CertificateExtensions.Add(
            [System.Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new('KeyEncipherment, DataEncipherment', $false))
        $cert = $req.CreateSelfSigned([DateTimeOffset]::Now.AddDays(-1), [DateTimeOffset]::Now.AddDays(1))
    }

    $plain = Join-Path $work 'plain.bin'
    $enc   = Join-Path $work 'archive.cms'
    $dec   = Join-Path $work 'dec.bin'
    $data  = New-Object byte[] 200003   # not a multiple of the AES block or of the copy buffer
    (New-Object System.Random 1).NextBytes($data)
    [System.IO.File]::WriteAllBytes($plain, $data)
    $plainHash = (Get-FileHash $plain -Algorithm SHA256).Hash

    Protect-BackupFile -Path $plain -Destination $enc -Certificate $cert
    $good = [System.IO.File]::ReadAllBytes($enc)

    Test-That 'archive decrypts and the HMAC is valid' {
        (Unprotect-BackupFile -Path $enc -Destination $dec -Certificate $cert) -eq $true -and
            (Get-FileHash $dec -Algorithm SHA256).Hash -eq $plainHash
    }
    Test-That 'envelope content is AES-256' {
        $cms = New-Object System.Security.Cryptography.Pkcs.EnvelopedCms
        $len = [BitConverter]::ToInt32($good, 0)
        $envBlob = New-Object byte[] $len
        [Array]::Copy($good, 4, $envBlob, 0, $len)
        $cms.Decode($envBlob)
        $cms.ContentEncryptionAlgorithm.Oid.Value -eq '2.16.840.1.101.3.4.1.42'
    }
    Test-That 'manual decrypt steps of docs/RECOVERY.md work' {
        $len = [BitConverter]::ToInt32($good, 0)
        $envBlob = New-Object byte[] $len
        [Array]::Copy($good, 4, $envBlob, 0, $len)
        $cms = New-Object System.Security.Cryptography.Pkcs.EnvelopedCms
        $cms.Decode($envBlob)
        $certs = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2Collection
        $certs.Add($cert) | Out-Null
        $cms.Decrypt($certs)
        $km = $cms.ContentInfo.Content
        $all = $good; $start = 4 + $len; $end = $all.Length - 32
        $hmac = New-Object System.Security.Cryptography.HMACSHA256(, [byte[]]$km[48..79])
        $tag = $hmac.ComputeHash($all, 0, $end)
        $aes = [System.Security.Cryptography.Aes]::Create()
        $aes.Key = [byte[]]$km[0..31]
        $aes.IV = [byte[]]$km[32..47]
        $zipBytes = $aes.CreateDecryptor().TransformFinalBlock($all, $start, $end - $start)
        $km.Length -eq 80 -and
            [BitConverter]::ToString($tag) -eq [BitConverter]::ToString($all, $end, 32) -and
            [BitConverter]::ToString($zipBytes) -eq [BitConverter]::ToString($data)
    }
    foreach ($case in @(
            @{ Name = 'changed ciphertext is rejected'; Offset = [int]($good.Length / 2) },
            @{ Name = 'changed envelope is rejected';   Offset = 20 },
            @{ Name = 'changed HMAC is rejected';       Offset = $good.Length - 1 })) {
        $bad = [byte[]]$good.Clone()
        $bad[$case.Offset] = $bad[$case.Offset] -bxor 1
        [System.IO.File]::WriteAllBytes($enc, $bad)
        Test-That $case.Name {
            # A changed envelope can also fail in the CMS decode: each error is a rejection.
            Test-Throws { Unprotect-BackupFile -Path $enc -Destination $dec -Certificate $cert } '.'
        }
    }
    $bad = [byte[]]$good.Clone()
    $bad[[int]($good.Length / 2)] = $bad[[int]($good.Length / 2)] -bxor 1
    [System.IO.File]::WriteAllBytes($enc, $bad)
    Test-That 'the rejection names the HMAC' {
        Test-Throws { Unprotect-BackupFile -Path $enc -Destination $dec -Certificate $cert } 'HMAC'
    }
    $short = New-Object byte[] ($good.Length - 40)
    [Array]::Copy($good, $short, $short.Length)
    [System.IO.File]::WriteAllBytes($enc, $short)
    Test-That 'truncated archive is rejected' {
        Test-Throws { Unprotect-BackupFile -Path $enc -Destination $dec -Certificate $cert } 'HMAC'
    }

    # Legacy format of v1.1.0: 48 bytes of key material, no HMAC. Old backups must still restore.
    $aes = [System.Security.Cryptography.Aes]::Create()
    $aes.KeySize = 256
    $aes.GenerateKey(); $aes.GenerateIV()
    $km = New-Object byte[] 48
    [Array]::Copy($aes.Key, 0, $km, 0, 32)
    [Array]::Copy($aes.IV, 0, $km, 32, 16)
    $cms = New-Object System.Security.Cryptography.Pkcs.EnvelopedCms(
        (New-Object System.Security.Cryptography.Pkcs.ContentInfo(, $km)))
    $cms.Encrypt((New-Object System.Security.Cryptography.Pkcs.CmsRecipient($cert)))
    $envBytes = $cms.Encode()
    $body = $aes.CreateEncryptor().TransformFinalBlock($data, 0, $data.Length)
    [System.IO.File]::WriteAllBytes($enc, [byte[]]([BitConverter]::GetBytes([int]$envBytes.Length) + $envBytes + $body))
    Test-That 'legacy archive without HMAC still decrypts' {
        (Unprotect-BackupFile -Path $enc -Destination $dec -Certificate $cert) -eq $false -and
            (Get-FileHash $dec -Algorithm SHA256).Hash -eq $plainHash
    }

    # --- Assert-SafeZip -----------------------------------------------------------

    $dest = Join-Path $work 'restore'
    foreach ($z in @(@{ File = 'good.zip'; Entry = 'vaults/v1/vault.json' }, @{ File = 'evil.zip'; Entry = '../evil.txt' })) {
        $zip = [System.IO.Compression.ZipFile]::Open((Join-Path $work $z.File), 'Create')
        $null = $zip.CreateEntry($z.Entry)
        $zip.Dispose()
    }
    Test-That 'normal zip is accepted' {
        Assert-SafeZip -ZipPath (Join-Path $work 'good.zip') -Destination $dest; $true
    }
    Test-That 'zip entry outside the destination is rejected' {
        Test-Throws { Assert-SafeZip -ZipPath (Join-Path $work 'evil.zip') -Destination $dest } 'Zip-slip'
    }
}
finally {
    if ($cert -and $onWindows) {
        Remove-Item "Cert:\CurrentUser\My\$($cert.Thumbprint)" -DeleteKey -Force -ErrorAction SilentlyContinue
    }
    Remove-Item $work -Recurse -Force -ErrorAction SilentlyContinue
}

$failed = @($script:Results | Where-Object { -not $_ }).Count
"`n$($script:Results.Count - $failed) of $($script:Results.Count) checks passed"
if ($failed) { exit 1 }
