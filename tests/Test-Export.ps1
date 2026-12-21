<#
.SYNOPSIS
    Checks Export-AllVaults against a fake op CLI (tests/fake-op, a bash script).
    Runs on Linux or macOS with PowerShell 7. See CLAUDE.md for the command.
#>
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Load only the functions of the backup script: the script itself runs a backup when called.
$ast = [System.Management.Automation.Language.Parser]::ParseFile(
    (Join-Path $PSScriptRoot '../scripts/Backup-1Password.ps1'), [ref]$null, [ref]$null)
foreach ($fn in $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $false)) {
    . ([scriptblock]::Create($fn.Extent.Text))
}

$work = Join-Path ([System.IO.Path]::GetTempPath()) "1pw_test_$([guid]::NewGuid().ToString('N'))"
$bin  = Join-Path $work 'bin'
$out  = Join-Path $work 'export'
New-Item -ItemType Directory -Path $bin, $out -Force | Out-Null
Copy-Item (Join-Path $PSScriptRoot 'fake-op') (Join-Path $bin 'op')
chmod +x (Join-Path $bin 'op')
$env:PATH = "$bin$([System.IO.Path]::PathSeparator)$env:PATH"

$script:LogPath = $null
$script:Config  = [PSCustomObject]@{ RateLimitDelayMs = 1 }

$m = Export-AllVaults -OutputPath $out 3>$null

$checks = [ordered]@{
    'items exported'           = $m.TotalItems -eq 3
    'documents exported'       = $m.TotalDocuments -eq 1
    'attachments exported'     = $m.TotalAttachments -eq 1
    'failures counted'         = $m.FailureCount -eq 2   # vault v2 list + item i2 get
    'failed vault in manifest' = @($m.Vaults | Where-Object { $_.Id -eq 'v2' -and $_.FailureCount -eq 1 }).Count -eq 1
    'attachment file written'  = Test-Path (Join-Path $out 'vaults/v1/attachments/i4/f1/a.txt')
    'document file written'    = Test-Path (Join-Path $out 'vaults/v1/documents/i3/Doc')
    'manifest file has count'  = (Get-Content (Join-Path $out 'manifest.json') -Raw | ConvertFrom-Json).FailureCount -eq 2
}

Remove-Item $work -Recurse -Force
$failed = @($checks.GetEnumerator() | Where-Object { -not $_.Value })
$checks.GetEnumerator() | ForEach-Object { '{0} {1}' -f $(if ($_.Value) { 'PASS' } else { 'FAIL' }), $_.Key }
if ($failed.Count) { exit 1 }
