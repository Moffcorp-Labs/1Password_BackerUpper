# Fake 1Password CLI for tests/Run-Tests.ps1. Vault v2 and item i2 fail on purpose.
# ASCII only: Windows PowerShell reads this file as Windows-1252.
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$a = $args

function Get-OutFile { $a[[Array]::IndexOf($a, '--out-file') + 1] }
function Stop-Fake([string]$Message) { [Console]::Error.WriteLine($Message); exit 1 }

switch ("$($a[0]) $($a[1])") {
    '--version ' { '2.41.1' }
    'vault list' { '[{"id":"v1","name":"Good"},{"id":"v2","name":"Bad"}]' }
    'item list' {
        if ($env:OP_INCLUDE_ARCHIVE -ne 'true') { Stop-Fake 'archive not included' }
        if ($a[3] -ne 'v1') { Stop-Fake 'vault unavailable' }
        '[{"id":"i1","title":"Login","category":"LOGIN"},{"id":"i2","title":"Broken","category":"LOGIN"},{"id":"i3","title":"Doc","category":"DOCUMENT"},{"id":"i4","title":"With file","category":"LOGIN"}]'
    }
    'item get' {
        switch ($a[2]) {
            'i2'    { Stop-Fake 'item unavailable' }
            'i4'    { '{"id":"i4","title":"With file","category":"LOGIN","files":[{"id":"f1","name":"a.txt"}]}' }
            default { '{"id":"' + $a[2] + '","title":"x","category":"LOGIN"}' }
        }
    }
    'document get' { Set-Content -Path (Get-OutFile) -Value 'doc' }
    'read --force' {
        if ($a[-1] -ne 'op://v1/i4/f1') { Stop-Fake "bad reference $($a[-1])" }
        Set-Content -Path (Get-OutFile) -Value 'attachment'
    }
    # Helpers for the Invoke-OpCli tests
    'flood x' { [Console]::Error.Write('e' * 200000); 'done' }
    'utf8 x'  { 'p' + [char]0xE4 + 'ss' }
    default {
        if ($a[0] -eq 'echo-args') { ConvertTo-Json -Compress -InputObject @($a | Select-Object -Skip 1) }
        else { [Console]::Error.WriteLine("fake-op: unexpected: $a"); exit 64 }
    }
}
