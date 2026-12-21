#Requires -Version 5.1
<#
.SYNOPSIS
    Shared op CLI helpers. Dot-source this file: . (Join-Path $PSScriptRoot 'OpCli.ps1')
#>

if (-not ('BackerUpper.OpProcess' -as [type])) {
    # C# and not PowerShell: stderr must be read on a second thread, and a
    # PowerShell script block cannot run on a thread that has no runspace.
    Add-Type -TypeDefinition @'
using System;
using System.Diagnostics;
using System.Text;
using System.Threading;

namespace BackerUpper
{
    public static class OpProcess
    {
        // Windows command-line quoting rules (CommandLineToArgvW).
        // .NET parses ProcessStartInfo.Arguments with the same rules on every OS.
        public static string Quote(string arg)
        {
            if (arg.Length > 0 && arg.IndexOfAny(new[] { ' ', '\t', '\n', '\v', '"' }) < 0) return arg;
            var sb = new StringBuilder("\"");
            int slashes = 0;
            foreach (char c in arg)
            {
                if (c == '\\') { slashes++; continue; }
                sb.Append('\\', c == '"' ? slashes * 2 + 1 : slashes);
                sb.Append(c);
                slashes = 0;
            }
            sb.Append('\\', slashes * 2).Append('"');
            return sb.ToString();
        }

        // Returns { stdout, stderr, exit code }.
        public static string[] Run(string fileName, string[] args)
        {
            var psi = new ProcessStartInfo
            {
                FileName = fileName,
                Arguments = string.Join(" ", Array.ConvertAll(args, Quote)),
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true,
                // op writes UTF-8. The default on Windows PowerShell is the OEM code
                // page, which corrupts each non-ASCII character in the backup.
                StandardOutputEncoding = new UTF8Encoding(false),
                StandardErrorEncoding = new UTF8Encoding(false)
            };
            // Do NOT touch psi.EnvironmentVariables: on .NET Framework that copies the
            // environment into a case-insensitive dictionary and can throw on duplicate
            // names. The child inherits OP_SERVICE_ACCOUNT_TOKEN from this process.
            using (var p = Process.Start(psi))
            {
                string err = null;
                // A sequential read of stdout then stderr blocks when op fills the stderr pipe.
                var t = new Thread(() => { err = p.StandardError.ReadToEnd(); });
                t.Start();
                string output = p.StandardOutput.ReadToEnd();
                t.Join();
                p.WaitForExit();
                return new[] { output, err, p.ExitCode.ToString() };
            }
        }
    }
}
'@
}

$script:OpExePath = $null

function Invoke-OpCli {
    <#
    .SYNOPSIS
        Runs an op CLI command and returns Output (stdout), Error (stderr) and ExitCode.
    #>
    param(
        [Parameter(Mandatory)]
        [AllowEmptyString()]   # an item title can be empty
        [string[]]$Arguments
    )

    if (-not $script:OpExePath) {
        # Full path from PATH: a bare 'op' also searches the current directory.
        $cmd = Get-Command 'op' -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if (-not $cmd) {
            throw "1Password CLI (op) not found in PATH. Install: https://1password.com/downloads/command-line/"
        }
        $script:OpExePath = $cmd.Source
    }

    $r = [BackerUpper.OpProcess]::Run($script:OpExePath, $Arguments)
    return [PSCustomObject]@{
        Output   = $r[0]
        Error    = $r[1]
        ExitCode = [int]$r[2]
    }
}

function ConvertFrom-JsonArray {
    <#
    .SYNOPSIS
        Parses JSON and always returns a flat array.
        Works around PS 5.1 ConvertFrom-Json which outputs a JSON array as a
        single pipeline object instead of enumerating elements.
    #>
    param([Parameter(Mandatory)][string]$Json)

    $parsed = $Json | ConvertFrom-Json
    if ($null -eq $parsed) { return ,@() }
    if ($parsed -is [Array]) { return ,$parsed }
    return ,@($parsed)
}
