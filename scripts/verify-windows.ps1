# Run from a normal Windows PowerShell or PowerShell 7 terminal.
[CmdletBinding()]
param([switch]$ExternalHttps, [ValidateRange(2,86400)][int]$LifecycleSeconds = 5)

$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') { throw 'This check requires native Windows.' }
Push-Location (Join-Path $PSScriptRoot '..')
try {
    $log = Join-Path ([IO.Path]::GetTempPath()) ("runward-{0}.log" -f [guid]::NewGuid())
    function Write-Report([string]$Line) {
        $Line | Tee-Object -FilePath $log -Append
    }
    function Invoke-Check([string]$Program, [string[]]$Arguments) {
        Write-Report "> $Program $($Arguments -join ' ')"
        # Cargo writes progress to stderr even on success in Windows PowerShell.
        $ErrorActionPreference = 'Continue'
        & $Program @Arguments 2>&1 | ForEach-Object { "$_" } | Tee-Object -FilePath $log -Append
        $code = $LASTEXITCODE
        Write-Report "Exit code $code"
        if ($code -ne 0) { throw "$Program failed ($code)" }
    }

    Write-Report "Windows $([Environment]::OSVersion.Version) $env:PROCESSOR_ARCHITECTURE"
    Invoke-Check git @('rev-parse', 'HEAD')
    Invoke-Check git @('status', '--short', '--untracked-files=no')
    Invoke-Check rustc @('-Vv')
    Invoke-Check cargo @('test', '--locked')
    Invoke-Check cargo @('test', '--locked', '--all-features')
    Invoke-Check cargo @('test', '--locked', '--release', '--test', 'windows_proof', '--', '--ignored')
    Invoke-Check cargo @('build', '--locked', '--release', '--example', 'worker', '--example', 'native')
    $native = @('run', '--locked', '--release', '--example', 'native')
    $native += @('--', "--lifecycle=$LifecycleSeconds")
    if ($ExternalHttps) { $native += '--external-https' }
    Invoke-Check cargo $native
    Invoke-Check cargo @('run', '--locked', '--release', '--example', 'measure')
    if ($ExternalHttps) { Write-Report 'External HTTPS CONNECT checks passed.' }
    Write-Report 'Completed Windows checks including native offline execution and local HTTP host proxy enforcement.'
}
catch {
    Write-Report "STOPPED: $($_.Exception.Message)"
    throw
}
finally {
    Pop-Location
    Write-Host "Report: $log"
}
