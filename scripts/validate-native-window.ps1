# Run on the isolated interactive desktop of the Windows test runner.
param([Parameter(Mandatory)][string]$Desktop)
$ErrorActionPreference = "Stop"
$out = Join-Path ([System.IO.Path]::GetTempPath()) ([System.IO.Path]::GetRandomFileName())
$err = "$out.err"
$process = Start-Process -FilePath $Desktop -ArgumentList "--smoke-system-hotkey" -PassThru -RedirectStandardOutput $out -RedirectStandardError $err
try {
    $deadline = [DateTime]::UtcNow.AddSeconds(30)
    $ready = $false
    while (-not $process.HasExited -and [DateTime]::UtcNow -lt $deadline) {
        if (Select-String -Quiet -Path $out -SimpleMatch "Waiting for the global quick-connect shortcut.") {
            $ready = $true
            break
        }
        Start-Sleep -Milliseconds 100
    }
    if (-not $ready) { throw "The Windows shortcut did not become ready." }
    $shell = New-Object -ComObject WScript.Shell
    $shell.SendKeys("^%k")
    if (-not $process.WaitForExit(25000)) { throw "The shortcut and tray window checks did not finish." }
    if ($process.ExitCode -ne 0 -or
        -not (Select-String -Quiet -Path $out -SimpleMatch "global shortcut opened Quick connect in Workspace") -or
        -not (Select-String -Quiet -Path $out -SimpleMatch "reopening the same Connections window")) {
        throw "The native Windows window verification failed."
    }
    Get-Content $out
} finally {
    if (-not $process.HasExited) { $process.Kill(); $process.WaitForExit() }
    Get-Content $err
    Remove-Item -LiteralPath $out, $err -ErrorAction SilentlyContinue
}
