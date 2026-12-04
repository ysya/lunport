param(
    [Parameter(Mandatory)][string] $PackageDirectory,
    [Parameter(Mandatory)][string] $Version
)

$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_OS -ne 'Windows') {
    throw 'Disposable GitHub runner required.'
}
$assetDir = (Resolve-Path $PackageDirectory).Path
$scratch = Join-Path $env:RUNNER_TEMP 'lunport-native-upgrade'
New-Item -ItemType Directory $scratch | Out-Null
$baselineVersions = @('2.2.0')
$env:LUNPORT_CANDIDATE_VERSION = $Version
$order = & node --input-type=module -e 'import {compareVersions} from "./scripts/beta-channel.mjs"; console.log(compareVersions(process.env.LUNPORT_CANDIDATE_VERSION, "2.3.0-2"))'
if ($LASTEXITCODE -ne 0) { throw 'Could not compare update versions.' }
if ([int] $order -gt 0) { $baselineVersions += '2.3.0-2' }

function Install-Package([string] $Program, [string] $Arguments, [int[]] $Success = @(0)) {
    $process = Start-Process -FilePath $Program -ArgumentList $Arguments -Wait -PassThru
    if ($process.ExitCode -notin $Success) { throw "$Program exited with $($process.ExitCode)." }
}

function Get-BaselineAsset([string] $Baseline, [string] $Name, [string] $Work) {
    & gh release download "v$Baseline" --repo $env:GITHUB_REPOSITORY --pattern $Name --dir $Work
    if ($LASTEXITCODE -ne 0) { throw "Could not download $Name." }
    $release = & gh api "repos/$env:GITHUB_REPOSITORY/releases/tags/v$Baseline" | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0) { throw "Could not inspect v$Baseline." }
    $asset = @($release.assets | Where-Object name -eq $Name)
    $path = Join-Path $Work $Name
    $hash = (Get-FileHash $path -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($asset.Count -ne 1 -or $asset[0].digest -ne "sha256:$hash") { throw "Published package digest mismatch: $Name." }
    return $path
}

function Confirm-Desktop([string] $Directory) {
    $binary = Get-Item (Join-Path $Directory 'lunport.exe')
    if ($binary.VersionInfo.ProductName -ne 'Lunport' -or $binary.VersionInfo.ProductVersion -ne $Version) {
        throw 'The installed executable does not have the expected product name and version.'
    }
    $helper = Join-Path $Directory 'lunport-cli.exe'
    $said = (& $helper connect 2>&1 | ForEach-Object { "$_" }) -join "`n"
    if ($LASTEXITCODE -ne 2 -or -not $said.Contains('usage: lunport connect <alias>')) { throw 'The installed console/desktop pair could not start.' }
}

function Get-MsiRegistration {
    @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall' |
        ForEach-Object { Get-ItemProperty $_.PSPath } | Where-Object { $_.DisplayName -eq 'Lunport' -and $_.WindowsInstaller -eq 1 })
}

$nsisKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\Lunport'
foreach ($baseline in $baselineVersions) {
    Write-Output "Verifying Windows upgrades from $baseline to $Version"
    $work = Join-Path $scratch $baseline
    New-Item -ItemType Directory $work | Out-Null
    $oldNsis = Get-BaselineAsset $baseline "Lunport_${baseline}_x64-setup.exe" $work
    $newNsis = Join-Path $assetDir "Lunport_${Version}_x64-setup.exe"
    $nsisDir = Join-Path $work 'nsis'
    Install-Package $oldNsis "/S /D=$nsisDir"
    if ((Get-ItemProperty $nsisKey).DisplayVersion -ne $baseline) { throw 'The baseline NSIS registration is incorrect.' }
    $nsisApp = Join-Path $nsisDir 'lunport.exe'
    $oldHash = (Get-FileHash $nsisApp -Algorithm SHA256).Hash
    Install-Package $newNsis '/P /UPDATE'
    if ((Get-ItemProperty $nsisKey).DisplayVersion -ne $Version) { throw 'The candidate NSIS registration is incorrect.' }
    if ((Get-FileHash $nsisApp -Algorithm SHA256).Hash -eq $oldHash) { throw 'NSIS did not replace the installed desktop.' }
    Confirm-Desktop $nsisDir
    Install-Package (Join-Path $nsisDir 'uninstall.exe') '/S'

    $oldMsi = Get-BaselineAsset $baseline "Lunport_${baseline}_x64_en-US.msi" $work
    $newMsi = Join-Path $assetDir "Lunport_${Version}_x64_en-US.msi"
    $msiDir = Join-Path $work 'msi'
    Install-Package 'msiexec.exe' ('/i "{0}" /qn /norestart INSTALLDIR="{1}"' -f $oldMsi, $msiDir)
    $oldProduct = @(Get-MsiRegistration)
    if ($oldProduct.Count -ne 1 -or -not $oldProduct[0].InstallLocation) {
        throw 'The baseline MSI did not register its installation directory.'
    }
    # AppSearch can select the path remembered by a previous installer.
    $oldDirectory = (Resolve-Path -LiteralPath $oldProduct[0].InstallLocation).Path.TrimEnd('\')
    $oldExecutable = Join-Path $oldDirectory 'lunport.exe'
    $oldHash = (Get-FileHash -LiteralPath $oldExecutable -Algorithm SHA256).Hash
    Write-Output "Baseline MSI directory: $oldDirectory"
    Install-Package 'msiexec.exe' ('/i "{0}" /passive /norestart' -f $newMsi) @(0, 3010)
    $newProduct = @(Get-MsiRegistration)
    if ($newProduct.Count -ne 1 -or $newProduct[0].PSChildName -eq $oldProduct[0].PSChildName) {
        throw 'MSI did not replace the product registration.'
    }
    if (-not $newProduct[0].InstallLocation) { throw 'The candidate MSI did not register its installation directory.' }
    $newDirectory = (Resolve-Path -LiteralPath $newProduct[0].InstallLocation).Path.TrimEnd('\')
    Write-Output "Candidate MSI directory: $newDirectory"
    if ($newDirectory -ne $oldDirectory) { throw 'MSI moved the existing installation.' }
    $newExecutable = Join-Path $newDirectory 'lunport.exe'
    if ((Get-FileHash -LiteralPath $newExecutable -Algorithm SHA256).Hash -eq $oldHash) {
        throw 'MSI did not replace the installed desktop.'
    }
    Confirm-Desktop $newDirectory
    Install-Package 'msiexec.exe' ('/x {0} /qn /norestart' -f $newProduct[0].PSChildName) @(0, 3010)
}
Write-Output 'Verified both Windows installer families from every baseline.'
# The console helper deliberately exits with 2 for its usage screen.
exit 0
