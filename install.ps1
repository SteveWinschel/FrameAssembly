# FrameAssembly Windows Installer (https://frameassembly-lang.dev/)
param(
    [string]$Version = $env:FRAMEASSEMBLY_VERSION,
    [string]$InstallDir = '',
    [string]$OfflineArchive = '',
    [string]$ChecksumsFile = '',
    [switch]$DryRun,
    [Alias('h')][switch]$Help
)
$ErrorActionPreference = 'Stop'
function Info([string]$M) { Write-Host "[FrameAssembly] $M" -ForegroundColor Cyan }
function Ok([string]$M)   { Write-Host "[FrameAssembly] $M" -ForegroundColor Green }

if ($Help) {
    @'
FrameAssembly Windows Installer (Rust: cargo install frameassembly)
Usage: irm https://raw.githubusercontent.com/SteveWinschel/FrameAssembly/main/install.ps1 | iex
       .\install.ps1 [-Version <ver>] [-InstallDir <dir>] [-OfflineArchive <zip>] [-ChecksumsFile <file>] [-DryRun] [-Help]
'@ | Write-Host
    return
}

try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch { }

function ArchZip {
    $a = ''; try { $a = [Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString() } catch { }
    if ($a -eq 'Arm64' -or $env:PROCESSOR_ARCHITECTURE -eq 'ARM64' -or $env:PROCESSOR_ARCHITEW6432 -eq 'ARM64') { return 'frameassembly-windows-arm64.zip' }
    if ($a -eq 'X64' -or $env:PROCESSOR_ARCHITECTURE -eq 'AMD64' -or $env:PROCESSOR_ARCHITEW6432 -eq 'AMD64') { return 'frameassembly-windows-x64.zip' }
    throw "Unsupported architecture '$($env:PROCESSOR_ARCHITECTURE)'; try: cargo install frameassembly"
}

function Fetch([string]$Uri, [string]$Out) {
    $p = @{ Uri = $Uri; OutFile = $Out; ErrorAction = 'Stop' }
    if ($PSVersionTable.PSVersion.Major -lt 6) { $p['UseBasicParsing'] = $true }
    Invoke-WebRequest @p
}

function Assert-Sha([string]$File, [string]$Sums, [string]$Name) {
    if (-not (Test-Path $Sums)) { throw "SHA256SUMS.txt not found at '$Sums' for $Name." }
    $exp = $null
    foreach ($l in Get-Content $Sums -ErrorAction Stop) {
        if ($l -match '^\s*([0-9a-fA-F]{64})\s+[*./\\]*([^\s]+)\s*$' -and [IO.Path]::GetFileName($Matches[2]) -eq $Name) { $exp = $Matches[1].ToLowerInvariant(); break }
    }
    if (-not $exp) { throw "No SHA-256 entry for '$Name' in '$Sums'." }
    $act = (Get-FileHash $File -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
    if ($act -ne $exp) { throw "SHA-256 mismatch for $Name ($act != $exp)." }
    Ok "Verified SHA-256 checksum for $Name."
}

function Add-Path([string]$Dir) {
    $t = $Dir.TrimEnd('\', '/')
    $cur = [Environment]::GetEnvironmentVariable('Path', 'User')
    $arr = if ($cur) { @($cur -split ';' | Where-Object { $_.Trim() }) } else { @() }
    if (-not ($arr | Where-Object { $_.Trim().TrimEnd('\', '/').Equals($t, 'OrdinalIgnoreCase') })) {
        [Environment]::SetEnvironmentVariable('Path', (($arr + $t) -join ';'), 'User'); Ok "Added '$t' to user PATH."
    }
    if (-not (($env:Path -split ';') | Where-Object { $_.Trim().TrimEnd('\', '/').Equals($t, 'OrdinalIgnoreCase') })) {
        $env:Path = if ($env:Path) { "$t;$($env:Path)" } else { $t }
    }
}

$repo = 'https://github.com/SteveWinschel/FrameAssembly'
$ver = "$Version".Trim()
if (-not $ver -or $ver -eq 'latest') { $lbl = 'latest'; $base = "$repo/releases/latest/download" }
else { $v = $ver.TrimStart('v'); $lbl = "v$v"; $base = "$repo/releases/download/v$v" }
if (-not "$InstallDir".Trim()) {
    $la = if ($env:LOCALAPPDATA) { $env:LOCALAPPDATA } else { Join-Path $HOME 'AppData\Local' }
    $InstallDir = Join-Path $la 'Programs\FrameAssembly'
}
$dst = Join-Path $InstallDir 'frameassembly.exe'
$arc = if ($OfflineArchive) { [IO.Path]::GetFileName($OfflineArchive) } else { ArchZip }

Info "Starting FrameAssembly ($lbl) Windows installer..."
if ($DryRun) {
    $sd = if ($ChecksumsFile) { $ChecksumsFile } elseif ($OfflineArchive) { Join-Path (Split-Path -Parent $OfflineArchive) 'SHA256SUMS.txt' } else { "$base/SHA256SUMS.txt" }
    Info "[dry-run] Checksums: $sd | Source: $(if ($OfflineArchive) { $OfflineArchive } else { "$base/$arc" }) -> $dst"
    Ok 'Dry run completed successfully.'; return
}

$tmp = if ($env:TEMP) { $env:TEMP } else { [IO.Path]::GetTempPath() }
$work = Join-Path $tmp ('frameassembly-install-' + [Guid]::NewGuid().ToString('N'))
$ext = Join-Path $work 'extract'
try {
    New-Item -ItemType Directory -Force -Path $work, $ext | Out-Null
    if ($OfflineArchive) {
        if (-not (Test-Path $OfflineArchive)) { throw "Offline archive not found: '$OfflineArchive'" }
        $zip = (Resolve-Path $OfflineArchive).Path
        $sums = if ($ChecksumsFile) { $ChecksumsFile } else { Join-Path (Split-Path -Parent $zip) 'SHA256SUMS.txt' }
    } else {
        $zip = Join-Path $work $arc
        $sums = if ($ChecksumsFile) { $ChecksumsFile } else { Join-Path $work 'SHA256SUMS.txt' }
        if (-not $ChecksumsFile) { Fetch "$base/SHA256SUMS.txt" $sums }
        Fetch "$base/$arc" $zip
    }
    Assert-Sha $zip $sums ([IO.Path]::GetFileName($zip))
    Expand-Archive $zip -DestinationPath $ext -Force
    $src = Get-ChildItem $ext -Filter 'frameassembly.exe' -Recurse -ErrorAction Stop | Select-Object -First 1
    if (-not $src) { throw "frameassembly.exe not found inside $arc." }

    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    $old = Join-Path $InstallDir 'frameassembly.exe.old'; $stg = Join-Path $InstallDir (".frameassembly.install.$PID.tmp")
    Remove-Item $old -Force -ErrorAction SilentlyContinue
    Copy-Item $src.FullName $stg -Force; Unblock-File $stg -ErrorAction SilentlyContinue
    try { Move-Item $stg $dst -Force } catch {
        if (Test-Path $dst) {
            Move-Item $dst $old -Force
            try { Move-Item $stg $dst -Force } catch { Move-Item $old $dst -Force -ErrorAction SilentlyContinue; Remove-Item $stg -Force -ErrorAction SilentlyContinue; throw }
        } else { Remove-Item $stg -Force -ErrorAction SilentlyContinue; throw }
    }
    Remove-Item $old -Force -ErrorAction SilentlyContinue
    Unblock-File $dst -ErrorAction SilentlyContinue
    $root = Split-Path -Parent $src.FullName
    foreach ($f in @('quickstart.frasm', 'README.md')) { $p = Join-Path $root $f; if (Test-Path $p) { Copy-Item $p (Join-Path $InstallDir $f) -Force } }
    Add-Path $InstallDir
    $verOut = (& $dst version 2>$null)
    Ok "Installed $(if ($LASTEXITCODE -eq 0 -and $verOut) { $verOut } else { "FrameAssembly ($lbl)" }) to $dst."
    Info 'Quickstart: frameassembly show quickstart.frasm | Learn: https://frameassembly-lang.dev/learn'
} finally { Remove-Item $work -Recurse -Force -ErrorAction SilentlyContinue }
