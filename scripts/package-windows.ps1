$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent $PSScriptRoot
$Dist = Join-Path $Root "dist\NetPrism-win64"

Write-Host "[1/3] Building optimized Release binaries..."
cargo build --manifest-path (Join-Path $Root "Cargo.toml") --release --workspace

Write-Host "[2/3] Assembling $Dist..."
if (Test-Path $Dist) { Remove-Item -Recurse -Force $Dist }
New-Item -ItemType Directory -Path $Dist | Out-Null

Copy-Item (Join-Path $Root "target\release\netprism-app.exe") $Dist
Copy-Item (Join-Path $Root "target\release\netprism-daemon.exe") $Dist

foreach ($Extra in @("sing-box.exe", "wintun.dll")) {
    $Src = Join-Path $Root "assets\$Extra"
    if (Test-Path $Src) {
        Copy-Item $Src $Dist
    } else {
        Write-Warning "Missing optional binary: $Src"
    }
}

$Wallpapers = Join-Path $Root "assets\wallpapers"
if (Test-Path $Wallpapers) {
    $DstWp = Join-Path $Dist "wallpapers"
    New-Item -ItemType Directory -Path $DstWp -Force | Out-Null
    Copy-Item (Join-Path $Wallpapers "*") $DstWp -Recurse -Force
}

Write-Host "[3/3] Creating zip package..."
$Zip = Join-Path $Root "dist\NetPrism-win64.zip"
if (Test-Path $Zip) { Remove-Item -Force $Zip }
Compress-Archive -Path "$Dist\*" -DestinationPath $Zip

Write-Host "Done: $Zip"
