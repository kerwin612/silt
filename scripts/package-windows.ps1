param(
    [string]$Version = "",
    [switch]$SkipBuild
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

if (-not $SkipBuild) {
    cargo build --release --workspace
    if ($LASTEXITCODE -ne 0) { throw "cargo build failed" }
}

if (-not $Version) {
    $CargoToml = Get-Content (Join-Path $Root "Cargo.toml") -Raw
    $VerMatch = [regex]::Match($CargoToml, '(?m)^version\s*=\s*"([^"]+)"')
    $ver = if ($VerMatch.Success) { $VerMatch.Groups[1].Value } else { "0.1.0" }
    $Version = "v$ver"
} elseif (-not $Version.StartsWith("v")) {
    $Version = "v$Version"
}

$DistDir = Join-Path $Root "dist"
$BundleName = "silt-$Version-windows-x86_64"
$StageDir = Join-Path $DistDir $BundleName
Remove-Item -Path $StageDir -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force -Path $StageDir | Out-Null

Copy-Item (Join-Path $Root "target\release\silt.exe") $StageDir
Copy-Item (Join-Path $Root "target\release\silt-gui.exe") $StageDir
Copy-Item (Join-Path $Root "README.md") $StageDir
Copy-Item (Join-Path $Root "ARCHITECTURE.md") $StageDir
Copy-Item (Join-Path $Root "SECURITY.md") $StageDir
Copy-Item (Join-Path $Root "LICENSE-MIT") $StageDir
Copy-Item (Join-Path $Root "LICENSE-APACHE") $StageDir
Copy-Item (Join-Path $Root "examples") (Join-Path $StageDir "examples") -Recurse

$ZipName = "$BundleName.zip"
$ZipFile = Join-Path $DistDir $ZipName
Remove-Item -Path $ZipFile -Force -ErrorAction SilentlyContinue
Compress-Archive -Path (Join-Path $StageDir "*") -DestinationPath $ZipFile

$Hash = (Get-FileHash -Path $ZipFile -Algorithm SHA256).Hash.ToLower()
"$Hash  $ZipName" | Set-Content (Join-Path $DistDir "SHA256SUMS.txt") -Encoding ASCII
Write-Host "Packaged: $ZipFile (SHA256: $Hash)" -ForegroundColor Green
