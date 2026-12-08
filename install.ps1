param(
    [string]$Version = "latest",
    [string]$ZipPath = "",
    [switch]$Uninstall
)

$ErrorActionPreference = "Stop"
$Repo = "kerwin612/silt"
$InstallDir = Join-Path $env:LOCALAPPDATA "Silt"
$CliPath = Join-Path $InstallDir "silt.exe"
$GuiPath = Join-Path $InstallDir "silt-gui.exe"

function Remove-FromUserPath([string]$Dir) {
    $cur = [Environment]::GetEnvironmentVariable("Path", "User")
    if (-not $cur) { return }
    $parts = $cur -split ';' | Where-Object { $_ -and ($_.TrimEnd('\') -ne $Dir.TrimEnd('\')) }
    [Environment]::SetEnvironmentVariable("Path", ($parts -join ';'), "User")
}

function Add-ToUserPath([string]$Dir) {
    $cur = [Environment]::GetEnvironmentVariable("Path", "User")
    $parts = @()
    if ($cur) { $parts = $cur -split ';' | Where-Object { $_ } }
    if ($parts | Where-Object { $_.TrimEnd('\') -eq $Dir.TrimEnd('\') }) { return }
    $parts += $Dir
    [Environment]::SetEnvironmentVariable("Path", ($parts -join ';'), "User")
}

if ($Uninstall) {
    Get-Process silt-gui, silt -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    Remove-Item -Path $InstallDir -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item -Path (Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\Silt.lnk") -Force -ErrorAction SilentlyContinue
    Remove-FromUserPath $InstallDir
    Write-Host "Uninstalled Silt from $InstallDir (user config in %APPDATA%\kerwin612\silt preserved)." -ForegroundColor Green
    exit 0
}

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
Get-Process silt-gui, silt -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 300

if ($ZipPath) {
    if (-not (Test-Path $ZipPath)) { throw "ZipPath not found: $ZipPath" }
    Expand-Archive -Path $ZipPath -DestinationPath $InstallDir -Force
} else {
    $tag = $Version
    if ($tag -eq "latest") {
        $rel = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest" -Headers @{ "User-Agent" = "silt-installer" }
        $tag = $rel.tag_name
        if (-not $tag) { throw "Could not resolve latest release tag from GitHub." }
    } elseif (-not $tag.StartsWith("v")) {
        $tag = "v$tag"
    }

    $baseUrl = "https://github.com/$Repo/releases/download/$tag"
    $zipName = "silt-$tag-windows-x86_64.zip"
    $tmp = Join-Path $env:TEMP "silt-install-$(Get-Random)"
    New-Item -ItemType Directory -Force -Path $tmp | Out-Null
    try {
        $zipFile = Join-Path $tmp $zipName
        $sumFile = Join-Path $tmp "SHA256SUMS.txt"
        Write-Host "Downloading $zipName ($tag)..." -ForegroundColor Cyan
        Invoke-WebRequest -Uri "$baseUrl/$zipName" -OutFile $zipFile -UseBasicParsing
        Invoke-WebRequest -Uri "$baseUrl/SHA256SUMS.txt" -OutFile $sumFile -UseBasicParsing

        $expectedLine = Get-Content $sumFile | Where-Object { $_ -match [regex]::Escape($zipName) } | Select-Object -First 1
        if (-not $expectedLine) { throw "SHA256SUMS.txt does not contain an entry for $zipName" }
        $expectedHash = ($expectedLine.Trim() -split '\s+')[0].ToLower()
        $actualHash = (Get-FileHash -Path $zipFile -Algorithm SHA256).Hash.ToLower()
        if ($actualHash -ne $expectedHash) {
            throw "SHA256 mismatch for $zipName! expected=$expectedHash actual=$actualHash"
        }
        Write-Host "SHA256 verified ($actualHash)" -ForegroundColor Green
        Expand-Archive -Path $zipFile -DestinationPath $InstallDir -Force
    } finally {
        Remove-Item -Path $tmp -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Add-ToUserPath $InstallDir

$StartMenuDir = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs"
if (Test-Path $StartMenuDir) {
    $ShortcutPath = Join-Path $StartMenuDir "Silt.lnk"
    $Wsh = New-Object -ComObject WScript.Shell
    $Shortcut = $Wsh.CreateShortcut($ShortcutPath)
    $Shortcut.TargetPath = $GuiPath
    $Shortcut.WorkingDirectory = $InstallDir
    $Shortcut.Description = "Silt — Windows + WSL2/Docker Disk Guardian"
    $Shortcut.Save()
}

Write-Host "Installed Silt CLI ($CliPath) & GUI ($GuiPath)" -ForegroundColor Green
Write-Host "Added $InstallDir to user PATH and created Start Menu shortcut 'Silt'." -ForegroundColor Cyan
Write-Host "Run 'silt doctor', 'silt status', or 'silt' in a new terminal to get started." -ForegroundColor Cyan
