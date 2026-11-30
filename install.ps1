# One-line installer for Veil on Windows (x86_64):
#   irm https://raw.githubusercontent.com/orioshavfx/Veil/main/install.ps1 | iex
# Optional environment variables:
#   $env:VEIL_VERSION = "v1.0.0-beta.6"
$ErrorActionPreference = "Stop"

$Repo = "orioshavfx/Veil"
$ApiUrl = if ($env:VEIL_VERSION) {
    "https://api.github.com/repos/$Repo/releases/tags/$($env:VEIL_VERSION)"
} else {
    "https://api.github.com/repos/$Repo/releases/latest"
}

Write-Host "Checking latest Veil release..."
$Headers = @{ "Accept" = "application/vnd.github+json"; "User-Agent" = "Veil-Installer" }
$Release = Invoke-RestMethod -Uri $ApiUrl -Headers $Headers
$Tag = $Release.tag_name
if (-not $Tag) { throw "Could not determine release tag from GitHub API." }

$Assets = $Release.assets
$WinAsset = $Assets | Where-Object { $_.name -match '(?i)(windows|win).*\.zip$' } | Select-Object -First 1
if (-not $WinAsset) {
    $WinAsset = $Assets | Where-Object { $_.name -match '(?i)\.exe$' } | Select-Object -First 1
}
if (-not $WinAsset) {
    throw "No Windows package (.zip or .exe) found in release $Tag. Check https://github.com/$Repo/releases"
}

$SumsAsset = $Assets | Where-Object { $_.name -eq "SHA256SUMS-windows" } | Select-Object -First 1

$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("veil-install-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $TmpDir | Out-Null

try {
    $DownloadPath = Join-Path $TmpDir $WinAsset.name
    Write-Host "Downloading Veil $Tag ($($WinAsset.name))..."
    Invoke-WebRequest -Uri $WinAsset.browser_download_url -OutFile $DownloadPath -UseBasicParsing

    if ($SumsAsset) {
        Write-Host "Verifying SHA-256 checksum..."
        $SumsPath = Join-Path $TmpDir "SHA256SUMS-windows"
        Invoke-WebRequest -Uri $SumsAsset.browser_download_url -OutFile $SumsPath -UseBasicParsing
        $Expected = $null
        foreach ($line in Get-Content $SumsPath) {
            if ($line -match '^\s*([0-9a-fA-F]{64})\s+\*?\.?/?(.+?)\s*$') {
                if ($Matches[2] -eq $WinAsset.name) {
                    $Expected = $Matches[1].ToLower()
                    break
                }
            }
        }
        if (-not $Expected) { throw "Checksum for $($WinAsset.name) not found in SHA256SUMS-windows." }
        $Actual = (Get-FileHash -Algorithm SHA256 -Path $DownloadPath).Hash.ToLower()
        if ($Actual -ne $Expected) {
            throw "Checksum mismatch for $($WinAsset.name) (expected $Expected, got $Actual)."
        }
    }

    if ($WinAsset.name -match '(?i)\.exe$') {
        Write-Host "Launching installer..."
        Start-Process -FilePath $DownloadPath -Wait
        Write-Host "`nVeil $Tag installed."
        return
    }

    $InstallDir = Join-Path $env:LOCALAPPDATA "Veil"
    if (Test-Path $InstallDir) {
        Get-Process -Name "Veil", "veil-app" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
        Start-Sleep -Milliseconds 500
        Remove-Item -Recurse -Force $InstallDir
    }
    New-Item -ItemType Directory -Path $InstallDir | Out-Null

    Write-Host "Extracting to $InstallDir..."
    Expand-Archive -Path $DownloadPath -DestinationPath $InstallDir -Force

    $Exe = Get-ChildItem -Path $InstallDir -Filter "Veil.exe" -Recurse | Select-Object -First 1
    if (-not $Exe) {
        $Exe = Get-ChildItem -Path $InstallDir -Filter "veil-app.exe" -Recurse | Select-Object -First 1
    }
    if (-not $Exe) { throw "Could not find Veil.exe inside $($WinAsset.name)." }

    $StartMenu = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs"
    $ShortcutPath = Join-Path $StartMenu "Veil.lnk"
    $Shell = New-Object -ComObject WScript.Shell
    $Shortcut = $Shell.CreateShortcut($ShortcutPath)
    $Shortcut.TargetPath = $Exe.FullName
    $Shortcut.WorkingDirectory = $Exe.DirectoryName
    $Shortcut.Description = "Veil VPN / Proxy client"
    $Shortcut.Save()

    Write-Host ""
    Write-Host "Veil $Tag installed to $($Exe.DirectoryName)"
    Write-Host "Start Menu shortcut created: $ShortcutPath"
    Write-Host "Run Veil from Start Menu or execute: $($Exe.FullName)"
} finally {
    Remove-Item -Recurse -Force $TmpDir -ErrorAction SilentlyContinue
}
