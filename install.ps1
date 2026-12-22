# One-line installer for Veil on Windows (x86_64):
#   irm https://raw.githubusercontent.com/orioshavfx/Veil/main/install.ps1 | iex
# Downloads the installer of the release from github.com, checks its SHA-256 and runs it (Windows asks for
# administrator permission; Veil goes to Program Files). The installer itself downloads nothing.
# Optional environment variables:
#   $env:VEIL_VERSION  = "v2.1.0-beta.1"  a specific release, also a pre-release
#   $env:VEIL_PORTABLE = "1"              the portable copy in %LOCALAPPDATA%\Veil instead: no administrator
#                                         permission, but Proxy mode only (TUN mode needs the installer)
$ErrorActionPreference = "Stop"

$Repo = "orioshavfx/Veil"
$ApiUrl = if ($env:VEIL_VERSION) {
    "https://api.github.com/repos/$Repo/releases/tags/$($env:VEIL_VERSION)"
} else {
    "https://api.github.com/repos/$Repo/releases/latest"
}
$Portable = [bool]$env:VEIL_PORTABLE

if (Get-Process -Name "Veil", "veil-app" -ErrorAction SilentlyContinue) {
    throw "Veil is running. Quit it (tray icon, Quit Veil) and run this script again."
}

Write-Host "Checking the Veil release..."
$Headers = @{ "Accept" = "application/vnd.github+json"; "User-Agent" = "Veil-Installer" }
$Release = Invoke-RestMethod -Uri $ApiUrl -Headers $Headers
$Tag = $Release.tag_name
if (-not $Tag) { throw "Could not determine release tag from GitHub API." }

$Pattern = if ($Portable) { '(?i)windows.*\.zip$' } else { '(?i)windows.*-setup\.exe$' }
$Asset = $Release.assets | Where-Object { $_.name -match $Pattern } | Select-Object -First 1
if (-not $Asset) {
    throw "Release $Tag has no Windows package. See https://github.com/$Repo/releases, and set `$env:VEIL_VERSION to a release that has one (a pre-release, say)."
}
$SumsAsset = $Release.assets | Where-Object { $_.name -eq "SHA256SUMS-windows" } | Select-Object -First 1
if (-not $SumsAsset) { throw "Release $Tag has no SHA256SUMS-windows, so the download cannot be checked." }

$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("veil-install-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $TmpDir | Out-Null

try {
    $DownloadPath = Join-Path $TmpDir $Asset.name
    Write-Host "Downloading Veil $Tag ($($Asset.name))..."
    Invoke-WebRequest -Uri $Asset.browser_download_url -OutFile $DownloadPath -UseBasicParsing

    Write-Host "Verifying SHA-256 checksum..."
    $SumsPath = Join-Path $TmpDir "SHA256SUMS-windows"
    Invoke-WebRequest -Uri $SumsAsset.browser_download_url -OutFile $SumsPath -UseBasicParsing
    $Expected = $null
    foreach ($line in Get-Content $SumsPath) {
        if ($line -match '^\s*([0-9a-fA-F]{64})\s+\*?\.?/?(.+?)\s*$' -and $Matches[2] -eq $Asset.name) {
            $Expected = $Matches[1].ToLower()
            break
        }
    }
    if (-not $Expected) { throw "Checksum for $($Asset.name) not found in SHA256SUMS-windows." }
    $Actual = (Get-FileHash -Algorithm SHA256 -Path $DownloadPath).Hash.ToLower()
    if ($Actual -ne $Expected) {
        throw "Checksum mismatch for $($Asset.name) (expected $Expected, got $Actual)."
    }

    # The portable copy that this script used to install. Settings (%APPDATA%\veil) and the log stay.
    $OldDir = Join-Path $env:LOCALAPPDATA "Veil"
    $OldCopy = Join-Path $OldDir "Veil-windows"
    $Shortcut = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\Veil.lnk"
    if (Test-Path -LiteralPath $OldCopy) {
        Remove-Item -Recurse -Force -LiteralPath $OldCopy
    }

    if (-not $Portable) {
        Write-Host "Starting the installer (Windows asks for administrator permission)..."
        # Over an installed Veil this is an update: the settings, the helper and a kill switch block stay.
        $InstallerArgs = if (Test-Path -LiteralPath (Join-Path $env:ProgramFiles "Veil\uninstall.exe")) { "/P /UPDATE" } else { "/P" }
        $p = Start-Process -FilePath $DownloadPath -ArgumentList $InstallerArgs -Wait -PassThru
        if ($p.ExitCode -ne 0) { throw "The installer ended with code $($p.ExitCode); Veil may not be installed." }
        # The installer has made its own Start menu entry.
        if (Test-Path -LiteralPath $Shortcut) { Remove-Item -Force -LiteralPath $Shortcut }
        Write-Host "`nVeil $Tag installed. Open it from the Start menu."
        return
    }

    Write-Host "Extracting to $OldDir..."
    New-Item -ItemType Directory -Path $OldDir -Force | Out-Null
    Expand-Archive -Path $DownloadPath -DestinationPath $OldDir -Force
    $Exe = Get-ChildItem -Path $OldDir -Filter "Veil.exe" -Recurse | Select-Object -First 1
    if (-not $Exe) { throw "Could not find Veil.exe inside $($Asset.name)." }

    $Link = (New-Object -ComObject WScript.Shell).CreateShortcut($Shortcut)
    $Link.TargetPath = $Exe.FullName
    $Link.WorkingDirectory = $Exe.DirectoryName
    $Link.Description = "Veil VPN / Proxy client"
    $Link.Save()

    Write-Host ""
    Write-Host "Veil $Tag (portable, Proxy mode only) is in $($Exe.DirectoryName)"
    Write-Host "Open it from the Start menu."
} finally {
    Remove-Item -Recurse -Force $TmpDir -ErrorAction SilentlyContinue
}
