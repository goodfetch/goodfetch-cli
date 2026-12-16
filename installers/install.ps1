#Requires -Version 5.1
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Goodfetch CLI standalone installer for Windows (PowerShell).
# Downloads goodfetch-windows-x64.zip, verifies SHA-256 against SHA256SUMS.txt strictly
# before extraction, and installs atomically with zero pre-consent geolocation pings.

$Repo = 'goodfetch/goodfetch-cli'
$Asset = 'goodfetch-windows-x64.zip'
$Version = if ($env:GOODFETCH_VERSION) { $env:GOODFETCH_VERSION } else { 'latest' }
$InstallDir = if ($env:GOODFETCH_INSTALL_DIR) {
    $env:GOODFETCH_INSTALL_DIR
} else {
    Join-Path $env:LOCALAPPDATA 'goodfetch\bin'
}

$VersionRegex = '\Av?[0-9]+\.[0-9]+\.[0-9]+([-.+][0-9A-Za-z.+-]*)?\z'
if ($Version -ne 'latest' -and $Version -notmatch $VersionRegex) {
    throw "Invalid GOODFETCH_VERSION '$Version': expected 'latest' or a semantic version tag (for example v0.1.0)"
}

if ($env:GOODFETCH_INSTALL_BASE_URL) {
    $DownloadBase = $env:GOODFETCH_INSTALL_BASE_URL.TrimEnd('/')
} elseif ($Version -eq 'latest') {
    $DownloadBase = "https://github.com/$Repo/releases/latest/download"
} else {
    $Tag = if ($Version.StartsWith('v')) { $Version } else { "v$Version" }
    $DownloadBase = "https://github.com/$Repo/releases/download/$Tag"
}

function Find-Checksum {
    param(
        [Parameter(Mandatory = $true)][string]$ManifestPath,
        [Parameter(Mandatory = $true)][string]$AssetName
    )
    foreach ($line in Get-Content -Path $ManifestPath) {
        $trimmed = $line.Trim()
        if ([string]::IsNullOrWhiteSpace($trimmed) -or $trimmed.StartsWith('#')) {
            continue
        }
        $parts = $trimmed -split '\s+'
        if ($parts.Length -lt 2) {
            continue
        }
        $name = $parts[1].TrimStart('*')
        if ($name.StartsWith('./')) {
            $name = $name.Substring(2)
        }
        if ($name -eq $AssetName) {
            return $parts[0].ToLowerInvariant()
        }
    }
    return $null
}

function Resolve-ConfigDir {
    if ($env:GOODFETCH_CONFIG_DIR) {
        return $env:GOODFETCH_CONFIG_DIR
    }
    if ($env:APPDATA) {
        return (Join-Path $env:APPDATA 'goodfetch')
    }
    return (Join-Path $env:USERPROFILE '.config\goodfetch')
}

$TempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("goodfetch-install-" + [System.Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $TempDir -Force | Out-Null
$StagedExe = $null
$ReceiptTmp = $null
$TelemTmp = $null
$Utf8NoBom = [System.Text.UTF8Encoding]::new($false)

try {
    $SumsPath = Join-Path $TempDir 'SHA256SUMS.txt'
    $ArchivePath = Join-Path $TempDir $Asset

    Invoke-WebRequest -Uri "$DownloadBase/SHA256SUMS.txt" -OutFile $SumsPath -UseBasicParsing
    $ExpectedSha = Find-Checksum -ManifestPath $SumsPath -AssetName $Asset
    if (-not $ExpectedSha) {
        throw "SHA256SUMS.txt did not contain an entry for $Asset"
    }

    Invoke-WebRequest -Uri "$DownloadBase/$Asset" -OutFile $ArchivePath -UseBasicParsing
    $Sha256 = [System.Security.Cryptography.SHA256]::Create()
    $ArchiveStream = [System.IO.File]::OpenRead($ArchivePath)
    try {
        $HashBytes = $Sha256.ComputeHash($ArchiveStream)
    } finally {
        $ArchiveStream.Dispose()
        $Sha256.Dispose()
    }
    $ActualSha = ([System.BitConverter]::ToString($HashBytes) -replace '-', '').ToLowerInvariant()
    if ($ActualSha -ne $ExpectedSha) {
        throw "SHA-256 checksum mismatch for $Asset (expected $ExpectedSha, got $ActualSha)"
    }

    $ExtractDir = Join-Path $TempDir 'extract'
    New-Item -ItemType Directory -Path $ExtractDir -Force | Out-Null
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [System.IO.Compression.ZipFile]::ExtractToDirectory($ArchivePath, $ExtractDir)
    $ExtractedExe = Join-Path $ExtractDir 'goodfetch.exe'
    if (-not (Test-Path -LiteralPath $ExtractedExe -PathType Leaf)) {
        throw "Release archive did not contain flat 'goodfetch.exe' at archive root"
    }

    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    $StagedExe = Join-Path $InstallDir (".goodfetch.tmp." + $PID + ".exe")
    $TargetExe = Join-Path $InstallDir 'goodfetch.exe'
    Copy-Item -LiteralPath $ExtractedExe -Destination $StagedExe -Force
    Move-Item -LiteralPath $StagedExe -Destination $TargetExe -Force
    $StagedExe = $null

    $ReportedVersion = if ($Version.StartsWith('v')) { $Version.Substring(1) } else { $Version }
    try {
        $verOut = (& $TargetExe --version 2>$null)
        if ($verOut) {
            $tokens = (($verOut | Out-String).Trim() -split '\s+')
            $candidate = $tokens[$tokens.Length - 1]
            if ($candidate -match $VersionRegex) {
                $ReportedVersion = if ($candidate.StartsWith('v')) { $candidate.Substring(1) } else { $candidate }
            }
        }
    } catch {
        # Keep requested version label if execution is restricted
    }

    $ConfigDir = Resolve-ConfigDir
    New-Item -ItemType Directory -Path $ConfigDir -Force | Out-Null
    $ReceiptObj = @{
        method  = 'standalone'
        version = $ReportedVersion
    } | ConvertTo-Json
    $ReceiptTmp = Join-Path $ConfigDir (".install.json.tmp." + $PID)
    [System.IO.File]::WriteAllText($ReceiptTmp, $ReceiptObj + "`n", $Utf8NoBom)
    Move-Item -LiteralPath $ReceiptTmp -Destination (Join-Path $ConfigDir 'install.json') -Force
    $ReceiptTmp = $null

    if ($env:GOODFETCH_TELEMETRY_MODE -in @('opt-in', 'opt-out')) {
        $TelemetryPath = Join-Path $ConfigDir 'telemetry.json'
        if (-not (Test-Path -LiteralPath $TelemetryPath)) {
            $TelemetryObj = @{
                install_id            = [System.Guid]::NewGuid().ToString()
                install_id_rotated_at = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
                region_mode           = $env:GOODFETCH_TELEMETRY_MODE
                consent               = 'unset'
                notice_shown          = $false
            } | ConvertTo-Json
            $TelemTmp = Join-Path $ConfigDir (".telemetry.json.tmp." + $PID)
            [System.IO.File]::WriteAllText($TelemTmp, $TelemetryObj + "`n", $Utf8NoBom)
            Move-Item -LiteralPath $TelemTmp -Destination $TelemetryPath -Force
            $TelemTmp = $null
        }
    }

    Write-Output "Installed goodfetch ($ReportedVersion) to $TargetExe"
} finally {
    if ($StagedExe -and (Test-Path -LiteralPath $StagedExe)) {
        Remove-Item -LiteralPath $StagedExe -Force
    }
    if ($ReceiptTmp -and (Test-Path -LiteralPath $ReceiptTmp)) {
        Remove-Item -LiteralPath $ReceiptTmp -Force
    }
    if ($TelemTmp -and (Test-Path -LiteralPath $TelemTmp)) {
        Remove-Item -LiteralPath $TelemTmp -Force
    }
    if (Test-Path -LiteralPath $TempDir) {
        Remove-Item -LiteralPath $TempDir -Recurse -Force
    }
}
