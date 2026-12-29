$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

# Ensure TLS 1.2 on Windows PowerShell 5.1.
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
} catch {
    # Ignore on runtimes where ServicePointManager is obsolete.
}

$Repo = if (-not [string]::IsNullOrWhiteSpace($env:COPYCAT_REPO)) { $env:COPYCAT_REPO } else { '__COPYCAT_REPO__' }
if ($Repo -eq ('__COPYCAT_' + 'REPO__') -or [string]::IsNullOrWhiteSpace($Repo)) {
    $Repo = 'brandonw3612/Copycat'
}

$ReleaseTag = if (-not [string]::IsNullOrWhiteSpace($env:COPYCAT_VERSION)) { $env:COPYCAT_VERSION } else { '__COPYCAT_TAG__' }
if ($ReleaseTag -eq ('__COPYCAT_' + 'TAG__') -or [string]::IsNullOrWhiteSpace($ReleaseTag)) {
    $ReleaseTag = 'latest'
}

$ArchRaw = $env:PROCESSOR_ARCHITEW6432
if ([string]::IsNullOrWhiteSpace($ArchRaw)) {
    $ArchRaw = $env:PROCESSOR_ARCHITECTURE
}

switch ($ArchRaw.ToUpperInvariant()) {
    'AMD64' { $GoArch = 'amd64' }
    'ARM64' { $GoArch = 'arm64' }
    default {
        Write-Error "Unsupported Windows architecture '$ArchRaw'. Supported architectures: AMD64, ARM64."
        exit 1
    }
}

$BinaryName = "copycat-windows-$GoArch.exe"

if (-not [string]::IsNullOrWhiteSpace($env:COPYCAT_BASE_URL)) {
    $BaseUrl = $env:COPYCAT_BASE_URL.TrimEnd('/')
} elseif ($ReleaseTag -eq 'latest') {
    $BaseUrl = "https://github.com/$Repo/releases/latest/download"
} else {
    $BaseUrl = "https://github.com/$Repo/releases/download/$ReleaseTag"
}

$LocalAppData = $env:LOCALAPPDATA
if ([string]::IsNullOrWhiteSpace($LocalAppData)) {
    $LocalAppData = [Environment]::GetFolderPath([Environment+SpecialFolder]::LocalApplicationData)
}
$CacheDir = Join-Path (Join-Path (Join-Path (Join-Path $LocalAppData 'ProjectCirrus') 'Copycat') 'bin') $ReleaseTag
New-Item -ItemType Directory -Force -Path $CacheDir | Out-Null

$BinaryPath = Join-Path $CacheDir $BinaryName
$ChecksumsUrl = "$BaseUrl/checksums.txt"
$BinaryUrl = "$BaseUrl/$BinaryName"

function Get-ExpectedSha256 {
    param([string]$Url, [string]$FileName)

    $resp = Invoke-WebRequest -Uri $Url -UseBasicParsing
    $content = if ($resp.Content -is [byte[]]) {
        [System.Text.Encoding]::UTF8.GetString($resp.Content)
    } else {
        [string]$resp.Content
    }

    foreach ($line in ($content -split "`r?`n")) {
        $trimmed = $line.Trim()
        if ([string]::IsNullOrWhiteSpace($trimmed)) { continue }
        if ($trimmed -match '^([0-9a-fA-F]{64})\s+\*?(.+)$') {
            $hash = $Matches[1].ToLowerInvariant()
            $name = $Matches[2].Trim()
            if ($name -eq $FileName) {
                return $hash
            }
        }
    }
    throw "Checksum for '$FileName' not found in $Url"
}

$ExpectedHash = Get-ExpectedSha256 -Url $ChecksumsUrl -FileName $BinaryName

$NeedsDownload = $true
if (Test-Path -LiteralPath $BinaryPath) {
    $ActualHash = (Get-FileHash -LiteralPath $BinaryPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($ActualHash -eq $ExpectedHash) {
        $NeedsDownload = $false
    }
}

if ($NeedsDownload) {
    Write-Host "[*] Downloading $BinaryName ($ReleaseTag)..." -ForegroundColor Cyan
    $TempPath = "$BinaryPath.tmp.$PID"
    try {
        Invoke-WebRequest -Uri $BinaryUrl -OutFile $TempPath -UseBasicParsing
        $DownloadedHash = (Get-FileHash -LiteralPath $TempPath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($DownloadedHash -ne $ExpectedHash) {
            throw "SHA256 verification failed for $BinaryName (expected $ExpectedHash, got $DownloadedHash)."
        }
        try { Unblock-File -LiteralPath $TempPath -ErrorAction SilentlyContinue } catch {}
        Move-Item -LiteralPath $TempPath -Destination $BinaryPath -Force
    } finally {
        if (Test-Path -LiteralPath $TempPath) {
            Remove-Item -LiteralPath $TempPath -Force -ErrorAction SilentlyContinue
        }
    }
}

& $BinaryPath @args
exit $LASTEXITCODE
