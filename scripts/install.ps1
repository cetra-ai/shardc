param(
    [switch]$NoShim,
    [switch]$DisableOtherWrappers,
    [switch]$KeepOtherWrappers
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Write-Err {
    param([string]$Message)
    [Console]::Error.WriteLine($Message)
}

function Get-EnvVar {
    param([string]$Name)
    return [Environment]::GetEnvironmentVariable($Name)
}

function Assert-NoNewline {
    param(
        [string]$Name,
        [string]$Value
    )
    if ($null -ne $Value -and ($Value.Contains("`n") -or $Value.Contains("`r"))) {
        Write-Err "error: $Name must not contain newline or carriage return characters"
        exit 1
    }
}

function ConvertTo-BoolFlag {
    param(
        [string]$Name,
        [string]$Value
    )
    Assert-NoNewline $Name $Value
    if ($Value -imatch '^(1|true|yes)$') {
        return $true
    }
    if ($Value -imatch '^(0|false|no|)$') {
        return $false
    }
    Write-Err "error: invalid boolean value for ${Name}: $Value (expected 1/true/yes or 0/false/no)"
    exit 1
}

function Assert-ValidVersionTag {
    param([string]$Tag)
    Assert-NoNewline 'release version' $Tag
    if ($Tag.Contains('..')) {
        Write-Err "error: invalid release version (contains `"..`"): $Tag"
        exit 1
    }
    if (-not ($Tag -cmatch '^v[0-9A-Za-z._-]+$')) {
        Write-Err "error: invalid release version $Tag (expected vX.Y.Z)"
        exit 1
    }
}

function Resolve-NormalizedDir {
    param([string]$DirPath)
    New-Item -ItemType Directory -Path $DirPath -Force | Out-Null
    $resolved = (Resolve-Path -LiteralPath $DirPath).ProviderPath
    if ($resolved -cmatch '^[A-Za-z]:\\$') {
        return $resolved
    }
    return $resolved.TrimEnd('\', '/')
}

function Normalize-PathEntry {
    param([string]$Entry)
    if ([string]::IsNullOrWhiteSpace($Entry)) {
        return ''
    }
    $t = $Entry.Trim()
    if ($t -cmatch '^[A-Za-z]:\\$') {
        return $t
    }
    return $t.TrimEnd('\', '/')
}

# Parse switches and POSIX-style CLI options with last-flag-wins precedence.
$CliDisableOtherWrappers = $null
foreach ($k in @($PSBoundParameters.Keys)) {
    if ($k -eq 'DisableOtherWrappers' -and $DisableOtherWrappers) {
        $DisableOtherWrappers = $true
        $KeepOtherWrappers = $false
        $CliDisableOtherWrappers = '1'
    } elseif ($k -eq 'KeepOtherWrappers' -and $KeepOtherWrappers) {
        $KeepOtherWrappers = $true
        $DisableOtherWrappers = $false
        $CliDisableOtherWrappers = '0'
    }
}

foreach ($arg in @($args)) {
    if ($arg -ceq '--no-shim') {
        $NoShim = $true
    } elseif ($arg -ceq '--disable-other-wrappers') {
        $DisableOtherWrappers = $true
        $KeepOtherWrappers = $false
        $CliDisableOtherWrappers = '1'
    } elseif ($arg -ceq '--keep-other-wrappers') {
        $KeepOtherWrappers = $true
        $DisableOtherWrappers = $false
        $CliDisableOtherWrappers = '0'
    } else {
        Write-Err "error: unknown option: $arg"
        exit 1
    }
}

$RawRepo = Get-EnvVar 'SHARDC_REPO'
$RawVersion = Get-EnvVar 'SHARDC_VERSION'
$RawBaseUrl = Get-EnvVar 'SHARDC_DOWNLOAD_BASE_URL'
$RawInstallDir = Get-EnvVar 'SHARDC_INSTALL_DIR'
$RawShimDir = Get-EnvVar 'SHARDC_SHIM_DIR'
$RawNoShim = Get-EnvVar 'SHARDC_NO_SHIM'
$RawModifyPath = Get-EnvVar 'SHARDC_MODIFY_PATH'
$RawDisableOtherWrappers = Get-EnvVar 'SHARDC_DISABLE_OTHER_WRAPPERS'

Assert-NoNewline 'SHARDC_REPO' $RawRepo
Assert-NoNewline 'SHARDC_VERSION' $RawVersion
Assert-NoNewline 'SHARDC_DOWNLOAD_BASE_URL' $RawBaseUrl
Assert-NoNewline 'SHARDC_INSTALL_DIR' $RawInstallDir
Assert-NoNewline 'SHARDC_SHIM_DIR' $RawShimDir
Assert-NoNewline 'SHARDC_NO_SHIM' $RawNoShim
Assert-NoNewline 'SHARDC_MODIFY_PATH' $RawModifyPath
Assert-NoNewline 'SHARDC_DISABLE_OTHER_WRAPPERS' $RawDisableOtherWrappers

$Repo = if ([string]::IsNullOrEmpty($RawRepo)) { 'cetra-ai/shardc' } else { $RawRepo }
$Version = if ([string]::IsNullOrEmpty($RawVersion)) { 'latest' } else { $RawVersion }

$EnvNoShim = ConvertTo-BoolFlag 'SHARDC_NO_SHIM' $(if ([string]::IsNullOrEmpty($RawNoShim)) { '0' } else { $RawNoShim })
$EffectiveNoShim = [bool]$NoShim -or $EnvNoShim

$CiEnv = Get-EnvVar 'CI'
if (-not [string]::IsNullOrEmpty($RawModifyPath)) {
    $ModifyPath = ConvertTo-BoolFlag 'SHARDC_MODIFY_PATH' $RawModifyPath
} elseif (-not [string]::IsNullOrEmpty($CiEnv)) {
    $ModifyPath = $false
} else {
    $ModifyPath = $true
}

$DisableMode = 'auto'
if (-not [string]::IsNullOrEmpty($RawDisableOtherWrappers)) {
    $DisableMode = if (ConvertTo-BoolFlag 'SHARDC_DISABLE_OTHER_WRAPPERS' $RawDisableOtherWrappers) { '1' } else { '0' }
}
if ($null -ne $CliDisableOtherWrappers) {
    $DisableMode = $CliDisableOtherWrappers
}

if ($Repo.Contains('..')) {
    Write-Err "error: invalid SHARDC_REPO (contains `"..`"): $Repo"
    exit 1
}
if (-not ($Repo -cmatch '^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$')) {
    Write-Err "error: invalid SHARDC_REPO: $Repo (expected owner/repo)"
    exit 1
}

if ($Version -cne 'latest') {
    Assert-ValidVersionTag $Version
}

$BaseUrl = ''
$DownloadProto = ''
if (-not [string]::IsNullOrEmpty($RawBaseUrl)) {
    $BaseUrl = $RawBaseUrl.TrimEnd('/')
    if ($BaseUrl -match '\s') {
        Write-Err 'error: SHARDC_DOWNLOAD_BASE_URL must not contain whitespace'
        exit 1
    }
    if ($BaseUrl -cmatch '^https://') {
        if (-not ($BaseUrl -cmatch '^https://[^/\s@]+(/.*)?$')) {
            Write-Err "error: invalid HTTPS SHARDC_DOWNLOAD_BASE_URL: $BaseUrl"
            exit 1
        }
        $DownloadProto = 'https'
    } elseif ($BaseUrl -cmatch '^http://') {
        if (-not ($BaseUrl -cmatch '^http://(127\.0\.0\.1|localhost|\[::1\])(:[0-9]+)?(/.*)?$')) {
            Write-Err "error: plaintext HTTP SHARDC_DOWNLOAD_BASE_URL is only allowed for localhost (127.0.0.1, localhost, [::1]): $BaseUrl"
            exit 1
        }
        $DownloadProto = 'http'
    } else {
        Write-Err "error: unsupported SHARDC_DOWNLOAD_BASE_URL scheme (must be https:// or localhost http://): $RawBaseUrl"
        exit 1
    }

    if ($Version -ceq 'latest') {
        Write-Err 'error: SHARDC_VERSION=vX.Y.Z must be set explicitly when using SHARDC_DOWNLOAD_BASE_URL'
        exit 1
    }
}

$UserProfileDir = Get-EnvVar 'USERPROFILE'
if (-not [string]::IsNullOrEmpty($RawInstallDir)) {
    $InstallDir = $RawInstallDir
} elseif (-not [string]::IsNullOrEmpty($UserProfileDir)) {
    $InstallDir = Join-Path (Join-Path $UserProfileDir '.shardc') 'bin'
} else {
    Write-Err 'error: USERPROFILE is unset; please set SHARDC_INSTALL_DIR'
    exit 1
}

if (-not [string]::IsNullOrEmpty($RawShimDir)) {
    $ShimDir = $RawShimDir
} elseif (-not [string]::IsNullOrEmpty($UserProfileDir)) {
    $ShimDir = Join-Path (Join-Path $UserProfileDir '.shardc') 'shims'
} else {
    $ShimDir = ''
}

# Architecture check (Windows PowerShell 5.1 + WoW64 safe).
$ProcArch = Get-EnvVar 'PROCESSOR_ARCHITECTURE'
$Wow64Arch = Get-EnvVar 'PROCESSOR_ARCHITEW6432'
if ($ProcArch -ieq 'ARM64' -or $Wow64Arch -ieq 'ARM64') {
    Write-Err 'error: unsupported Windows architecture: ARM64 (only x86_64 is supported)'
    exit 1
}

$ArchKnown = $false
$ArchSupported = $false
try {
    $osArch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
    $ArchKnown = $true
    $ArchSupported = ($osArch -ieq 'X64')
} catch {
    $ArchKnown = $false
}
if (-not $ArchKnown) {
    $ArchSupported = [Environment]::Is64BitOperatingSystem -and ($ProcArch -ieq 'AMD64' -or $Wow64Arch -ieq 'AMD64')
}
if (-not $ArchSupported) {
    $dispArch = if (-not [string]::IsNullOrEmpty($Wow64Arch)) { $Wow64Arch } elseif (-not [string]::IsNullOrEmpty($ProcArch)) { $ProcArch } else { 'unknown' }
    Write-Err "error: unsupported Windows architecture: $dispArch (only x86_64 is supported)"
    exit 1
}
$Target = 'x86_64-pc-windows-msvc'

# Enforce TLS 1.2+ for HTTPS connections on Windows PowerShell 5.1 and PowerShell 7.
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls13
} catch {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
}

function Invoke-HttpHopWithRetry {
    param(
        [string]$Url,
        [string]$Method,
        [string]$ExpectedScheme,
        [string]$OutFile
    )
    $uri = [Uri]$Url
    if ($uri.Scheme -cne $ExpectedScheme) {
        throw "disallowed URL scheme '$($uri.Scheme)' (expected '$ExpectedScheme')"
    }

    $maxAttempts = 3
    for ($attempt = 1; $attempt -le $maxAttempts; $attempt++) {
        $resp = $null
        $retryable = $false
        $fatal = $false
        $errMsg = $null
        try {
            $req = [System.Net.HttpWebRequest]([System.Net.HttpWebRequest]::Create($uri))
            $req.Method = $Method
            $req.AllowAutoRedirect = $false
            $req.UserAgent = 'shardc-installer'
            $req.Timeout = 30000
            $req.ReadWriteTimeout = 30000

            try {
                $resp = $req.GetResponse()
            } catch {
                $ex = $_.Exception
                while ($null -ne $ex -and -not ($ex -is [System.Net.WebException])) {
                    $ex = $ex.InnerException
                }
                if ($null -eq $ex) {
                    throw
                }
                if ($null -ne $ex.Response) {
                    $resp = $ex.Response
                } else {
                    $retryable = $true
                    $errMsg = $ex.Message
                }
            }

            if ($null -ne $resp) {
                $httpResp = [System.Net.HttpWebResponse]$resp
                $status = [int]$httpResp.StatusCode
                if ($status -in @(301, 302, 303, 307, 308)) {
                    $loc = $httpResp.Headers['Location']
                    if ([string]::IsNullOrWhiteSpace($loc)) {
                        $fatal = $true
                        throw "redirect response ($status) missing Location header from $Url"
                    }
                    $nextUri = [Uri]::new($uri, $loc.Trim())
                    if ($nextUri.Scheme -cne $ExpectedScheme) {
                        $fatal = $true
                        throw "refused redirect to disallowed scheme '$($nextUri.Scheme)' (expected '$ExpectedScheme')"
                    }
                    return @{
                        Kind = 'Redirect'
                        NextUrl = $nextUri.AbsoluteUri
                    }
                }
                if ($status -eq 200) {
                    if (-not [string]::IsNullOrEmpty($OutFile)) {
                        if (Test-Path -LiteralPath $OutFile) {
                            Remove-Item -LiteralPath $OutFile -Force -ErrorAction SilentlyContinue
                        }
                        $inStream = $httpResp.GetResponseStream()
                        try {
                            $outStream = [System.IO.File]::Create($OutFile)
                            try {
                                $inStream.CopyTo($outStream)
                            } finally {
                                $outStream.Dispose()
                            }
                        } finally {
                            $inStream.Dispose()
                        }
                    }
                    return @{
                        Kind = 'Ok'
                        ResponseUri = $httpResp.ResponseUri.AbsoluteUri
                    }
                }
                if ($status -in @(429, 500, 502, 503, 504)) {
                    $retryable = $true
                    $errMsg = "HTTP $status from $Url"
                } else {
                    $fatal = $true
                    throw "HTTP $status from $Url"
                }
            }
        } catch {
            if ($fatal) {
                throw
            }
            if (-not $retryable) {
                $inner = $_.Exception
                $isTransient = $false
                while ($null -ne $inner) {
                    if ($inner -is [System.IO.IOException] -or $inner -is [System.Net.WebException]) {
                        $isTransient = $true
                        break
                    }
                    $inner = $inner.InnerException
                }
                if ($isTransient) {
                    $retryable = $true
                    $errMsg = $_.Exception.Message
                } else {
                    throw
                }
            }
        } finally {
            if ($null -ne $resp) {
                $resp.Dispose()
            }
        }

        if ($attempt -lt $maxAttempts -and $retryable) {
            Start-Sleep -Milliseconds (500 * $attempt)
            continue
        }
        throw $errMsg
    }
}

function Resolve-LatestTag {
    param([string]$RepoSlug)
    $curUrl = "https://github.com/$RepoSlug/releases/latest"
    $maxHops = 5
    $tagUrl = $null

    for ($hop = 0; $hop -le $maxHops; $hop++) {
        $res = Invoke-HttpHopWithRetry -Url $curUrl -Method 'HEAD' -ExpectedScheme 'https' -OutFile ''
        if ($res.Kind -eq 'Redirect') {
            $nextUrl = $res.NextUrl
            if ($nextUrl.Contains('/releases/tag/')) {
                $tagUrl = $nextUrl
                break
            }
            $curUrl = $nextUrl
            continue
        }
        if ($res.ResponseUri.Contains('/releases/tag/')) {
            $tagUrl = $res.ResponseUri
            break
        }
        break
    }

    if ([string]::IsNullOrEmpty($tagUrl)) {
        Write-Err "error: could not resolve latest release tag from $curUrl"
        exit 1
    }

    $cleanUrl = ($tagUrl -replace '[#?].*$', '').TrimEnd('/')
    $idx = $cleanUrl.IndexOf('/releases/tag/')
    if ($idx -lt 0) {
        Write-Err "error: could not resolve latest release tag from redirect URL: $tagUrl"
        exit 1
    }
    $resolvedTag = $cleanUrl.Substring($idx + '/releases/tag/'.Length)
    Assert-ValidVersionTag $resolvedTag
    return $resolvedTag
}

function Invoke-SafeDownload {
    param(
        [string]$Url,
        [string]$OutFile,
        [string]$ExpectedScheme
    )
    $curUrl = $Url
    $maxHops = 5
    for ($hop = 0; $hop -le $maxHops; $hop++) {
        $res = Invoke-HttpHopWithRetry -Url $curUrl -Method 'GET' -ExpectedScheme $ExpectedScheme -OutFile $OutFile
        if ($res.Kind -eq 'Redirect') {
            $curUrl = $res.NextUrl
            continue
        }
        return
    }
    throw "too many redirects downloading $Url"
}

function Remove-StaleOldFiles {
    param(
        [string]$Dir,
        [string]$BaseName
    )
    $oldFiles = @(Get-ChildItem -LiteralPath $Dir -Filter "$BaseName.old*" -File -ErrorAction SilentlyContinue)
    foreach ($f in $oldFiles) {
        Remove-Item -LiteralPath $f.FullName -Force -ErrorAction SilentlyContinue
    }
}

function Install-ReplacingLockedFile {
    param(
        [string]$SourcePath,
        [string]$DestPath
    )
    try {
        Move-Item -LiteralPath $SourcePath -Destination $DestPath -Force
        return
    } catch {
        if (-not (Test-Path -LiteralPath $DestPath)) {
            throw
        }
        $oldPath = "$DestPath.old"
        try {
            Move-Item -LiteralPath $DestPath -Destination $oldPath -Force
        } catch {
            $oldPath = "$DestPath.old.$PID"
            Move-Item -LiteralPath $DestPath -Destination $oldPath -Force
        }
        Move-Item -LiteralPath $SourcePath -Destination $DestPath -Force
    }
}

function Test-WrapperToken {
    param([string]$Token)
    if ([string]::IsNullOrWhiteSpace($Token)) {
        return $null
    }
    if ($Token -match '(?i)(^|[\\/])(kache|sccache)(\.exe)?$') {
        if ($Matches[2] -ieq 'kache') {
            return 'kache'
        }
        return 'sccache'
    }
    if ($Token -match '(?i)(^|[\\/])kache[\\/]shims(-[^\\/]*)?([\\/]|$)') {
        return 'kache'
    }
    return $null
}

function Get-CompetingWrapperKind {
    param([string]$Val)
    if ([string]::IsNullOrWhiteSpace($Val)) {
        return $null
    }
    $s = $Val.Trim().Replace('\\', '\')
    if ($s.Length -ge 2) {
        $first = $s[0]
        $last = $s[$s.Length - 1]
        if (($first -eq '"' -and $last -eq '"') -or ($first -eq "'" -and $last -eq "'")) {
            $inner = $s.Substring(1, $s.Length - 2)
            if ($first -eq "'" -and -not $inner.Contains("'")) {
                $s = $inner.Trim()
            } elseif ($first -eq '"' -and -not ($inner -match '(?<!\\)"')) {
                $s = $inner.Replace('\"', '"').Trim()
            }
        }
    }

    $kind = Test-WrapperToken $s
    if ($null -ne $kind) {
        return $kind
    }

    $tok = ''
    if ($s.StartsWith('"')) {
        if ($s -match '^"((?:[^"\\]|\\.)*)"') {
            $tok = $Matches[1].Replace('\"', '"')
        } else {
            $tok = ($s.Substring(1) -split '\s+')[0]
        }
    } elseif ($s.StartsWith("'")) {
        if ($s -match "^'([^']*)'") {
            $tok = $Matches[1]
        } else {
            $tok = ($s.Substring(1) -split '\s+')[0]
        }
    } else {
        $tok = ($s -split '\s+')[0]
    }
    return (Test-WrapperToken $tok)
}

function Remove-TomlComment {
    param([string]$Line)
    $inDq = $false
    $inSq = $false
    $prev = ''
    $len = $Line.Length
    for ($i = 0; $i -lt $len; $i++) {
        $c = $Line[$i]
        if ($c -eq '"' -and -not $inSq -and $prev -ne '\') {
            $inDq = -not $inDq
        } elseif ($c -eq "'" -and -not $inDq) {
            $inSq = -not $inSq
        } elseif ($c -eq '#' -and -not $inDq -and -not $inSq) {
            return $Line.Substring(0, $i)
        }
        if ($c -eq '\' -and $prev -eq '\') {
            $prev = ''
        } else {
            $prev = [string]$c
        }
    }
    return $Line
}

function Get-TomlWrapperRhs {
    param([string]$Rhs)
    $trimmed = $Rhs.Trim()
    if (-not $trimmed.StartsWith('{')) {
        return $trimmed
    }
    if ($trimmed -match '(?:^|[{,\s])value\s*=\s*("(?:[^"\\]|\\.)*"|''[^'']*'')') {
        return $Matches[1]
    }
    return ''
}

function Invoke-CargoConfigScan {
    param([string[]]$Lines)
    $foundKache = $false
    $foundSccache = $false
    $outLines = New-Object System.Collections.Generic.List[string]
    $keyPattern = '^[ \t]*(rustc-wrapper|build\.rustc-wrapper|rustc-workspace-wrapper|build\.rustc-workspace-wrapper|rustdoc|build\.rustdoc|HOST_CC|HOST_CXX|CC_KNOWN_WRAPPER_CUSTOM|env\.HOST_CC|env\.HOST_CXX|env\.CC_KNOWN_WRAPPER_CUSTOM)[ \t]*=[ \t]*(.+)$'

    foreach ($line in $Lines) {
        $clean = Remove-TomlComment $line
        $matched = $false
        if ($clean -cmatch $keyPattern) {
            $rhsVal = Get-TomlWrapperRhs $Matches[2]
            $kind = Get-CompetingWrapperKind $rhsVal
            if ($kind -eq 'kache') {
                $foundKache = $true
                $matched = $true
            } elseif ($kind -eq 'sccache') {
                $foundSccache = $true
                $matched = $true
            }
        }
        if ($matched) {
            $outLines.Add("# disabled by shardc: $line")
        } else {
            $outLines.Add($line)
        }
    }
    return @{
        FoundKache = $foundKache
        FoundSccache = $foundSccache
        HasHits = ($foundKache -or $foundSccache)
        UpdatedLines = [string[]]$outLines.ToArray()
    }
}

$TmpDir = $null
$StagedExe = $null
$TmpShim = $null

try {
    if ([string]::IsNullOrEmpty($BaseUrl)) {
        if ($Version -ceq 'latest') {
            try {
                $Version = Resolve-LatestTag $Repo
            } catch {
                Write-Err "error: failed to resolve latest release version for ${Repo}: $($_.Exception.Message)"
                exit 1
            }
        }
        $BaseUrl = "https://github.com/$Repo/releases/download/$Version"
        $DownloadProto = 'https'
    }

    $TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("shardc-install-$PID-" + [Guid]::NewGuid().ToString('N').Substring(0, 8))
    New-Item -ItemType Directory -Path $TmpDir -Force | Out-Null

    $Archive = "shardc-$Version-$Target.zip"
    $ArchivePath = Join-Path $TmpDir $Archive
    $ShaSumsPath = Join-Path $TmpDir 'SHA256SUMS'

    Write-Host "Downloading $Archive ($Version)..."
    try {
        Invoke-SafeDownload -Url "$BaseUrl/$Archive" -OutFile $ArchivePath -ExpectedScheme $DownloadProto
        Invoke-SafeDownload -Url "$BaseUrl/SHA256SUMS" -OutFile $ShaSumsPath -ExpectedScheme $DownloadProto
    } catch {
        Write-Err "error: download failed: $($_.Exception.Message)"
        exit 1
    }

    $ExpectedSha = $null
    $shaLines = [System.IO.File]::ReadAllText($ShaSumsPath) -split '\r?\n'
    foreach ($line in $shaLines) {
        if ($line -match '^([0-9a-fA-F]{64})\s+\*?(.+)$') {
            if ($Matches[2] -ceq $Archive) {
                $ExpectedSha = $Matches[1].ToLowerInvariant()
                break
            }
        }
    }
    if ([string]::IsNullOrEmpty($ExpectedSha)) {
        Write-Err "error: no valid SHA-256 entry found for $Archive in SHA256SUMS"
        exit 1
    }

    $ActualSha = (Get-FileHash -Algorithm SHA256 -LiteralPath $ArchivePath).Hash.ToLowerInvariant()
    if ([string]::IsNullOrEmpty($ActualSha) -or ($ExpectedSha -cne $ActualSha)) {
        Write-Err "error: SHA-256 verification failed for $Archive"
        Write-Err "  expected: $ExpectedSha"
        Write-Err "  actual:   $ActualSha"
        exit 1
    }

    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = [System.IO.Compression.ZipFile]::OpenRead($ArchivePath)
    try {
        $shardcEntry = $null
        foreach ($entry in $zip.Entries) {
            $fullName = $entry.FullName
            if ($fullName.StartsWith('/') -or $fullName.StartsWith('\') -or $fullName.Contains('\') -or ($fullName -cmatch '^[A-Za-z]:')) {
                Write-Err "error: unsafe path in release zip: $fullName"
                exit 1
            }
            $segments = $fullName -split '/'
            foreach ($seg in $segments) {
                if ($seg -ceq '..') {
                    Write-Err "error: path traversal entry in release zip: $fullName"
                    exit 1
                }
            }
            if ($fullName -ieq 'shardc.exe') {
                if ($null -ne $shardcEntry) {
                    Write-Err 'error: duplicate shardc.exe entry in release zip'
                    exit 1
                }
                $shardcEntry = $entry
            }
        }
        if ($null -eq $shardcEntry -or $shardcEntry.Length -le 0) {
            Write-Err 'error: release zip did not contain a valid shardc.exe binary'
            exit 1
        }

        $InstallDir = Resolve-NormalizedDir $InstallDir
        $StagedExe = Join-Path $InstallDir ".shardc.tmp.$PID.exe"
        $inStream = $shardcEntry.Open()
        try {
            $outStream = [System.IO.File]::Create($StagedExe)
            try {
                $inStream.CopyTo($outStream)
            } finally {
                $outStream.Dispose()
            }
        } finally {
            $inStream.Dispose()
        }
    } finally {
        $zip.Dispose()
    }

    $InstalledVersion = $null
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $global:LASTEXITCODE = 0
        $verOut = & $StagedExe --version 2>&1
        if ($LASTEXITCODE -ne 0) {
            Write-Err 'error: staged binary failed --version execution check; aborting install'
            exit 1
        }
        $InstalledVersion = ((@($verOut) | Out-String).Trim() -split '\r?\n')[0].Trim()
    } finally {
        $ErrorActionPreference = $prevEap
    }

    Remove-StaleOldFiles $InstallDir 'shardc.exe'
    $InstalledExe = Join-Path $InstallDir 'shardc.exe'
    $WasUpgrade = Test-Path -LiteralPath $InstalledExe -PathType Leaf
    Install-ReplacingLockedFile -SourcePath $StagedExe -DestPath $InstalledExe
    $StagedExe = $null

    $ShimInstalled = $false
    $InstalledShimPath = ''
    if (-not $EffectiveNoShim -and -not [string]::IsNullOrEmpty($ShimDir)) {
        $ShimDir = Resolve-NormalizedDir $ShimDir
        Remove-StaleOldFiles $ShimDir 'cargo.exe'
        $TmpShim = Join-Path $ShimDir ".cargo.tmp.$PID.exe"
        if (Test-Path -LiteralPath $TmpShim) {
            Remove-Item -LiteralPath $TmpShim -Force
        }
        try {
            New-Item -ItemType HardLink -Path $TmpShim -Value $InstalledExe -Force | Out-Null
        } catch {
            Copy-Item -LiteralPath $InstalledExe -Destination $TmpShim -Force
        }
        $InstalledShimPath = Join-Path $ShimDir 'cargo.exe'
        Install-ReplacingLockedFile -SourcePath $TmpShim -DestPath $InstalledShimPath
        $TmpShim = $null
        $ShimInstalled = $true
    }

    # Detect (and optionally disable) competing kache/sccache wrappers.
    $ConflictKache = $false
    $ConflictSccache = $false
    $HasDiskConflicts = $false
    $ConflictCargoCfg = $null
    $ConflictCargoScan = $null
    $ConflictItems = @()
    $DisabledItems = @()
    $KeptItems = @()

    $CargoHomeEnv = Get-EnvVar 'CARGO_HOME'
    $CargoHomeCand = $null
    if (-not [string]::IsNullOrEmpty($CargoHomeEnv)) {
        $CargoHomeCand = $CargoHomeEnv
    } elseif (-not [string]::IsNullOrEmpty($UserProfileDir)) {
        $CargoHomeCand = Join-Path $UserProfileDir '.cargo'
    }
    if (-not [string]::IsNullOrEmpty($CargoHomeCand)) {
        $cfgToml = Join-Path $CargoHomeCand 'config.toml'
        $cfgLegacy = Join-Path $CargoHomeCand 'config'
        $cfgCand = $null
        if (Test-Path -LiteralPath $cfgToml -PathType Leaf) {
            $cfgCand = $cfgToml
        } elseif (Test-Path -LiteralPath $cfgLegacy -PathType Leaf) {
            $cfgCand = $cfgLegacy
        }
        if (-not [string]::IsNullOrEmpty($cfgCand)) {
            $cfgResolved = (Resolve-Path -LiteralPath $cfgCand).ProviderPath
            try {
                $cfgLines = [System.IO.File]::ReadAllLines($cfgResolved)
                $scan = Invoke-CargoConfigScan -Lines $cfgLines
                if ($scan.HasHits) {
                    $HasDiskConflicts = $true
                    $ConflictCargoCfg = $cfgResolved
                    $ConflictCargoScan = $scan
                    if ($scan.FoundKache) { $ConflictKache = $true }
                    if ($scan.FoundSccache) { $ConflictSccache = $true }
                    $ConflictItems += $cfgResolved
                }
            } catch {
                Write-Err "warning: $cfgResolved is not readable; skipping competing wrapper check"
            }
        }
    }

    $FixedWrapperVars = @('RUSTC_WRAPPER', 'RUSTC_WORKSPACE_WRAPPER', 'CARGO_BUILD_RUSTC_WRAPPER', 'CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER')

    $UserConflictVars = @()
    $UserEnvMap = [Environment]::GetEnvironmentVariables('User')
    foreach ($entry in $UserEnvMap.GetEnumerator()) {
        $k = [string]$entry.Key
        $v = [string]$entry.Value
        if (($FixedWrapperVars -icontains $k) -or ($k -match '(?i)^CARGO_TARGET_.*_RUNNER$')) {
            $kind = Get-CompetingWrapperKind $v
            if ($null -ne $kind) {
                $HasDiskConflicts = $true
                if ($kind -eq 'kache') { $ConflictKache = $true }
                if ($kind -eq 'sccache') { $ConflictSccache = $true }
                if ($UserConflictVars -inotcontains $k) {
                    $UserConflictVars += $k
                }
            }
        }
    }
    $UserConflictVars = @($UserConflictVars | Sort-Object)
    foreach ($uv in $UserConflictVars) {
        $ConflictItems += "User env:$uv"
    }

    $ActiveConflictEnvVars = @()
    $ProcEnvMap = [Environment]::GetEnvironmentVariables('Process')
    foreach ($entry in $ProcEnvMap.GetEnumerator()) {
        $k = [string]$entry.Key
        $v = [string]$entry.Value
        if (($FixedWrapperVars -icontains $k) -or ($k -match '(?i)^CARGO_TARGET_.*_RUNNER$')) {
            $kind = Get-CompetingWrapperKind $v
            if ($null -ne $kind) {
                if ($kind -eq 'kache') { $ConflictKache = $true }
                if ($kind -eq 'sccache') { $ConflictSccache = $true }
                if ($ActiveConflictEnvVars -inotcontains $k) {
                    $ActiveConflictEnvVars += $k
                }
            }
        }
    }
    $ActiveConflictEnvVars = @($ActiveConflictEnvVars | Sort-Object)

    if ($HasDiskConflicts) {
        $doDisable = $false
        if ($DisableMode -eq '1') {
            $doDisable = $true
        } elseif ($DisableMode -eq '0') {
            $doDisable = $false
        } else {
            $isInteractive = try {
                [Environment]::UserInteractive -and -not [Console]::IsInputRedirected -and -not [Console]::IsOutputRedirected -and [string]::IsNullOrEmpty($CiEnv)
            } catch {
                $false
            }
            if ($isInteractive) {
                Write-Host ''
                Write-Host "  [!] Competing wrapper(s) detected: $($ConflictItems -join ', ')"
                Write-Host -NoNewline '    Disable them cleanly now (backups saved as *.shardc.bak)? [Y/n] '
                $ans = Read-Host
                if ($null -eq $ans) {
                    $doDisable = $false
                } else {
                    $ansTrim = $ans.Trim()
                    if ($ansTrim -eq '' -or $ansTrim -imatch '^(y|yes)$') {
                        $doDisable = $true
                    } else {
                        $doDisable = $false
                    }
                }
            } else {
                $doDisable = $false
            }
        }

        if ($doDisable) {
            if ($null -ne $ConflictCargoCfg) {
                $bakPath = "$ConflictCargoCfg.shardc.bak"
                $canEditCfg = $true
                if (-not (Test-Path -LiteralPath $bakPath)) {
                    try {
                        [System.IO.File]::Copy($ConflictCargoCfg, $bakPath, $false)
                    } catch {
                        Write-Err "warning: could not create backup $bakPath; skipping edit to $ConflictCargoCfg"
                        $canEditCfg = $false
                    }
                }
                if ($canEditCfg) {
                    try {
                        [System.IO.File]::WriteAllLines($ConflictCargoCfg, [string[]]$ConflictCargoScan.UpdatedLines, [System.Text.UTF8Encoding]::new($false))
                        $DisabledItems += $ConflictCargoCfg
                    } catch {
                        Write-Err "warning: could not write updated $ConflictCargoCfg; skipping"
                        $KeptItems += $ConflictCargoCfg
                    }
                } else {
                    $KeptItems += $ConflictCargoCfg
                }
            }

            foreach ($uv in $UserConflictVars) {
                try {
                    [Environment]::SetEnvironmentVariable($uv, $null, 'User')
                    $DisabledItems += "User env:$uv"
                } catch {
                    Write-Err "warning: could not clear User environment variable $uv"
                    $KeptItems += "User env:$uv"
                }
            }

            if ($ConflictSccache) {
                $sccacheCmd = Get-Command sccache -ErrorAction SilentlyContinue
                if ($null -ne $sccacheCmd) {
                    $prevEap = $ErrorActionPreference
                    $ErrorActionPreference = 'Continue'
                    try {
                        $global:LASTEXITCODE = 0
                        & $sccacheCmd.Source --stop-server *> $null
                    } catch {
                    } finally {
                        $global:LASTEXITCODE = 0
                        $ErrorActionPreference = $prevEap
                    }
                }
            }
        } else {
            $KeptItems = @($ConflictItems)
        }
    }

    # Update persistent User Path in HKCU\Environment and build manual Path hint if needed.
    $PathUpdated = $false
    $ManualPathHint = ''
    $NormInstall = Normalize-PathEntry $InstallDir
    $NormShim = if ($ShimInstalled) { Normalize-PathEntry $ShimDir } else { '' }

    $ProcPathRaw = Get-EnvVar 'Path'
    $ProcPathParts = if ([string]::IsNullOrEmpty($ProcPathRaw)) {
        @()
    } else {
        @($ProcPathRaw -split ';' | ForEach-Object { Normalize-PathEntry $_ } | Where-Object { -not [string]::IsNullOrEmpty($_) })
    }

    if ($ShimInstalled) {
        if ($ModifyPath) {
            $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
            $rawParts = if ([string]::IsNullOrEmpty($userPath)) { @() } else { $userPath -split ';' }
            $filtered = @()
            foreach ($part in $rawParts) {
                $normPart = Normalize-PathEntry $part
                if ([string]::IsNullOrEmpty($normPart)) {
                    continue
                }
                if ($normPart -ieq $NormShim -or $normPart -ieq $NormInstall) {
                    continue
                }
                $filtered += $part.Trim()
            }
            $prepend = @($ShimDir)
            if ($ShimDir -ine $InstallDir) {
                $prepend += $InstallDir
            }
            $newPath = (@($prepend) + @($filtered)) -join ';'
            [Environment]::SetEnvironmentVariable('Path', $newPath, 'User')
            $PathUpdated = $true
        } else {
            if ($ProcPathParts -inotcontains $NormShim) {
                $hintDirs = if ($ShimDir -ine $InstallDir) { "$ShimDir;$InstallDir" } else { $ShimDir }
                $ManualPathHint = "`$env:Path = `"$hintDirs;`$env:Path`""
            }
        }
    } else {
        if ($ProcPathParts -inotcontains $NormInstall) {
            $ManualPathHint = "`$env:Path = `"$InstallDir;`$env:Path`""
        }
    }

    # Check whether Path is already active in this process and whether user is logged in.
    $PathActive = ($ProcPathParts -icontains $NormInstall)
    if ($ShimInstalled) {
        if ($ProcPathParts -inotcontains $NormShim) {
            $PathActive = $false
        } else {
            $resolvedCargo = Get-Command cargo -ErrorAction SilentlyContinue
            if ($null -eq $resolvedCargo -or (Normalize-PathEntry $resolvedCargo.Source) -ine (Normalize-PathEntry $InstalledShimPath)) {
                $PathActive = $false
            }
        }
    }

    $AlreadyLoggedIn = $false
    $XdgConfigHome = Get-EnvVar 'XDG_CONFIG_HOME'
    $AppDataDir = Get-EnvVar 'APPDATA'
    $TokenFile = $null
    if (-not [string]::IsNullOrEmpty($XdgConfigHome)) {
        $TokenFile = Join-Path (Join-Path $XdgConfigHome 'shardc') 'token'
    } elseif (-not [string]::IsNullOrEmpty($AppDataDir)) {
        $TokenFile = Join-Path (Join-Path $AppDataDir 'shardc') 'token'
    }
    if (-not [string]::IsNullOrEmpty($TokenFile) -and (Test-Path -LiteralPath $TokenFile -PathType Leaf)) {
        $AlreadyLoggedIn = $true
    }

    $DisplayVer = if (-not [string]::IsNullOrEmpty($InstalledVersion)) {
        if ($InstalledVersion.StartsWith('shardc ')) { $InstalledVersion.Substring(7) } else { $InstalledVersion }
    } else {
        $Version
    }
    if (-not $DisplayVer.StartsWith('v')) {
        $DisplayVer = "v$DisplayVer"
    }

    $BannerText = "shardc $DisplayVer - Distributed Rust Compilation"
    $InnerWidth = [Math]::Max(55, $BannerText.Length + 4)
    $PadLen = $InnerWidth - $BannerText.Length - 2
    $Border = '+' + ('-' * $InnerWidth) + '+'
    $BinLabel = if ($WasUpgrade) { 'Upgraded  ' } else { 'Binary    ' }

    Write-Host ''
    Write-Host $Border
    Write-Host ("|  " + $BannerText + (' ' * $PadLen) + '|')
    Write-Host $Border

    Write-Host "  [ok] Verified    SHA-256 ($Target)"
    Write-Host "  [ok] $BinLabel  $InstalledExe"
    if ($ShimInstalled) {
        $shimState = if ($AlreadyLoggedIn) { '(active)' } else { '(inactive until login)' }
        Write-Host "  [ok] Cargo shim  $InstalledShimPath $shimState"
    }
    if ($PathUpdated) {
        Write-Host '  [ok] PATH        User Path updated (HKCU\Environment)'
    }
    if ($DisabledItems.Count -gt 0) {
        Write-Host "  [ok] Disabled    $($DisabledItems -join ', ') (backups saved as *.shardc.bak)"
    }
    if ($KeptItems.Count -gt 0) {
        Write-Host "  [!]  Conflicts   $($KeptItems -join ', ')"
    }
    if ($ActiveConflictEnvVars.Count -gt 0) {
        Write-Host "  [!]  Active env  $($ActiveConflictEnvVars -join ' ')"
    }

    if ($KeptItems.Count -gt 0) {
        Write-Host ''
        Write-Host 'Disable competing wrappers cleanly:'
        Write-Host '  & ([scriptblock]::Create((irm https://shardc.dev/install.ps1))) --disable-other-wrappers'
    }

    if (-not [string]::IsNullOrEmpty($ManualPathHint)) {
        Write-Host ''
        Write-Host 'Add shardc to your PATH:'
        Write-Host "  $ManualPathHint"
    }

    Write-Host ''
    Write-Host 'Get started:'
    if ($ActiveConflictEnvVars.Count -gt 0) {
        $envTargets = ($ActiveConflictEnvVars | ForEach-Object { "Env:$_" }) -join ', '
        Write-Host "  Remove-Item $envTargets   # clear competing wrapper env"
    }
    if ($ActiveConflictEnvVars.Count -gt 0 -or (-not $PathActive -and [string]::IsNullOrEmpty($ManualPathHint))) {
        Write-Host '  # Open a new terminal window to reload PATH'
    }
    if (-not $AlreadyLoggedIn) {
        Write-Host '  shardc login             # sign in & link this machine'
    }
    if ($ShimInstalled) {
        Write-Host '  cargo build --release    # offloads to cloud CPUs automatically'
    } else {
        Write-Host '  shardc cargo build --release  # offloads to cloud CPUs'
    }

    Write-Host ''
    Write-Host "Tip: Run 'shardc doctor' anytime to check your connection."
} finally {
    if (-not [string]::IsNullOrEmpty($TmpShim) -and (Test-Path -LiteralPath $TmpShim)) {
        Remove-Item -LiteralPath $TmpShim -Force -ErrorAction SilentlyContinue
    }
    if (-not [string]::IsNullOrEmpty($StagedExe) -and (Test-Path -LiteralPath $StagedExe)) {
        Remove-Item -LiteralPath $StagedExe -Force -ErrorAction SilentlyContinue
    }
    if (-not [string]::IsNullOrEmpty($TmpDir) -and (Test-Path -LiteralPath $TmpDir)) {
        Remove-Item -LiteralPath $TmpDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

$global:LASTEXITCODE = 0
