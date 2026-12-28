<#
  get-latest.ps1 - used by websetup.nsi. Works with Windows PowerShell 5.1.

  Finds the newest GitHub release, downloads TheoSecurity.exe and TheoSecurity.exe.sha256,
  verifies them and leaves in -OutDir:  TheoSecurity.exe, version.txt, sha256.txt

  It never runs the downloaded file. Nothing is left behind unless every check passes.

  Exit codes (websetup.nsi turns these into messages):
     0 verified download ready      22 GitHub rate limit
    10 already up to date           23 proxy needs sign-in
    20 offline / server error       24 release or asset missing
    21 TLS / certificate error      25 file failed verification
     1 anything else
#>
param(
    [Parameter(Mandatory)][string]$OutDir,
    [string]$InstalledExe = '',
    [switch]$Force,
    # Overridable only so the script can be tested against a local server.
    [string]$ApiUrl = 'https://api.github.com/repos/learnfromfail210/Theo-Security/releases/latest',
    [string]$DownloadPrefix = 'https://github.com/learnfromfail210/Theo-Security/releases/download/'
)

$ErrorActionPreference = 'Stop'

# ---- settings -------------------------------------------------------------
$AssetName    = 'TheoSecurity.exe'
$SumName      = 'TheoSecurity.exe.sha256'
$MinVersion   = [version]'2.0.1.0'     # 2.0.0 could not start on Windows
$MaxAttempts  = 4
$TimeoutMs    = 30000
$MaxBytes     = 100MB
# CODE SIGNING HOOK: once releases are signed, put your certificate thumbprint here.
# Setup will then refuse any file that is not validly signed with that certificate.
$SignerThumbprint = ''

# ---- helpers --------------------------------------------------------------
function Fail([int]$Code, [string]$Message) {
    $e = New-Object System.Exception $Message
    $e.Data['Code'] = $Code
    throw $e
}

# Turns "v2.1" or "2.0.0" into a four-part version so comparisons behave.
function ConvertTo-Version([string]$Text) {
    if ($Text -notmatch '^\s*v?(\d+(\.\d+){1,3})\s*$') { Fail 24 "Unrecognised version '$Text'." }
    $parts = @($Matches[1].Split('.'))
    while ($parts.Count -lt 4) { $parts += '0' }
    [version]($parts -join '.')
}

function Get-FileVersion([string]$Path) {
    $i = [Diagnostics.FileVersionInfo]::GetVersionInfo($Path)
    New-Object Version $i.FileMajorPart, $i.FileMinorPart, $i.FileBuildPart, $i.FilePrivatePart
}

# One HTTP GET to a file. Retries temporary failures, explains permanent ones.
# Uses the Windows system proxy and the signed-in user's proxy credentials.
function Save-Url([string]$Url, [string]$Path) {
    $partial = "$Path.partial"
    for ($attempt = 1; ; $attempt++) {
        $response = $null; $in = $null; $out = $null
        try {
            $request = [Net.HttpWebRequest]::Create($Url)
            $request.UserAgent = 'TheoSecurity-Setup'
            $request.Timeout = $TimeoutMs
            $request.ReadWriteTimeout = $TimeoutMs
            if ($request.Proxy) { $request.Proxy.Credentials = [Net.CredentialCache]::DefaultCredentials }

            $response = $request.GetResponse()
            if ([int]$response.StatusCode -ne 200) { Fail 20 "Unexpected HTTP status $([int]$response.StatusCode)." }
            if ($response.ResponseUri.Scheme -ne $request.RequestUri.Scheme) { Fail 21 'The download was redirected to an insecure address.' }

            $in = $response.GetResponseStream()
            $out = [IO.File]::Create($partial)
            $buffer = New-Object byte[] 65536
            $total = 0
            while (($n = $in.Read($buffer, 0, $buffer.Length)) -gt 0) {
                $total += $n
                if ($total -gt $MaxBytes) { Fail 25 'The download is unexpectedly large.' }
                $out.Write($buffer, 0, $n)
            }
            if ($response.ContentLength -ge 0 -and $total -ne $response.ContentLength) {
                throw (New-Object IO.IOException 'The download was cut off.')
            }
            $out.Close(); $out = $null
            Move-Item -LiteralPath $partial -Destination $Path -Force
            return
        }
        catch {
            $err = $_.Exception
            if ($err.Data.Contains('Code')) { throw }      # already explained
            # PowerShell wraps .NET errors; unwrap to reach the WebException.
            while ($err.InnerException -and -not ($err -is [Net.WebException])) { $err = $err.InnerException }

            $status = 0; $remaining = $null; $reset = $null; $kind = ''
            if ($err -is [Net.WebException]) {
                $kind = [string]$err.Status
                if ($err.Response) {
                    $status = [int]$err.Response.StatusCode
                    $remaining = $err.Response.Headers['X-RateLimit-Remaining']
                    $reset = $err.Response.Headers['X-RateLimit-Reset']
                    $err.Response.Close()
                }
            }

            # Permanent problems: stop at once.
            if (($status -eq 403 -or $status -eq 429) -and $remaining -eq '0') {
                $when = 'later'
                if ($reset) { $when = 'after ' + [DateTimeOffset]::FromUnixTimeSeconds([long]$reset).LocalDateTime.ToString('HH:mm') }
                Fail 22 "GitHub's download limit for your network is used up. Try again $when."
            }
            if ($status -eq 407) { Fail 23 'Your proxy requires a sign-in that setup cannot provide.' }
            if ($status -eq 404) { Fail 24 'No published release or file was found on GitHub.' }
            if ($kind -eq 'TrustFailure' -or $kind -eq 'SecureChannelFailure') {
                Fail 21 'A secure connection could not be made. Check the date and time, and any antivirus or proxy that inspects HTTPS.'
            }
            if ($status -ge 400 -and $status -lt 500 -and $status -ne 408 -and $status -ne 429) {
                Fail 20 "GitHub refused the request (HTTP $status)."
            }

            # Temporary problems: wait 2, 4, 8 seconds and try again.
            if ($attempt -ge $MaxAttempts) {
                $detail = if ($status) { "HTTP $status" } else { $err.Message }
                Fail 20 "Could not reach GitHub after $MaxAttempts tries ($detail). Are you offline?"
            }
            Write-Output "Attempt $attempt failed, retrying..." | Out-Host
            Start-Sleep -Seconds ([math]::Pow(2, $attempt))
        }
        finally {
            if ($out) { $out.Close() }
            if ($in) { $in.Close() }
            if ($response) { $response.Close() }
            if (Test-Path -LiteralPath $partial) { Remove-Item -LiteralPath $partial -Force -ErrorAction SilentlyContinue }
        }
    }
}

# Only an exact name from this repository's release downloads is accepted.
function Get-Asset($Release, [string]$Name) {
    $found = @($Release.assets | Where-Object { $_.name -ceq $Name -and $_.state -eq 'uploaded' })
    if ($found.Count -ne 1) { Fail 24 "Release $($Release.tag_name) has no file named exactly '$Name'." }
    if (-not ([string]$found[0].browser_download_url).StartsWith($DownloadPrefix, [StringComparison]::Ordinal)) {
        Fail 24 'The release file points to an unexpected address.'
    }
    $found[0]
}

# Must be a 32-bit (PE32, x86 header) .NET program, as built by build.sh.
function Test-Payload([string]$Path) {
    $b = [IO.File]::ReadAllBytes($Path)
    if ($b.Length -lt 512 -or $b[0] -ne 0x4D -or $b[1] -ne 0x5A) { return $false }
    $pe = [BitConverter]::ToInt32($b, 0x3C)
    if ($pe -lt 0 -or $pe + 256 -gt $b.Length) { return $false }
    if ([BitConverter]::ToUInt32($b, $pe) -ne 0x4550) { return $false }        # "PE\0\0"
    if ([BitConverter]::ToUInt16($b, $pe + 4) -ne 0x014C) { return $false }    # machine x86 / AnyCPU
    if ([BitConverter]::ToUInt16($b, $pe + 24) -ne 0x010B) { return $false }   # PE32
    return [BitConverter]::ToUInt32($b, $pe + 24 + 208) -ne 0                  # has a .NET header
}

# Removes uninstaller leftovers (%TEMP%\~nsu*.tmp) that belong to THIS product only.
# Other programs use the same folder names, so each one is checked first.
function Remove-OwnLeftovers {
    foreach ($dir in @(Get-ChildItem -LiteralPath ([IO.Path]::GetTempPath()) -Directory -Filter '~nsu*.tmp' -ErrorAction SilentlyContinue)) {
        $exes = @(Get-ChildItem -LiteralPath $dir.FullName -Filter '*.exe' -ErrorAction SilentlyContinue)
        $others = @($exes | Where-Object { [Diagnostics.FileVersionInfo]::GetVersionInfo($_.FullName).ProductName -ne 'Theo Security' })
        if ($exes.Count -gt 0 -and $others.Count -eq 0) {
            Remove-Item -LiteralPath $dir.FullName -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

# ---- main -----------------------------------------------------------------
$exe = Join-Path $OutDir $AssetName
$sum = Join-Path $OutDir $SumName
$json = Join-Path $OutDir 'release.json'
$code = 1
try {
    Remove-OwnLeftovers
    # TLS 1.2 for older .NET defaults. Certificate checking is never turned off.
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

    Save-Url $ApiUrl $json
    try { $release = [IO.File]::ReadAllText($json) | ConvertFrom-Json }
    catch { Fail 20 'GitHub sent an unreadable answer (a sign-in page from your network can cause this).' }
    if ($release.draft -or $release.prerelease) { Fail 24 'The latest release is a draft or pre-release.' }

    $version = ConvertTo-Version $release.tag_name
    if ($version -lt $MinVersion) { Fail 24 "Release $($release.tag_name) is older than version $MinVersion." }

    if (-not $Force -and $InstalledExe -and (Test-Path -LiteralPath $InstalledExe)) {
        $have = Get-FileVersion $InstalledExe
        if ($have -ge $version) {
            Fail 10 "Version $have is already installed."
        }
    }

    $asset = Get-Asset $release $AssetName
    $sumAsset = Get-Asset $release $SumName
    Save-Url $sumAsset.browser_download_url $sum
    Save-Url $asset.browser_download_url $exe

    # The checksum file holds: <64 hex digits>  TheoSecurity.exe
    $pattern = '^\s*([0-9A-Fa-f]{64})[ \t]+\*?' + [regex]::Escape($AssetName) + '\s*$'
    if ([IO.File]::ReadAllText($sum) -notmatch $pattern) { Fail 25 'The published checksum file is not valid.' }
    $expected = $Matches[1].ToLowerInvariant()
    $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $exe).Hash.ToLowerInvariant()
    if ($actual -ne $expected) { Fail 25 'The download does not match its checksum (damaged or altered).' }
    # GitHub also records a digest for uploads; when present it must agree.
    if ($asset.digest -and $asset.digest -ne "sha256:$actual") { Fail 25 'The download does not match the checksum GitHub recorded.' }

    if (-not (Test-Payload $exe)) { Fail 25 'The file is not the expected 32-bit Windows app.' }
    $fileVersion = Get-FileVersion $exe
    if ($fileVersion -ne $version) { Fail 25 "The file says version $fileVersion but the release says $version." }

    if ($SignerThumbprint) {
        $signature = Get-AuthenticodeSignature -LiteralPath $exe
        if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Thumbprint -ne $SignerThumbprint) {
            Fail 25 'The file is not signed by the expected publisher.'
        }
    }

    [IO.File]::WriteAllText((Join-Path $OutDir 'version.txt'), [string]$version)
    [IO.File]::WriteAllText((Join-Path $OutDir 'sha256.txt'), $actual)
    Write-Output "Verified version $version."
    $code = 0
}
catch {
    if ($_.Exception.Data.Contains('Code')) { $code = $_.Exception.Data['Code'] }
    $label = if ($code -eq 10) { '' } else { 'Error: ' }
    Write-Output "$label$($_.Exception.Message)"
}
finally {
    Remove-Item -LiteralPath $json, $sum -Force -ErrorAction SilentlyContinue
    if ($code -ne 0) { Remove-Item -LiteralPath $exe -Force -ErrorAction SilentlyContinue }
}
exit $code
