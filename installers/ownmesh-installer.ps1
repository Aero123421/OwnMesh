# OwnMesh portable installer (Windows x64).
#
# Trust model (fail-closed):
#   1. Verify SHA256SUMS.minisig with minisign against the pinned OwnMesh public key
#      embedded below before trusting any checksum line. A downloaded or
#      script-adjacent minisign.pub is never consulted; OWNMESH_MINISIGN_PUB is an
#      explicit operator override and only its exact line-2 key is used.
#   2. Verify the archive SHA-256 from the trusted sums (duplicate names refused).
#   3. Refuse a release-meta/version mismatch and any downgrade of an existing
#      install unless OWNMESH_ALLOW_DOWNGRADE=1.
#   4. Extract only required binaries. Never evaluate remote script text in-process.
#
# Downloads use TLS 1.2/1.3 and follow at most five redirects manually; every
# hop must be HTTPS to an exact allow-listed host (no automatic redirects).
#
# The one-line bootstrap downloads this script to a local temporary path. Release
# binaries still require the independent OwnMesh signature below. Minisign itself
# is bootstrapped from a pinned archive hash when it is not already installed.

& {
    Set-StrictMode -Version Latest
    $ErrorActionPreference = "Stop"
    $ProgressPreference = "SilentlyContinue"

    # Windows PowerShell 5.1 started from pwsh inherits Core's PSModulePath.
    # Desktop cmdlets (Unblock-File, ConvertFrom-Json) then fail to auto-load
    # because Core's Microsoft.PowerShell.Utility is tried first. Keep the 5.1
    # system module directory first; do not load user-writable module paths.
    if ($PSVersionTable.PSVersion.Major -lt 6) {
        $desktopModules = [IO.Path]::GetFullPath((Join-Path $PSHOME "Modules"))
        $env:PSModulePath = $desktopModules
    }

    $Repository = "Aero123421/OwnMesh"
    $RequestedVersion = if ($env:OWNMESH_VERSION) { $env:OWNMESH_VERSION } else { "latest" }
    $InstallDir = if ($env:OWNMESH_INSTALL_DIR) {
        $env:OWNMESH_INSTALL_DIR
    } else {
        Join-Path $env:LOCALAPPDATA "Programs\OwnMesh"
    }
    $AssetDir = $env:OWNMESH_ASSET_DIR
    $BaseUrlOverride = $env:OWNMESH_BASE_URL
    $MinisignBin = $env:OWNMESH_MINISIGN
    $MinisignPubOverride = $env:OWNMESH_MINISIGN_PUB
    $MaxRedirectHops = 5
    $RequiredBinaries = @(
        "ownmesh.exe",
        "ownmesh-tui.exe",
        "ownmeshd.exe",
        "ownmesh-session-host.exe",
        "ownmesh-broker.exe"
    )

    # Pinned OwnMesh minisign trust root (docs/release-keys/minisign.pub).
    $PinnedMinisignPubComment = "untrusted comment: minisign public key C596813EFB0946A4"
    $PinnedMinisignPubKey = "RWSkRgn7PoGWxQVPfPTcZzF3P8Wi5JMb+EOydWtYYosHDIEsLUnGl8eI"
    $PinnedMinisignUrl = "https://github.com/jedisct1/minisign/releases/download/0.11/minisign-0.11-win64.zip"
    $PinnedMinisignSha256 = "b9c31c2c3034f81f0e5f5d92cbcc20e67a9671b6e5455661588638848dc58031"

    function Test-Injection {
        param([Parameter(Mandatory)][string]$Label, [Parameter(Mandatory)][string]$Value)
        if ($Value -match '[\r\n`$|&;<>]') {
            throw "Refusing $Label with shell metacharacters"
        }
    }

    function Normalize-Version {
        param([Parameter(Mandatory)][string]$Version)
        if ($Version -eq "latest") { return "latest" }
        if ($Version -notmatch '^v?\d+\.\d+\.\d+(?:[-.][0-9A-Za-z.-]+)?$') {
            throw "Invalid OWNMESH_VERSION '$Version' (expected latest, 1.2.3, or v1.2.3)"
        }
        if ($Version.StartsWith("v", [StringComparison]::Ordinal)) { return $Version }
        return "v$Version"
    }

    function Assert-SafeUrl {
        param([Parameter(Mandatory)][string]$Url)
        $uri = [Uri]$Url
        if ($uri.Scheme -ne "https") { throw "Refusing non-https URL" }
        if (-not [string]::IsNullOrEmpty($uri.UserInfo)) { throw "Refusing URL with userinfo" }
        if ($Url.Contains("..")) { throw "Refusing URL containing .." }
        if (-not $uri.IsDefaultPort) { throw "Refusing URL with a non-default port" }
        # Exact host match only: subdomains and look-alike suffixes never inherit trust.
        $hostName = $uri.Host.ToLowerInvariant()
        $allowed = @(
            "github.com",
            "api.github.com",
            "objects.githubusercontent.com",
            "release-assets.githubusercontent.com"
        )
        if ($allowed -notcontains $hostName) {
            throw "OWNMESH_BASE_URL host is not on the GitHub release allow-list: $hostName"
        }
    }

    # Manual redirect walk: every hop is re-validated by Assert-SafeUrl before it
    # is requested, so a redirect can never reach an untrusted host or scheme.
    function Invoke-SafeDownload {
        param(
            [Parameter(Mandatory)][string]$Url,
            [Parameter(Mandatory)][string]$Destination
        )
        $current = $Url
        for ($hop = 0; $hop -le $MaxRedirectHops; $hop++) {
            Assert-SafeUrl $current
            $request = [Net.HttpWebRequest]::Create($current)
            $request.AllowAutoRedirect = $false
            $request.UserAgent = "ownmesh-installer"
            $request.Timeout = 600000
            $response = $request.GetResponse()
            try {
                $status = [int]$response.StatusCode
                if ($status -ge 300 -and $status -lt 400) {
                    $location = $response.Headers["Location"]
                    if (-not $location) { throw "Refusing redirect without a Location header" }
                    $current = ([Uri]::new([Uri]$current, $location)).AbsoluteUri
                    continue
                }
                if ($status -ne 200) { throw "Unexpected HTTP status $status" }
                $body = $response.GetResponseStream()
                $output = [IO.File]::Create($Destination)
                try {
                    $body.CopyTo($output)
                } finally {
                    $output.Dispose()
                    $body.Dispose()
                }
                return
            } finally {
                $response.Dispose()
            }
        }
        throw "Refusing more than $MaxRedirectHops redirects"
    }

    function Copy-ReleaseAsset {
        param(
            [Parameter(Mandatory)][string]$Name,
            [Parameter(Mandatory)][string]$Destination
        )
        if ($Name -match '[\\/]|\.\.') {
            throw "Refusing unsafe asset name '$Name'"
        }
        if ($AssetDir) {
            if (-not (Test-Path -LiteralPath $AssetDir -PathType Container)) {
                throw "OWNMESH_ASSET_DIR is not a directory: $AssetDir"
            }
            $source = Join-Path $AssetDir $Name
            if (-not (Test-Path -LiteralPath $source -PathType Leaf)) {
                throw "Asset not found in OWNMESH_ASSET_DIR: $Name"
            }
            Copy-Item -LiteralPath $source -Destination $Destination
            return
        }
        $url = "$BaseUrl/$Name"
        Assert-SafeUrl $url
        try {
            Invoke-SafeDownload -Url $url -Destination $Destination
        } catch {
            throw "Download failed for $Name (HTTP error, 404, or refused redirect): $($_.Exception.Message)"
        }
    }

    function Move-InstalledBinary {
        param(
            [Parameter(Mandatory)][string]$Source,
            [Parameter(Mandatory)][string]$Destination
        )

        # A just-stopped daemon/session host or an antivirus scanner can retain a
        # Windows image handle briefly. Retry only the Win32 sharing/lock shapes;
        # every other error remains fail-fast and the outer transaction rolls back.
        $maxAttempts = 25
        for ($attempt = 1; $attempt -le $maxAttempts; $attempt++) {
            try {
                if (Test-Path -LiteralPath $Destination -PathType Leaf) {
                    # Atomic same-volume swap of an existing binary (no delete window).
                    # [NullString] keeps "no backup" from becoming "" (which throws).
                    [IO.File]::Replace($Source, $Destination, [NullString]::Value)
                } else {
                    Move-Item -LiteralPath $Source -Destination $Destination -ErrorAction Stop
                }
                return
            } catch {
                $ex = $_.Exception
                if ($ex -is [System.Management.Automation.MethodInvocationException] -and $ex.InnerException) {
                    $ex = $ex.InnerException
                }
                $win32Code = $ex.HResult -band 0xffff
                $retryable = $win32Code -in @(32, 33, 183, 1175)
                if (-not $retryable) { throw }

                $leaf = [IO.Path]::GetFileName($Destination)
                if ($attempt -eq $maxAttempts) {
                    throw "Cannot replace $leaf because it is still in use. Close active OwnMesh sessions, run 'ownmesh service stop', and retry."
                }
                if ($attempt -eq 1) {
                    Write-Host "Waiting for a running OwnMesh process to release $leaf..."
                }
                Start-Sleep -Milliseconds 200
            }
        }
    }

    function Get-OwnMeshFileSha256 {
        param([Parameter(Mandatory)][string]$LiteralPath)
        if (-not (Test-Path -LiteralPath $LiteralPath -PathType Leaf)) {
            throw "SHA-256 target is not a file: $LiteralPath"
        }
        # Do not use the Utility-module file-hash cmdlet: it is missing when
        # Windows PowerShell 5.1 inherits a Core PSModulePath.
        $stream = [IO.File]::Open(
            $LiteralPath,
            [IO.FileMode]::Open,
            [IO.FileAccess]::Read,
            [IO.FileShare]::Read
        )
        try {
            $sha = [Security.Cryptography.SHA256]::Create()
            try {
                $bytes = $sha.ComputeHash($stream)
                return ([BitConverter]::ToString($bytes)).Replace("-", "").ToLowerInvariant()
            } finally {
                $sha.Dispose()
            }
        } finally {
            $stream.Dispose()
        }
    }

    function Invoke-OwnMeshSchTasks {
        param(
            [Parameter(Mandatory)][ValidateSet("Query", "End", "Run")][string]$Action,
            [Parameter(Mandatory)][string]$TaskName
        )

        if ($TaskName -cnotin @("OwnMesh-ownmeshd", "OwnMesh\ownmeshd")) {
            throw "Refusing unlisted scheduled task name"
        }

        # Windows PowerShell 5.1 wraps native stderr as NativeCommandError. With
        # $ErrorActionPreference Stop that becomes terminating even under *>$null,
        # so a missing OwnMesh scheduled task aborted upgrades. Route through cmd
        # and temporarily ignore native errors; only the exit code is authoritative.
        $previousEap = $ErrorActionPreference
        $previousNative = $null
        if (Test-Path -LiteralPath variable:PSNativeCommandUseErrorActionPreference) {
            $previousNative = $PSNativeCommandUseErrorActionPreference
            $PSNativeCommandUseErrorActionPreference = $false
        }
        try {
            $ErrorActionPreference = "Continue"
            cmd.exe /c "schtasks.exe /$Action /TN `"$TaskName`" 1>nul 2>nul" | Out-Null
            return $LASTEXITCODE
        } finally {
            $ErrorActionPreference = $previousEap
            if ($null -ne $previousNative) {
                $PSNativeCommandUseErrorActionPreference = $previousNative
            }
        }
    }

    # Locale-independent last-run result via the Task Scheduler COM API
    # (numeric LastTaskResult / State). `schtasks /Query /FO LIST /V` text is
    # localized and cannot be the readiness authority. $null means the probe
    # could not run; polling continues rather than inventing a failure.
    function Get-OwnMeshScheduledTaskRun {
        foreach ($taskName in @("OwnMesh-ownmeshd", "OwnMesh\ownmeshd")) {
            try {
                $service = New-Object -ComObject Schedule.Service
                $service.Connect()
                if ($taskName.Contains("\")) {
                    $parts = $taskName.Split("\")
                    $folder = $service.GetFolder("\" + $parts[0])
                    $task = $folder.GetTask($parts[1])
                } else {
                    $folder = $service.GetFolder("\")
                    $task = $folder.GetTask($taskName)
                }
                return @{
                    State = [int]$task.State
                    LastTaskResult = [int64]$task.LastTaskResult
                }
            } catch {
                # Missing task, COM unavailable, or folder mismatch: try the
                # next well-known name. Never treat a probe failure as a
                # terminal task result.
            }
        }
        return $null
    }

    function Test-OwnMeshScheduledTaskTerminalFailure {
        param(
            $Run,
            [bool]$SawRunning = $false
        )
        if ($null -eq $Run) { return $false }
        $state = [int]$Run.State
        $result = [int64]$Run.LastTaskResult
        # TASK_STATE_DISABLED = 1: this instance will not start.
        if ($state -eq 1) { return $true }
        # TASK_STATE_QUEUED = 2, TASK_STATE_RUNNING = 4: this instance is live.
        if ($state -eq 2 -or $state -eq 4) { return $false }
        if ($result -eq 0) { return $false }
        # Informational scheduler HRESULTs, not action failures:
        # 0x00041300 SCHED_S_TASK_READY, 0x00041301 SCHED_S_TASK_RUNNING,
        # 0x00041303 SCHED_S_TASK_HAS_NOT_RUN.
        # 0x00041306 is SCHED_S_TASK_TERMINATED (completed instance), not
        # SCHED_S_TASK_DISABLED (0x00041302). Disabled is State = 1 above.
        if ($result -in @(267008, 267009, 267011)) { return $false }
        # TASK_STATE_READY (3) with leftover LastTaskResult is the previous
        # crash/stop, not this instance. Fail only after this poll loop
        # observed RUNNING.
        if (-not $SawRunning) { return $false }
        return $true
    }

    # Shared with `ownmesh update`: poll authenticated `ownmesh --json status`
    # until daemon.version matches the installed CLI, or the bounded deadline
    # elapses. Authenticated status is the readiness authority. COM last-run
    # is a hint after this instance has been observed running, or when the
    # task is disabled.
    function Wait-OwnMeshDaemonReady {
        param(
            [Parameter(Mandatory)][string]$OwnMeshPath,
            [Parameter(Mandatory)][string]$ExpectedVersion,
            [int]$TimeoutSeconds = 20,
            [int]$PollMilliseconds = 200
        )
        if ($TimeoutSeconds -lt 1) { throw "TimeoutSeconds must be >= 1" }
        if ($PollMilliseconds -lt 1) { throw "PollMilliseconds must be >= 1" }
        # Stopwatch is monotonic. A backward wall-clock correction on a newly
        # imaged or just-booted machine must not silently extend rollback time.
        $elapsed = [Diagnostics.Stopwatch]::StartNew()
        $timeoutMilliseconds = [int64]$TimeoutSeconds * 1000
        $sawRunning = $false
        # Native stderr is expected while the daemon is starting. Windows
        # PowerShell 5.1 can wrap it as NativeCommandError, and newer
        # PowerShell can promote it through this preference variable. Neither
        # is readiness authority; only exit code plus parsed status is.
        $previousEap = $ErrorActionPreference
        $hadNativePreference = Test-Path -LiteralPath variable:PSNativeCommandUseErrorActionPreference
        $previousNativePreference = $null
        if ($hadNativePreference) {
            $previousNativePreference = $PSNativeCommandUseErrorActionPreference
            $PSNativeCommandUseErrorActionPreference = $false
        }
        try {
            $ErrorActionPreference = "Continue"
            while ($true) {
                # Numeric COM state/result only. Localized task text is never
                # parsed, and a failed COM probe returns $null and merely keeps
                # polling; it is not authoritative evidence of absence.
                $run = Get-OwnMeshScheduledTaskRun
                if ($null -ne $run -and [int]$run.State -eq 4) { $sawRunning = $true }
                if (Test-OwnMeshScheduledTaskTerminalFailure -Run $run -SawRunning $sawRunning) {
                    if ([int]$run.State -eq 1) {
                        throw "Scheduled task is disabled"
                    }
                    throw ("Scheduled task action failed with last run result {0}" -f [int64]$run.LastTaskResult)
                }
                $statusText = (& $OwnMeshPath --json status 2>$null | Out-String)
                $statusCode = $LASTEXITCODE
                if ($statusCode -eq 0 -and -not [string]::IsNullOrWhiteSpace($statusText)) {
                    try {
                        $status = $statusText | ConvertFrom-Json -ErrorAction Stop
                        $daemon = $null
                        if ($status.PSObject.Properties.Name -contains "daemon") {
                            $daemon = $status.daemon
                        }
                        if ($null -ne $daemon -and
                            $daemon.PSObject.Properties.Name -contains "version" -and
                            $daemon.version -eq $ExpectedVersion) {
                            return
                        }
                    } catch {
                        # Partial JSON while the daemon is still coming up.
                    }
                }
                if ($elapsed.ElapsedMilliseconds -ge $timeoutMilliseconds) {
                    throw "Updated OwnMesh daemon did not become ready with the expected version"
                }
                Start-Sleep -Milliseconds $PollMilliseconds
            }
        } finally {
            $ErrorActionPreference = $previousEap
            if ($hadNativePreference) {
                $PSNativeCommandUseErrorActionPreference = $previousNativePreference
            }
        }
    }

    function Stop-InstalledOwnMeshProcesses {
        param(
            [Parameter(Mandatory)][string]$TargetDir,
            [Parameter(Mandatory)][string[]]$BinaryNames
        )

        $allowed = @{}
        foreach ($name in $BinaryNames) {
            $path = [IO.Path]::GetFullPath((Join-Path $TargetDir $name))
            $allowed[$path] = $true
        }

        # Do not execute the pre-existing binary: the signed payload has not
        # replaced it yet. Stop only known scheduled-task names and processes
        # whose kernel-reported executable path exactly matches this install.
        $serviceWasRunning = $false
        $matching = @()
        foreach ($process in Get-Process -ErrorAction SilentlyContinue) {
            try {
                $path = $process.Path
                if (-not $path) { continue }
                $full = [IO.Path]::GetFullPath($path)
                if (-not $allowed.ContainsKey($full)) { continue }
                $matching += $process
                if ([IO.Path]::GetFileName($full).Equals(
                    "ownmeshd.exe",
                    [StringComparison]::OrdinalIgnoreCase
                )) {
                    $serviceWasRunning = $true
                }
            } catch {
                # An uninspectable process is never selected by name alone.
            }
        }

        $serviceTaskPresent = $false
        foreach ($taskName in @("OwnMesh-ownmeshd", "OwnMesh\ownmeshd")) {
            if ((Invoke-OwnMeshSchTasks -Action Query -TaskName $taskName) -eq 0) {
                $serviceTaskPresent = $true
            }
        }
        if ($serviceWasRunning -and -not $serviceTaskPresent) {
            throw "A manually started ownmeshd.exe is running outside the installed user service; stop it and retry"
        }
        foreach ($taskName in @("OwnMesh-ownmeshd", "OwnMesh\ownmeshd")) {
            $null = Invoke-OwnMeshSchTasks -Action End -TaskName $taskName
        }
        foreach ($process in $matching) {
            Stop-Process -Id $process.Id -Force -ErrorAction SilentlyContinue
        }

        $deadline = [DateTime]::UtcNow.AddSeconds(8)
        do {
            $remaining = @()
            foreach ($process in Get-Process -ErrorAction SilentlyContinue) {
                try {
                    if ($process.Path) {
                        $full = [IO.Path]::GetFullPath($process.Path)
                        if ($allowed.ContainsKey($full)) { $remaining += $process }
                    }
                } catch {}
            }
            if ($remaining.Count -eq 0) { break }
            Start-Sleep -Milliseconds 100
        } while ([DateTime]::UtcNow -lt $deadline)

        if ($remaining.Count -gt 0) {
            $names = ($remaining | ForEach-Object { $_.ProcessName }) -join ", "
            throw "OwnMesh processes did not stop before update: $names"
        }
        return $serviceWasRunning
    }

    function Restore-OwnMeshBackup {
        param(
            [Parameter(Mandatory)][string]$TargetDir,
            [Parameter(Mandatory)][string]$BackupDir,
            [Parameter(Mandatory)][string[]]$BinaryNames
        )

        foreach ($name in $BinaryNames) {
            $target = Join-Path $TargetDir $name
            $backup = Join-Path $BackupDir $name
            if (-not (Test-Path -LiteralPath $backup -PathType Leaf)) {
                if (Test-Path -LiteralPath $target) {
                    Remove-Item -LiteralPath $target -Force -ErrorAction Stop
                }
                continue
            }
            $restore = Join-Path $TargetDir (".{0}.restore-{1}-{2}" -f $name, $PID, ([Guid]::NewGuid().ToString('N')))
            Copy-Item -LiteralPath $backup -Destination $restore -Force -ErrorAction Stop
            if (Test-Path -LiteralPath $target) {
                $item = Get-Item -LiteralPath $target -Force
                if (-not (Test-Path -LiteralPath $target -PathType Leaf) -or
                    ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                    throw "Rollback refused unsafe target for $name"
                }
                $failed = Join-Path $TargetDir (".{0}.failed-{1}-{2}" -f $name, $PID, ([Guid]::NewGuid().ToString('N')))
                [IO.File]::Replace($restore, $target, $failed, $true)
                Remove-Item -LiteralPath $failed -Force -ErrorAction Stop
            } else {
                Move-Item -LiteralPath $restore -Destination $target -ErrorAction Stop
            }
            $actual = Get-OwnMeshFileSha256 -LiteralPath $target
            $expected = Get-OwnMeshFileSha256 -LiteralPath $backup
            if ($actual -ne $expected) {
                throw "Rollback verification failed for $name"
            }
        }
    }

    # Digest for $AssetName, or $null when absent. Any name listed twice fails
    # closed: a second line could shadow the signed digest.
    function Find-ChecksumInSums {
        param(
            [Parameter(Mandatory)][string]$SumsPath,
            [Parameter(Mandatory)][string]$AssetName
        )
        $seen = @{}
        $found = $null
        foreach ($line in Get-Content -LiteralPath $SumsPath) {
            $trim = $line.Trim()
            if (-not $trim -or $trim.StartsWith("#")) { continue }
            $parts = $trim -split '\s+', 2
            if ($parts.Count -lt 2) { continue }
            $digest = $parts[0].ToLowerInvariant()
            $name = $parts[1].TrimStart('*')
            if ($digest -notmatch '^[0-9a-f]{64}$') { continue }
            if ($seen.ContainsKey($name)) {
                throw "SHA256SUMS lists $name more than once (duplicate entry refused)"
            }
            $seen[$name] = $true
            if ($name -ceq $AssetName) { $found = $digest }
        }
        return $found
    }

    function Get-ChecksumFromSums {
        param(
            [Parameter(Mandatory)][string]$SumsPath,
            [Parameter(Mandatory)][string]$AssetName
        )
        $digest = Find-ChecksumInSums -SumsPath $SumsPath -AssetName $AssetName
        if (-not $digest) { throw "SHA256SUMS missing entry for $AssetName" }
        return $digest
    }

    # `--version` of an executable as one line, or $null when it cannot run
    # (a broken or foreign binary must not abort the install here).
    function Get-ExecutableVersionText {
        param([Parameter(Mandatory)][string]$Path)
        try {
            return ((& $Path --version 2>$null) -join " ")
        } catch {
            return $null
        }
    }

    # First semver token in free text (leading v stripped), or $null.
    function Get-SemVerToken {
        param([AllowNull()][string]$Text)
        if (-not $Text) { return $null }
        foreach ($token in ($Text -split '[\s()]+')) {
            if ($token -match '^v?(\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.+-]+)?)$') { return $Matches[1] }
        }
        return $null
    }

    # Semver token specifically reported by `ownmesh --version` (`ownmesh X.Y.Z`),
    # ignoring foreign executables (e.g. Python) that print their own version.
    function Get-OwnMeshVersionToken {
        param([AllowNull()][string]$Text)
        if (-not $Text) { return $null }
        if ($Text -match '(?i)(?:^|\s)ownmesh\s+v?(\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.+-]+)?)(?:\s|$)') {
            return $Matches[1]
        }
        return $null
    }

    # -1 / 0 / 1 for semver $Left vs $Right (build metadata ignored; a
    # prerelease sorts before its release).
    function Compare-SemVer {
        param([Parameter(Mandatory)][string]$Left, [Parameter(Mandatory)][string]$Right)
        $l = ($Left -split '\+', 2)[0]
        $r = ($Right -split '\+', 2)[0]
        $lParts = $l -split '-', 2
        $rParts = $r -split '-', 2
        $core = ([Version]$lParts[0]).CompareTo([Version]$rParts[0])
        if ($core -ne 0) { return [Math]::Sign($core) }
        $lPre = if ($lParts.Count -gt 1) { $lParts[1] } else { "" }
        $rPre = if ($rParts.Count -gt 1) { $rParts[1] } else { "" }
        if ($lPre -ceq $rPre) { return 0 }
        if (-not $lPre) { return 1 }
        if (-not $rPre) { return -1 }
        return [Math]::Sign([string]::CompareOrdinal($lPre, $rPre))
    }

    # Operator override: exactly line 2 of the key file, minisign key shape only,
    # rewritten as a canonical two-line file. Comments/extra lines never count.
    function Write-OverridePublicKey {
        param(
            [Parameter(Mandatory)][string]$SourcePath,
            [Parameter(Mandatory)][string]$Destination
        )
        if (-not (Test-Path -LiteralPath $SourcePath -PathType Leaf)) {
            throw "OWNMESH_MINISIGN_PUB is not a file"
        }
        $lines = @(Get-Content -LiteralPath $SourcePath)
        if ($lines.Count -lt 2 -or -not $lines[0].StartsWith("untrusted comment:", [StringComparison]::Ordinal)) {
            throw "OWNMESH_MINISIGN_PUB line 1 must be a minisign untrusted comment"
        }
        $keyLine = $lines[1].TrimEnd("`r")
        if ($keyLine -cnotmatch '^RW[A-Za-z0-9+/]{54}$') {
            throw "OWNMESH_MINISIGN_PUB line 2 is not an exact minisign public key"
        }
        if (@($lines | Select-Object -Skip 2 | Where-Object { $_.Trim() }).Count -gt 0) {
            throw "OWNMESH_MINISIGN_PUB has unexpected content after line 2"
        }
        @("untrusted comment: OwnMesh operator override (OWNMESH_MINISIGN_PUB)", $keyLine) |
            Set-Content -LiteralPath $Destination -Encoding ascii
    }

    function Resolve-Minisign {
        param([Parameter(Mandatory)][string]$BootstrapDir)
        if ($MinisignBin) {
            if (-not (Test-Path -LiteralPath $MinisignBin -PathType Leaf)) {
                throw "OWNMESH_MINISIGN is not a file: $MinisignBin"
            }
            return $MinisignBin
        }
        $cmd = Get-Command minisign -ErrorAction SilentlyContinue
        if ($cmd) { return $cmd.Source }
        $cmd = Get-Command minisign.exe -ErrorAction SilentlyContinue
        if ($cmd) { return $cmd.Source }

        Write-Host "Bootstrapping pinned minisign verifier..."
        Assert-SafeUrl $PinnedMinisignUrl
        $archive = Join-Path $BootstrapDir "minisign-0.11-win64.zip"
        Invoke-SafeDownload -Url $PinnedMinisignUrl -Destination $archive
        $actual = Get-OwnMeshFileSha256 -LiteralPath $archive
        if ($actual -ne $PinnedMinisignSha256) {
            throw "pinned minisign bootstrap SHA-256 mismatch"
        }
        Add-Type -AssemblyName System.IO.Compression
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $verified = Join-Path $BootstrapDir "minisign.exe"
        $zip = [System.IO.Compression.ZipFile]::OpenRead($archive)
        try {
            $entry = $zip.GetEntry("minisign-win64/minisign.exe")
            if (-not $entry -or $entry.Length -le 0 -or $entry.Length -gt 33554432) {
                throw "pinned minisign.exe is missing or oversized"
            }
            $input = $entry.Open()
            try {
                $output = [System.IO.File]::Create($verified)
                try {
                    $buffer = New-Object byte[] 8192
                    $written = [uint64]0
                    while (($count = $input.Read($buffer, 0, $buffer.Length)) -gt 0) {
                        $written += [uint64]$count
                        if ($written -gt 33554432) { throw "pinned minisign.exe is oversized" }
                        $output.Write($buffer, 0, $count)
                    }
                } finally {
                    $output.Dispose()
                }
            } finally {
                $input.Dispose()
            }
        } finally {
            $zip.Dispose()
        }
        return $verified
    }

    function Assert-MinisignSums {
        param(
            [Parameter(Mandatory)][string]$SumsPath,
            [Parameter(Mandatory)][string]$SigPath,
            [Parameter(Mandatory)][string]$PubKeyPath,
            [Parameter(Mandatory)][string]$MinisignPath
        )
        if (-not (Test-Path -LiteralPath $SigPath -PathType Leaf)) {
            throw "SHA256SUMS.minisig missing (signature required; refusing unsigned checksums)"
        }
        if (-not (Test-Path -LiteralPath $PubKeyPath -PathType Leaf)) {
            throw "minisign public key missing"
        }
        if (-not $MinisignPubOverride) {
            # Exact line-2 match against the embedded pin (never a substring).
            $keyLine = @(Get-Content -LiteralPath $PubKeyPath)[1]
            if ($keyLine -cne $PinnedMinisignPubKey) {
                throw "minisign public key does not match the pinned OwnMesh trust root"
            }
        }
        & $MinisignPath -Vm $SumsPath -p $PubKeyPath -x $SigPath | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "minisign verification failed for SHA256SUMS"
        }
        Write-Host "minisign: SHA256SUMS signature ok"
    }

    # Archive contract (identical security intent to ownmesh-update).
    $MaxArchiveEntries = 64
    $MaxEntryUncompressedBytes = [uint64](256 * 1024 * 1024)
    $MaxTotalUncompressedBytes = [uint64](512 * 1024 * 1024)
    $AllowedDocFiles = @("LICENSE", "NOTICE", "THIRD_PARTY_NOTICES.txt", "README.md", "RELEASE_NOTES.md", "CHANGELOG.md")

    function Get-SafeZipMemberBase {
        param([Parameter(Mandatory)][string]$Name)
        if ([string]::IsNullOrWhiteSpace($Name)) {
            throw "Refusing empty archive member name"
        }
        $normalized = $Name -replace '\\', '/'
        if ($normalized.StartsWith("/") -or $normalized.Contains("..")) {
            throw "Archive refuses member '$Name' (traversal)"
        }
        $parts = $normalized.Split('/', [System.StringSplitOptions]::RemoveEmptyEntries)
        if ($parts.Count -lt 1 -or $parts.Count -gt 2) {
            throw "Archive refuses nested member '$Name'"
        }
        $base = $parts[$parts.Count - 1]
        if ([string]::IsNullOrWhiteSpace($base) -or $base.Contains("..") -or $base.Contains("/") -or $base.Contains("\")) {
            throw "Archive refuses member name '$base'"
        }
        return $base
    }

    function Test-AllowedMemberBase {
        param([Parameter(Mandatory)][string]$Base)
        foreach ($bin in $RequiredBinaries) {
            if ($Base -ceq $bin) { return $true }
        }
        foreach ($doc in $AllowedDocFiles) {
            if ($Base -ceq $doc) { return $true }
        }
        return $false
    }

    function Test-ZipEntryIsSymlink {
        param($Entry)
        # ZIP external attributes: high 16 bits are Unix mode when created on Unix.
        # Use decimal constants (Windows PowerShell 5.1 has no 0o octal literals).
        try {
            $ext = [uint32]$Entry.ExternalAttributes
            $mode = ($ext -shr 16) -band 0xFFFF
            $ifmt = $mode -band 61440   # 0o170000
            $iflnk = 49152              # 0o120000
            if ($ifmt -eq $iflnk) { return $true }
            # Non-regular, non-directory special types.
            $ifreg = 32768              # 0o100000
            $ifdir = 16384              # 0o040000
            if ($mode -ne 0 -and $ifmt -ne 0 -and $ifmt -ne $ifreg -and $ifmt -ne $ifdir) {
                return $true
            }
        } catch {
            # If attributes cannot be interpreted, continue with other checks.
        }
        return $false
    }

    # Validate the full zip contract before allocating/extracting any member payload.
    # Never uses Expand-Archive (full extract). Streams allow-listed members only.
    function Assert-ArchiveContractAndExtract {
        param(
            [Parameter(Mandatory)][string]$ArchivePath,
            [Parameter(Mandatory)][string]$DestinationDir
        )

        Add-Type -AssemblyName System.IO.Compression
        Add-Type -AssemblyName System.IO.Compression.FileSystem

        $zip = [System.IO.Compression.ZipFile]::OpenRead($ArchivePath)
        try {
            if ($zip.Entries.Count -gt $MaxArchiveEntries) {
                throw "Archive entry count exceeds limit $MaxArchiveEntries"
            }

            $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
            $totalUncompressed = [uint64]0
            $planned = New-Object System.Collections.Generic.List[object]

            foreach ($entry in $zip.Entries) {
                $fullName = $entry.FullName
                if ([string]::IsNullOrWhiteSpace($fullName)) { continue }
                $normalized = $fullName -replace '\\', '/'
                if ($normalized.EndsWith("/")) {
                    # Directory entry — no payload retained.
                    continue
                }
                if (Test-ZipEntryIsSymlink -Entry $entry) {
                    throw "Refusing symlink/special archive member '$fullName'"
                }

                $base = Get-SafeZipMemberBase -Name $fullName
                if (-not (Test-AllowedMemberBase -Base $base)) {
                    throw "Refusing unexpected archive member $base"
                }
                if (-not $seen.Add($base)) {
                    throw "Refusing duplicate archive member $base"
                }

                $declared = [uint64]$entry.Length
                if ($declared -gt $MaxEntryUncompressedBytes) {
                    throw "Archive member $base exceeds per-entry limit $MaxEntryUncompressedBytes"
                }
                $totalUncompressed += $declared
                if ($totalUncompressed -gt $MaxTotalUncompressedBytes) {
                    throw "Archive total uncompressed size exceeds limit $MaxTotalUncompressedBytes"
                }

                $planned.Add([pscustomobject]@{
                        Base     = $base
                        Entry    = $entry
                        Declared = $declared
                    }) | Out-Null
            }

            foreach ($bin in $RequiredBinaries) {
                if (-not $seen.Contains($bin)) {
                    throw "Archive missing required binary $bin"
                }
            }

            New-Item -ItemType Directory -Force -Path $DestinationDir | Out-Null

            foreach ($item in $planned) {
                # Only stage required binaries for install; docs may be written too.
                $outPath = Join-Path $DestinationDir $item.Base
                $inStream = $item.Entry.Open()
                try {
                    $outStream = [System.IO.File]::Create($outPath)
                    try {
                        $buffer = New-Object byte[] 8192
                        $readTotal = [uint64]0
                        while (($n = $inStream.Read($buffer, 0, $buffer.Length)) -gt 0) {
                            $readTotal += [uint64]$n
                            if ($readTotal -gt $MaxEntryUncompressedBytes) {
                                throw "Archive member $($item.Base) exceeds per-entry limit $MaxEntryUncompressedBytes"
                            }
                            if ($item.Declared -gt 0 -and $readTotal -gt $item.Declared) {
                                throw "Archive member $($item.Base) expanded past declared size $($item.Declared)"
                            }
                            $outStream.Write($buffer, 0, $n)
                        }
                        if ($readTotal -eq 0 -and ($RequiredBinaries -contains $item.Base)) {
                            throw "Archive member $($item.Base) is empty"
                        }
                    } finally {
                        $outStream.Dispose()
                    }
                } finally {
                    $inStream.Dispose()
                }

                if ((Get-Item -LiteralPath $outPath).Attributes -band [IO.FileAttributes]::ReparsePoint) {
                    throw "Extracted $($item.Base) is a reparse point; refusing"
                }
            }
        } finally {
            $zip.Dispose()
        }
    }

    Test-Injection -Label "OWNMESH_VERSION" -Value $RequestedVersion
    Test-Injection -Label "OWNMESH_INSTALL_DIR" -Value $InstallDir
    if ($MinisignBin) { Test-Injection -Label "OWNMESH_MINISIGN" -Value $MinisignBin }
    if ($MinisignPubOverride) { Test-Injection -Label "OWNMESH_MINISIGN_PUB" -Value $MinisignPubOverride }
    if ($AssetDir) { Test-Injection -Label "OWNMESH_ASSET_DIR" -Value $AssetDir }
    if ($BaseUrlOverride) {
        Test-Injection -Label "OWNMESH_BASE_URL" -Value $BaseUrlOverride
        Assert-SafeUrl $BaseUrlOverride
    }

    $version = Normalize-Version $RequestedVersion
    $architecture = [Runtime.InteropServices.RuntimeInformation]::OSArchitecture
    switch ($architecture) {
        "X64" { }
        "Arm64" {
            Write-Host "Native Windows arm64 is not published yet; installing the Windows x64 build."
        }
        default {
            throw "Unsupported Windows CPU architecture '$architecture'"
        }
    }

    $asset = "ownmesh-windows-x64.zip"
    if ($BaseUrlOverride) {
        $BaseUrl = $BaseUrlOverride.TrimEnd("/")
    } elseif ($version -eq "latest") {
        $BaseUrl = "https://github.com/$Repository/releases/latest/download"
    } else {
        $BaseUrl = "https://github.com/$Repository/releases/download/$version"
    }
    Assert-SafeUrl "$BaseUrl/SHA256SUMS"

    # Force TLS 1.2+ (TLS 1.3 too where this .NET exposes it).
    $tlsProtocols = [Net.SecurityProtocolType]::Tls12
    if ([Enum]::GetNames([Net.SecurityProtocolType]) -contains "Tls13") {
        $tlsProtocols = $tlsProtocols -bor [Net.SecurityProtocolType]"Tls13"
    }
    [Net.ServicePointManager]::SecurityProtocol = $tlsProtocols

    $tempDir = Join-Path ([IO.Path]::GetTempPath()) "ownmesh-install-$([Guid]::NewGuid().ToString('N'))"
    $archive = Join-Path $tempDir $asset
    $sums = Join-Path $tempDir "SHA256SUMS"
    $sig = Join-Path $tempDir "SHA256SUMS.minisig"
    $pubKey = Join-Path $tempDir "minisign.pub"
    $releaseMeta = Join-Path $tempDir "ownmesh-release-meta.json"
    $extractDir = Join-Path $tempDir "extract"
    $backupDir = Join-Path $InstallDir (".ownmesh-backup-" + [Guid]::NewGuid().ToString('N'))
    $stagedFiles = @()
    $replacedBins = @()
    $keepBackup = $false
    $serviceWasRunning = $false

    try {
        New-Item -ItemType Directory -Path $tempDir | Out-Null
        $minisignPath = Resolve-Minisign -BootstrapDir $tempDir

        Write-Host "Downloading $asset..."
        Copy-ReleaseAsset $asset $archive
        Copy-ReleaseAsset "SHA256SUMS" $sums
        Copy-ReleaseAsset "SHA256SUMS.minisig" $sig

        # Embedded pin unless the operator explicitly overrides it.
        if ($MinisignPubOverride) {
            Write-OverridePublicKey -SourcePath $MinisignPubOverride -Destination $pubKey
        } else {
            @($PinnedMinisignPubComment, $PinnedMinisignPubKey) |
                Set-Content -LiteralPath $pubKey -Encoding ascii
        }

        Assert-MinisignSums -SumsPath $sums -SigPath $sig -PubKeyPath $pubKey -MinisignPath $minisignPath

        # Version-replay protection: signed release metadata must name the
        # requested version.
        $candidateVersion = $null
        $metaDigest = Find-ChecksumInSums -SumsPath $sums -AssetName "ownmesh-release-meta.json"
        if ($metaDigest) {
            Copy-ReleaseAsset "ownmesh-release-meta.json" $releaseMeta
            if ((Get-OwnMeshFileSha256 -LiteralPath $releaseMeta) -ne $metaDigest) {
                throw "SHA-256 mismatch for ownmesh-release-meta.json"
            }
            $meta = Get-Content -LiteralPath $releaseMeta -Raw | ConvertFrom-Json -ErrorAction Stop
            $candidateVersion = Get-SemVerToken ([string]$meta.version)
            if (-not $candidateVersion) { throw "ownmesh-release-meta.json has no valid version" }
            if ($version -ne "latest" -and "v$candidateVersion" -ne $version) {
                throw "Release metadata version $candidateVersion does not match requested $version (version replay refused)"
            }
        } elseif ($version -ne "latest") {
            $candidateVersion = $version.Substring(1)
        }

        $expected = Get-ChecksumFromSums -SumsPath $sums -AssetName $asset
        $actual = Get-OwnMeshFileSha256 -LiteralPath $archive
        if ($actual -ne $expected) {
            throw "SHA-256 mismatch for $asset (expected $expected, got $actual)"
        }

        # Validate contract then stream members into a private staging dir (no Expand-Archive).
        Assert-ArchiveContractAndExtract -ArchivePath $archive -DestinationDir $extractDir

        $resolved = @{}
        foreach ($bin in $RequiredBinaries) {
            $direct = Join-Path $extractDir $bin
            if (-not (Test-Path -LiteralPath $direct -PathType Leaf)) {
                throw "Partial extract: missing $bin"
            }
            $resolved[$bin] = $direct
        }

        # Validate existing targets before executing any installed binary or
        # stopping processes (refuse reparse points / non-files up front).
        foreach ($bin in $RequiredBinaries) {
            $current = Join-Path $InstallDir $bin
            if (Test-Path -LiteralPath $current) {
                if (-not (Test-Path -LiteralPath $current -PathType Leaf)) {
                    throw "Refusing existing non-file at $current"
                }
                $currentItem = Get-Item -LiteralPath $current -Force
                if (($currentItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                    throw "Refusing existing reparse point at $current"
                }
            }
        }

        # Downgrade protection against the installed OwnMesh version (an
        # unparseable, foreign, or absent install is not a downgrade).
        if (-not $candidateVersion) {
            $candidateVersion = Get-OwnMeshVersionToken (Get-ExecutableVersionText $resolved["ownmesh.exe"])
        }
        $currentExe = Join-Path $InstallDir "ownmesh.exe"
        if ($candidateVersion -and (Test-Path -LiteralPath $currentExe -PathType Leaf)) {
            $currentVersion = Get-OwnMeshVersionToken (Get-ExecutableVersionText $currentExe)
            if ($currentVersion -and (Compare-SemVer $candidateVersion $currentVersion) -lt 0) {
                if ($env:OWNMESH_ALLOW_DOWNGRADE -notin @("1", "true", "TRUE", "yes", "YES")) {
                    throw "Refusing downgrade from $currentVersion to $candidateVersion (set OWNMESH_ALLOW_DOWNGRADE=1 to override)"
                }
                Write-Host "Downgrading $currentVersion -> $candidateVersion (OWNMESH_ALLOW_DOWNGRADE is set)."
            }
        }

        if (Test-Path -LiteralPath (Join-Path $InstallDir "ownmesh.exe") -PathType Leaf) {
            Write-Host "Stopping running OwnMesh components for upgrade..."
            $serviceWasRunning = Stop-InstalledOwnMeshProcesses `
                -TargetDir $InstallDir `
                -BinaryNames $RequiredBinaries
        }

        New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
        New-Item -ItemType Directory -Force -Path $backupDir | Out-Null
        foreach ($bin in $RequiredBinaries) {
            $current = Join-Path $InstallDir $bin
            if (Test-Path -LiteralPath $current) {
                if (-not (Test-Path -LiteralPath $current -PathType Leaf)) {
                    throw "Refusing existing non-file at $current"
                }
                $currentItem = Get-Item -LiteralPath $current -Force
                if (($currentItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                    throw "Refusing existing reparse point at $current"
                }
                Copy-Item -LiteralPath $current -Destination (Join-Path $backupDir $bin) -Force
            }
        }

        try {
            foreach ($bin in $RequiredBinaries) {
                $staged = Join-Path $InstallDir (".{0}.new-{1}-{2}" -f $bin, $PID, ([Guid]::NewGuid().ToString('N')))
                Copy-Item -LiteralPath $resolved[$bin] -Destination $staged -Force
                Unblock-File -LiteralPath $staged -ErrorAction SilentlyContinue
                $stagedFiles += $staged
                $finalPath = Join-Path $InstallDir $bin
                Move-InstalledBinary -Source $staged -Destination $finalPath
                $replacedBins += $bin
                if (-not (Test-Path -LiteralPath $finalPath -PathType Leaf)) {
                    throw "Installed target is not a file: $finalPath"
                }
                $installedItem = Get-Item -LiteralPath $finalPath -Force
                if (($installedItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                    throw "Installed target is a reparse point: $finalPath"
                }
            }
        } catch {
            Write-Host "Atomic install failed; restoring backup..."
            $restoreFailed = $false
            foreach ($bin in $RequiredBinaries) {
                if ($replacedBins -notcontains $bin) {
                    continue
                }
                $bak = Join-Path $backupDir $bin
                if (Test-Path -LiteralPath $bak -PathType Leaf) {
                    try {
                        $restorePath = Join-Path $InstallDir $bin
                        $restoreStaged = Join-Path $InstallDir (".{0}.restore-{1}-{2}" -f $bin, $PID, ([Guid]::NewGuid().ToString('N')))
                        Copy-Item -LiteralPath $bak -Destination $restoreStaged -Force -ErrorAction Stop
                        $stagedFiles += $restoreStaged
                        if (Test-Path -LiteralPath $restorePath) {
                            if (-not (Test-Path -LiteralPath $restorePath -PathType Leaf)) {
                                throw "Rollback refused unsafe non-file target for $bin"
                            }
                            $restoreItem = Get-Item -LiteralPath $restorePath -Force
                            if (($restoreItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                                throw "Rollback refused unsafe reparse point for $bin"
                            }
                            $displacedPath = Join-Path $InstallDir (".{0}.failed-{1}-{2}" -f $bin, $PID, ([Guid]::NewGuid().ToString('N')))
                            $stagedFiles += $displacedPath
                            [IO.File]::Replace($restoreStaged, $restorePath, $displacedPath, $true)
                            Remove-Item -LiteralPath $displacedPath -Force -ErrorAction Stop
                        } else {
                            Move-Item -LiteralPath $restoreStaged -Destination $restorePath -ErrorAction Stop
                        }
                        $restoredHash = Get-OwnMeshFileSha256 -LiteralPath $restorePath
                        $backupHash = Get-OwnMeshFileSha256 -LiteralPath $bak
                        if ($restoredHash -ne $backupHash) {
                            throw "Rollback verification failed for $bin"
                        }
                    } catch {
                        Write-Host "Rollback failed for $bin"
                        $restoreFailed = $true
                    }
                } else {
                    $newPath = Join-Path $InstallDir $bin
                    if (Test-Path -LiteralPath $newPath) {
                        try {
                            Remove-Item -LiteralPath $newPath -Force -ErrorAction Stop
                        } catch {
                            Write-Host "Rollback failed to remove newly installed $bin"
                            $restoreFailed = $true
                        }
                    }
                }
            }
            if ($restoreFailed) {
                $keepBackup = $true
                throw "Install failed and backup rollback also failed (backup left at $backupDir)"
            }
            throw
        }

        $env:Path = "$InstallDir;$env:Path"

        try {
            $ownmeshPath = Join-Path $InstallDir "ownmesh.exe"
            $installedVersion = & $ownmeshPath --version
            if ($LASTEXITCODE -ne 0) {
                throw "Installed binary did not start (--version smoke failed)"
            }
            if ($serviceWasRunning) {
                & $ownmeshPath --json service start *> $null
                if ($LASTEXITCODE -ne 0) {
                    throw "Updated OwnMesh service did not restart"
                }
                $expectedVersion = ($installedVersion -split '\s+')[-1]
                $readyTimeout = 20
                if ($env:OWNMESH_DAEMON_READY_TIMEOUT_SECONDS) {
                    $readyTimeout = [int]$env:OWNMESH_DAEMON_READY_TIMEOUT_SECONDS
                }
                Wait-OwnMeshDaemonReady `
                    -OwnMeshPath $ownmeshPath `
                    -ExpectedVersion $expectedVersion `
                    -TimeoutSeconds $readyTimeout
            }
        } catch {
            $postInstallError = $_.Exception.Message
            $rollbackFailed = $false
            try {
                $null = Stop-InstalledOwnMeshProcesses `
                    -TargetDir $InstallDir `
                    -BinaryNames $RequiredBinaries
                Restore-OwnMeshBackup `
                    -TargetDir $InstallDir `
                    -BackupDir $backupDir `
                    -BinaryNames $RequiredBinaries
                if ($serviceWasRunning) {
                    if ((Invoke-OwnMeshSchTasks -Action Run -TaskName "OwnMesh-ownmeshd") -ne 0) {
                        $null = Invoke-OwnMeshSchTasks -Action Run -TaskName "OwnMesh\ownmeshd"
                    }
                }
            } catch {
                $rollbackFailed = $true
            }
            if ($rollbackFailed) {
                $keepBackup = $true
                throw "Post-install verification failed and rollback failed; backup retained at $backupDir. $postInstallError"
            }
            throw "Post-install verification failed; previous binaries restored. $postInstallError"
        }

        # Persist PATH only after the installed binaries passed the health check,
        # so a rolled-back install never leaves a user PATH entry behind.
        if ($env:OWNMESH_NO_MODIFY_PATH -notin @("1", "true", "TRUE", "yes", "YES")) {
            $userPath = [string][Environment]::GetEnvironmentVariable("Path", "User")
            $normalizedInstallDir = $InstallDir.TrimEnd("\")
            $alreadyPresent = ($userPath -split ";") |
                Where-Object {
                    $_ -and $_.TrimEnd("\").Equals(
                        $normalizedInstallDir,
                        [StringComparison]::OrdinalIgnoreCase
                    )
                }
            if (-not $alreadyPresent) {
                $newUserPath = if ([string]::IsNullOrWhiteSpace($userPath)) {
                    $InstallDir
                } else {
                    "$userPath;$InstallDir"
                }
                [Environment]::SetEnvironmentVariable("Path", $newUserPath, "User")
                Write-Host "Added `"$InstallDir`" to the user PATH."
            }
        }

        if (Test-Path -LiteralPath $backupDir) {
            Remove-Item -LiteralPath $backupDir -Recurse -Force -ErrorAction Stop
        }
        Write-Host "Installed $installedVersion to $ownmeshPath"
        foreach ($bin in $RequiredBinaries) {
            Write-Host "  - $(Join-Path $InstallDir $bin)"
        }

        Write-Host ""
        Write-Host "Open a new PowerShell window so 'ownmesh' resolves on PATH."
        Write-Host "Next steps:"
        Write-Host "  1. Deploy your own control plane, if you have not already:"
        Write-Host "       git clone https://github.com/Aero123421/OwnMesh"
        Write-Host "       cd OwnMesh\packages\control-plane"
        Write-Host "       corepack enable; pnpm install --frozen-lockfile; pnpm run deploy:guided"
        Write-Host "  2. Connect this machine to it:"
        Write-Host "       ownmesh setup --control-plane-url <your-worker-url> --quickstart"
        Write-Host "  3. Check the result without changing anything:"
        Write-Host "       ownmesh doctor"
    } finally {
        foreach ($staged in $stagedFiles) {
            if ($staged -and (Test-Path -LiteralPath $staged)) {
                Remove-Item -LiteralPath $staged -Force -ErrorAction SilentlyContinue
            }
        }
        if (-not $keepBackup -and (Test-Path -LiteralPath $backupDir)) {
            Remove-Item -LiteralPath $backupDir -Recurse -Force -ErrorAction SilentlyContinue
        }
        if (Test-Path -LiteralPath $tempDir) {
            Remove-Item -LiteralPath $tempDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}
