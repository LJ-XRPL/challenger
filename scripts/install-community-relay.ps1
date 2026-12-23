# Challenger Mesh — One-Click Persistent Community Relay for Windows (PS 5.1 & 7, x64 & Win 11 ARM64)
# Works With or Without Docker · Zero Open Ports · Zero Home IP Exposure · Self-Healing
#
# Quick start (PowerShell):
#   irm https://challenger.lukejudges.com/install-relay.ps1 | iex
#
# Force native (non-Docker) mode (also selected automatically if Docker isn't running):
#   $env:CHALLENGER_NATIVE = "1"; irm https://challenger.lukejudges.com/install-relay.ps1 | iex
#
# Optional customization before running:
#   $env:CHALLENGER_LABEL = "My Windows Relay"; $env:CHALLENGER_REGION = "us-east"
#   irm https://challenger.lukejudges.com/install-relay.ps1 | iex
#
# Check status:
#   $env:CHALLENGER_STATUS = "1"; irm https://challenger.lukejudges.com/install-relay.ps1 | iex
#
# Stop & remove:
#   $env:CHALLENGER_STOP = "1"; irm https://challenger.lukejudges.com/install-relay.ps1 | iex

& {
    $ErrorActionPreference = "Stop"
    $ProgressPreference = "SilentlyContinue"
    if ($PSVersionTable.PSVersion.Major -lt 6) {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    }

    function Invoke-Native {
        param([Parameter(Mandatory)][string]$File, [string[]]$Args = @())
        $prevEap = $ErrorActionPreference
        $hasNativePref = (Get-Variable -Name PSNativeCommandUseErrorActionPreference -ErrorAction SilentlyContinue) -ne $null
        if ($hasNativePref) { $prevNative = $script:PSNativeCommandUseErrorActionPreference; $script:PSNativeCommandUseErrorActionPreference = $false }
        $ErrorActionPreference = "Continue"
        try {
            $out = & $File @Args 2>&1
            $code = $LASTEXITCODE
        } finally {
            $ErrorActionPreference = $prevEap
            if ($hasNativePref) { $script:PSNativeCommandUseErrorActionPreference = $prevNative }
        }
        return [pscustomobject]@{ Output = ($out | Out-String); ExitCode = $code }
    }

    function Sanitize-Json([string]$val, [string]$fallback) {
        if ([string]::IsNullOrWhiteSpace($val)) { return $fallback }
        $clean = ($val -replace '[\x00-\x1F"\\''`$%&|^<>!;()]', '').Trim()
        if ($clean.Length -gt 48) { $clean = $clean.Substring(0, 48) }
        if ([string]::IsNullOrWhiteSpace($clean)) { return $fallback }
        return $clean
    }

    function Sanitize-Region([string]$val) {
        if ([string]::IsNullOrWhiteSpace($val)) { return "community" }
        $clean = ($val -replace '[^a-zA-Z0-9._-]', '')
        if ($clean.Length -gt 32) { $clean = $clean.Substring(0, 32) }
        if ([string]::IsNullOrWhiteSpace($clean)) { return "community" }
        return $clean
    }

    function Assert-HttpsUrl([string]$val, [string]$name) {
        if ([string]::IsNullOrWhiteSpace($val) -or ($val -notmatch '^https://[A-Za-z0-9._-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]*)?$')) {
            throw "Invalid ${name}: must be a clean https:// URL without shell or batch metacharacters."
        }
        return $val
    }

    function Assert-PositiveInt([string]$val, [string]$name, [int]$min, [int]$max) {
        if ([string]::IsNullOrWhiteSpace($val) -or ($val -notmatch '^[0-9]+$')) {
            throw "Invalid ${name}: must be an integer between $min and $max."
        }
        $n = [int]$val
        if ($n -lt $min -or $n -gt $max) {
            throw "Invalid ${name}: must be between $min and $max."
        }
        return "$n"
    }

    function Assert-NonNegativeFloat([string]$val, [string]$name, [double]$min, [double]$max) {
        if ([string]::IsNullOrWhiteSpace($val) -or ($val -notmatch '^[0-9]+(\.[0-9]+)?$')) {
            throw "Invalid ${name}: must be a finite number between $min and $max (0 = unlimited)."
        }
        $parsed = 0.0
        $ok = [double]::TryParse($val, [System.Globalization.NumberStyles]::Float, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$parsed)
        if (-not $ok -or [double]::IsNaN($parsed) -or [double]::IsInfinity($parsed) -or $parsed -lt $min -or $parsed -gt $max) {
            throw "Invalid ${name}: must be a finite number between $min and $max (0 = unlimited)."
        }
        return $parsed.ToString([System.Globalization.CultureInfo]::InvariantCulture)
    }

    function Assert-ReleaseTag([string]$val) {
        if ([string]::IsNullOrWhiteSpace($val) -or ($val.Length -gt 122) -or ($val -notmatch '^light-v[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$')) {
            throw "Invalid CHALLENGER_LIGHT_VERSION release tag: $val"
        }
        return $val
    }

    function Escape-PsSingleQuoted([string]$val) {
        return ($val -replace "'", "''")
    }

    $DefaultReleaseTag     = "light-v0.4.0"
    $DefaultLightZipSha256 = "0bff713dee74f8ce5d3deddd8602161162ac76644bc08323382dc71cefce1fca"
    $CfVersion             = "2026.12.2"
    $CfSha256              = "6957105acaf646bd45a85f651057bde93738a7124dc41d6324f8abfe530a7264"
    $CloudflaredImage      = "cloudflare/cloudflared:2026.12.2@sha256:1984c699f48667554b8249e4f4953bf3d217ec20a9f6974a3770fb79712087e4"
    $CurlImage             = "curlimages/curl:8.11.1@sha256:c1fe1679c34d9784c1b0d1e5f62ac0a79fca01fb6377cdd33e90473c6f9f9a69"

    $Region       = Sanitize-Region $env:CHALLENGER_REGION
    $RawLabel     = $env:CHALLENGER_LABEL
    $Label        = Sanitize-Json $RawLabel "Community Relay"
    $RegisterUrl  = Assert-HttpsUrl $(if ($env:CHALLENGER_REGISTER_URL) { $env:CHALLENGER_REGISTER_URL } else { "https://challenger.lukejudges.com/api/mesh/register" }) "CHALLENGER_REGISTER_URL"
    $LakehouseUrl = Assert-HttpsUrl $(if ($env:LAKEHOUSE_PUBLIC_URL) { $env:LAKEHOUSE_PUBLIC_URL } else { "https://archive.lukejudges.com" }) "LAKEHOUSE_PUBLIC_URL"
    $MaxBwMbps    = Assert-NonNegativeFloat $(if ($null -ne $env:CHALLENGER_MAX_BANDWIDTH_MBPS -and $env:CHALLENGER_MAX_BANDWIDTH_MBPS -ne "") { $env:CHALLENGER_MAX_BANDWIDTH_MBPS } else { "10" }) "CHALLENGER_MAX_BANDWIDTH_MBPS" 0.0 100000.0
    $Image        = if ($env:CHALLENGER_RELAY_IMAGE) { $env:CHALLENGER_RELAY_IMAGE } else { "ghcr.io/lj-xrpl/challenger-light:latest" }
    $ReleaseTag   = Assert-ReleaseTag $(if ($env:CHALLENGER_LIGHT_VERSION) { $env:CHALLENGER_LIGHT_VERSION } else { $DefaultReleaseTag })
    $ForceNative  = ($env:CHALLENGER_NATIVE -eq "1")

    $Net       = "challenger-mesh-net"
    $RelayCtr  = "challenger-community-relay"
    $TunnelCtr = "challenger-community-tunnel"
    $HbCtr     = "challenger-community-heartbeat"

    $NativeDir         = Join-Path $env:LOCALAPPDATA "challenger-relay"
    $LightExe          = Join-Path $NativeDir "challenger-light.exe"
    $CfExe             = Join-Path $NativeDir "cloudflared.exe"
    $LogFile           = Join-Path $NativeDir "relay.log"
    $PortFile          = Join-Path $NativeDir "relay.port"
    $SupervisorPidFile = Join-Path $NativeDir "relay-supervisor.pid"
    $RunScript         = Join-Path $NativeDir "run-relay.ps1"
    $LegacyRunCmd      = Join-Path $NativeDir "run-relay.cmd"
    $TaskName          = "ChallengerMeshRelay"

    function Test-DockerReady {
        if (-not (Get-Command docker -ErrorAction SilentlyContinue)) { return $false }
        $r = Invoke-Native "docker" @("info")
        return ($r.ExitCode -eq 0)
    }

    function Get-FreeLocalPort {
        if ($env:CHALLENGER_PORT) {
            return [int](Assert-PositiveInt $env:CHALLENGER_PORT "CHALLENGER_PORT" 1 65535)
        }
        for ($p = 18080; $p -le 18099; $p++) {
            try {
                $l = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, $p)
                $l.Start()
                $l.Stop()
                return $p
            } catch {}
        }
        return 18080
    }

    function Stop-NativeRelay {
        try { Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue } catch {}
        try { Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue } catch {}
        $null = Invoke-Native "schtasks.exe" @("/End", "/TN", $TaskName)
        $null = Invoke-Native "schtasks.exe" @("/Delete", "/TN", $TaskName, "/F")
        # Stop the PowerShell supervisor loop first so it cannot respawn challenger-light.
        if (Test-Path $SupervisorPidFile) {
            try {
                $rawPid = (Get-Content $SupervisorPidFile -Raw -ErrorAction SilentlyContinue).Trim()
                if ($rawPid -match '^[0-9]+$') {
                    $supProc = Get-CimInstance Win32_Process -Filter "ProcessId=$rawPid" -ErrorAction SilentlyContinue
                    if ($supProc -and ($supProc.Name -match '^(powershell|pwsh)(\.exe)?$') -and ($supProc.CommandLine -like "*$RunScript*")) {
                        Stop-Process -Id ([int]$rawPid) -Force -ErrorAction SilentlyContinue
                    }
                }
            } catch {}
            Remove-Item -Force $SupervisorPidFile -ErrorAction SilentlyContinue
        }
        try {
            $psProcs = Get-CimInstance Win32_Process -Filter "Name='powershell.exe' OR Name='pwsh.exe'" -ErrorAction SilentlyContinue
            foreach ($pp in $psProcs) {
                if (($pp.ProcessId -ne $PID) -and ($pp.CommandLine -like "*$RunScript*")) {
                    Stop-Process -Id $pp.ProcessId -Force -ErrorAction SilentlyContinue
                }
            }
        } catch {}
        if (Test-Path $LegacyRunCmd) { Remove-Item -Force $LegacyRunCmd -ErrorAction SilentlyContinue }
        Get-Process -Name "challenger-light" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
        # Clean up any orphaned cloudflared.exe spawned by challenger-light
        try {
            $cfProcs = Get-CimInstance Win32_Process -Filter "Name='cloudflared.exe'" -ErrorAction SilentlyContinue
            foreach ($cp in $cfProcs) {
                if (($cp.ExecutablePath -eq $CfExe) -or ($cp.CommandLine -match '127\.0\.0\.1:180[89][0-9]')) {
                    Stop-Process -Id $cp.ProcessId -Force -ErrorAction SilentlyContinue
                }
            }
        } catch {}
    }

    function Stop-DockerRelay {
        if (Test-DockerReady) {
            $null = Invoke-Native "docker" @("rm", "-f", $HbCtr, $TunnelCtr, $RelayCtr)
            $null = Invoke-Native "docker" @("network", "rm", $Net)
        }
    }

    function Stop-RelayAll {
        Stop-DockerRelay
        Stop-NativeRelay
    }

    if ($env:CHALLENGER_STOP -eq "1") {
        Write-Host "Stopping Challenger Mesh community relay..."
        Stop-RelayAll
        $env:CHALLENGER_STOP = $null
        Write-Host "Stopped. Your node will automatically drop from network.json within 2 minutes."
        return
    }

    if ($env:CHALLENGER_STATUS -eq "1") {
        $env:CHALLENGER_STATUS = $null
        Write-Host "=== Challenger Mesh · Community Relay Status (Windows) ==="
        $found = $false
        if (Test-DockerReady) {
            $running = (Invoke-Native "docker" @("ps", "--filter", "name=challenger-community", "--format", "{{.Names}}")).Output.Trim()
            if ($running) {
                $found = $true
                Write-Host "[Docker mode]"
                Write-Host (Invoke-Native "docker" @("ps", "--filter", "name=challenger-community", "--format", "table {{.Names}}`t{{.Status}}`t{{.Image}}")).Output.TrimEnd()
                $qt = (Invoke-Native "docker" @(
                    "run", "--rm", "--network", $Net,
                    "--user", "100:101", "--read-only", "--cap-drop", "ALL",
                    "--security-opt", "no-new-privileges:true", "--pids-limit", "32", "--memory", "64m",
                    $CurlImage, "-fsS", "--max-time", "4", "http://${TunnelCtr}:2000/quicktunnel"
                )).Output
                if ($qt -match '"hostname":"([^"]+)"') {
                    $liveUrl = "https://$($Matches[1])"
                    Write-Host "`nLive tunnel: $liveUrl"
                    try { (Invoke-RestMethod -Uri "$liveUrl/health" -TimeoutSec 4) | ConvertTo-Json -Compress } catch { Write-Host "Health check pending..." }
                }
            }
        }
        $proc = Get-Process -Name "challenger-light" -ErrorAction SilentlyContinue
        if ($proc) {
            $found = $true
            Write-Host "[Native mode (non-Docker)] PID: $($proc.Id -join ', ')"
            if (Test-Path $LogFile) {
                $logText = Get-Content $LogFile -Raw -ErrorAction SilentlyContinue
                if ($logText) {
                    $matchesAll = [regex]::Matches($logText, 'https://[a-z0-9-]+\.trycloudflare\.com')
                    if ($matchesAll.Count -gt 0) {
                        $liveUrl = $matchesAll[$matchesAll.Count - 1].Value
                        Write-Host "Live tunnel: $liveUrl"
                        try { (Invoke-RestMethod -Uri "$liveUrl/health" -TimeoutSec 4) | ConvertTo-Json -Compress } catch { Write-Host "Health check pending..." }
                    }
                }
            }
            $port = if (Test-Path $PortFile) { (Get-Content $PortFile -Raw).Trim() } else { "18080" }
            try { (Invoke-RestMethod -Uri "http://127.0.0.1:${port}/health" -TimeoutSec 3) | ConvertTo-Json -Compress } catch {}
        }
        if (-not $found) {
            Write-Host "No Challenger Mesh community relay is currently running."
        }
        return
    }

    function Start-NativeRelay {
        Write-Host "=== Challenger Mesh · Persistent Community Relay (Windows Native / Non-Docker) ==="
        Write-Host "  - Label: $Label · Region: $Region"
        Write-Host "  - Zero Docker · Zero open router ports · home IP hidden via Cloudflare Quick Tunnel"
        Write-Host ""

        New-Item -ItemType Directory -Force -Path $NativeDir | Out-Null
        Stop-NativeRelay

        $needDownload = $true
        if (Test-Path $LightExe) {
            $helpOut = (Invoke-Native $LightExe @("--help")).Output
            if ($helpOut -match '--join-mesh') { $needDownload = $false }
        }
        if ($needDownload) {
            Write-Host "[1/3] Downloading and verifying prebuilt challenger-light.exe ($ReleaseTag)..."
            $assetName = "challenger-light-windows-x86_64.zip"
            $zipPath = Join-Path $NativeDir "challenger-light.zip"
            $sumsPath = Join-Path $NativeDir "SHA256SUMS.txt"
            $extractDir = Join-Path $NativeDir "extract"
            Invoke-WebRequest -UseBasicParsing -Uri "https://github.com/LJ-XRPL/challenger/releases/download/${ReleaseTag}/${assetName}" -OutFile $zipPath
            Invoke-WebRequest -UseBasicParsing -Uri "https://github.com/LJ-XRPL/challenger/releases/download/${ReleaseTag}/SHA256SUMS.txt" -OutFile $sumsPath
            $sumLine = (Get-Content $sumsPath | Where-Object { $_ -match ("^([0-9a-fA-F]{64})\s+\*?" + [regex]::Escape($assetName) + "$") } | Select-Object -First 1)
            Remove-Item -Force $sumsPath -ErrorAction SilentlyContinue
            if (-not $sumLine -or -not ($sumLine -match '^([0-9a-fA-F]{64})\s+')) {
                Remove-Item -Force $zipPath -ErrorAction SilentlyContinue
                throw "SHA256SUMS.txt did not contain a valid SHA-256 entry for ${assetName}."
            }
            $expectedZipSha = $Matches[1].ToLowerInvariant()
            if (($ReleaseTag -eq $DefaultReleaseTag) -and ($expectedZipSha -ne $DefaultLightZipSha256)) {
                Remove-Item -Force $zipPath -ErrorAction SilentlyContinue
                throw "SHA256SUMS.txt hash for ${DefaultReleaseTag} does not match pinned digest."
            }
            $actualZipSha = (Get-FileHash -Path $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
            if ($actualZipSha -ne $expectedZipSha) {
                Remove-Item -Force $zipPath -ErrorAction SilentlyContinue
                throw "SHA-256 verification failed for ${assetName} (expected ${expectedZipSha}, got ${actualZipSha})."
            }
            if (Test-Path $extractDir) { Remove-Item -Recurse -Force $extractDir }
            Expand-Archive -Path $zipPath -DestinationPath $extractDir -Force
            $foundExe = Get-ChildItem -Path $extractDir -Recurse -Filter "challenger-light.exe" | Select-Object -First 1
            if (-not $foundExe) {
                Remove-Item -Recurse -Force $extractDir, $zipPath -ErrorAction SilentlyContinue
                throw "challenger-light.exe not found inside release archive."
            }
            Move-Item -Force $foundExe.FullName $LightExe
            Remove-Item -Recurse -Force $extractDir, $zipPath -ErrorAction SilentlyContinue
            Unblock-File -Path $LightExe -ErrorAction SilentlyContinue
        } else {
            Write-Host "[1/3] Using existing $LightExe"
        }

        if (-not (Test-Path $CfExe) -and -not (Get-Command cloudflared -ErrorAction SilentlyContinue)) {
            Write-Host "[2/3] Downloading and verifying pinned cloudflared.exe ($CfVersion)..."
            $cfTmp = Join-Path $NativeDir "cloudflared.exe.tmp"
            Invoke-WebRequest -UseBasicParsing -Uri "https://github.com/cloudflare/cloudflared/releases/download/${CfVersion}/cloudflared-windows-amd64.exe" -OutFile $cfTmp
            $actualCfSha = (Get-FileHash -Path $cfTmp -Algorithm SHA256).Hash.ToLowerInvariant()
            if ($actualCfSha -ne $CfSha256) {
                Remove-Item -Force $cfTmp -ErrorAction SilentlyContinue
                throw "SHA-256 verification failed for cloudflared-windows-amd64.exe (expected ${CfSha256}, got ${actualCfSha})."
            }
            $cfSig = Get-AuthenticodeSignature -FilePath $cfTmp
            if ($cfSig.Status -ne "Valid") {
                Remove-Item -Force $cfTmp -ErrorAction SilentlyContinue
                throw "Authenticode signature verification failed for cloudflared.exe (status: $($cfSig.Status))."
            }
            Move-Item -Force $cfTmp $CfExe
            Unblock-File -Path $CfExe -ErrorAction SilentlyContinue
        } else {
            Write-Host "[2/3] cloudflared ready"
        }

        $Port = Get-FreeLocalPort
        [System.IO.File]::WriteAllText($PortFile, "$Port", [System.Text.UTF8Encoding]::new($false))
        if (Test-Path $LogFile) { Clear-Content $LogFile -ErrorAction SilentlyContinue }

        $escNativeDir    = Escape-PsSingleQuoted $NativeDir
        $escLakehouseUrl = Escape-PsSingleQuoted $LakehouseUrl
        $escMaxBwMbps    = Escape-PsSingleQuoted $MaxBwMbps
        $escLightExe     = Escape-PsSingleQuoted $LightExe
        $escRegion       = Escape-PsSingleQuoted $Region
        $escLogFile      = Escape-PsSingleQuoted $LogFile
        $callsignBlock   = if (-not [string]::IsNullOrWhiteSpace($RawLabel)) {
            "`$relayArgs += @('--callsign', '$(Escape-PsSingleQuoted $Label)')"
        } else {
            ""
        }
        $psBody = @"
`$ErrorActionPreference = 'Continue'
`$env:PATH = '$escNativeDir;' + `$env:PATH
`$env:LAKEHOUSE_PUBLIC_URL = '$escLakehouseUrl'
`$env:CHALLENGER_MAX_BANDWIDTH_MBPS = '$escMaxBwMbps'
`$relayArgs = @('--no-tui', '--rpc', '127.0.0.1:0', '--join-mesh', '--mesh-listen', '127.0.0.1:$Port', '--mesh-region', '$escRegion')
$callsignBlock
while (`$true) {
    & '$escLightExe' @relayArgs *>> '$escLogFile'
    Start-Sleep -Seconds 5
}
"@
        [System.IO.File]::WriteAllText($RunScript, $psBody, [System.Text.UTF8Encoding]::new($true))

        Write-Host "[3/3] Starting persistent background relay on 127.0.0.1:$Port..."
        $psArgLine = "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$RunScript`""
        try {
            $action = New-ScheduledTaskAction -Execute "powershell.exe" -Argument $psArgLine
            $trigger = New-ScheduledTaskTrigger -AtLogOn
            $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Seconds 0) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
            Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Settings $settings -Force -ErrorAction Stop | Out-Null
        } catch {}
        $supProc = Start-Process -FilePath "powershell.exe" -ArgumentList $psArgLine -WindowStyle Hidden -PassThru
        if ($supProc) {
            [System.IO.File]::WriteAllText($SupervisorPidFile, "$($supProc.Id)", [System.Text.UTF8Encoding]::new($false))
        }

        $TunnelUrl = ""
        for ($i = 0; $i -lt 40; $i++) {
            if (Test-Path $LogFile) {
                $logText = Get-Content $LogFile -Raw -ErrorAction SilentlyContinue
                if ($logText -and ($logText -match 'https://[a-z0-9-]+\.trycloudflare\.com')) {
                    $TunnelUrl = $Matches[0]
                    break
                }
            }
            Start-Sleep -Seconds 1
        }

        Write-Host ""
        if ($TunnelUrl) {
            Write-Host "  Public tunnel URL: $TunnelUrl"
        } else {
            Write-Host "  Relay starting in background (logs: $LogFile)."
        }
        Write-Host "  Live in 24/7 native mode (no Docker required)!"
        Write-Host '  Check status: $env:CHALLENGER_STATUS="1"; irm https://challenger.lukejudges.com/install-relay.ps1 | iex'
        Write-Host '  Stop anytime: $env:CHALLENGER_STOP="1"; irm https://challenger.lukejudges.com/install-relay.ps1 | iex'
    }

    if ($ForceNative -or -not (Test-DockerReady)) {
        if (-not $ForceNative) {
            Write-Host "Docker Desktop not running — automatically using Native (Non-Docker) mode!"
            Write-Host ""
        }
        Start-NativeRelay
        return
    }

    Write-Host "=== Challenger Mesh · Persistent Community Relay (Windows Docker) ==="
    Write-Host "  - Image: $Image"
    Write-Host "  - Label: $Label · Region: $Region"
    Write-Host "  - Zero open router ports · home IP hidden via Cloudflare Tunnel"
    Write-Host "  - Self-healing heartbeat: auto-updates tunnel URL after reboots"
    Write-Host "  - Public R2 Lakehouse: $LakehouseUrl (zero credentials, zero disk)"
    Write-Host ""

    Stop-RelayAll
    $null = Invoke-Native "docker" @("network", "create", $Net)

    Write-Host "Pulling $Image..."
    $pull = Invoke-Native "docker" @("pull", $Image)
    if ($pull.ExitCode -ne 0) {
        Write-Host "Docker pull failed — automatically falling back to Native (Non-Docker) mode..."
        Stop-DockerRelay
        Start-NativeRelay
        return
    }

    Write-Host "[1/3] Starting hardened xrpl-light-relay container..."
    $runRelay = Invoke-Native "docker" @(
        "run", "-d", "--restart", "unless-stopped", "--name", $RelayCtr, "--network", $Net,
        "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
        "--pids-limit", "256", "--memory", "512m",
        "-e", "LAKEHOUSE_PUBLIC_URL=$LakehouseUrl", "-e", "CHALLENGER_MAX_BANDWIDTH_MBPS=$MaxBwMbps", $Image,
        "--listen", "0.0.0.0:8080", "--network", "mainnet",
        "--peer", "r.ripple.com:51235", "--peer", "s1.ripple.com:51235", "--peer", "s2.ripple.com:51235",
        "--max-clients", "500", "--max-clients-per-ip", "16", "--max-connects-per-min", "60",
        "--max-peers", "6", "--max-proofs-per-min", "60", "--max-global-proofs-per-min", "1200",
        "--max-inflight-proofs", "32",
        "--allowed-origin", "https://light.lukejudges.com",
        "--allowed-origin", "https://challenger.lukejudges.com",
        "--trust-cf-headers"
    )
    if ($runRelay.ExitCode -ne 0) {
        Write-Host "Docker relay container failed — automatically falling back to Native (Non-Docker) mode..."
        Stop-DockerRelay
        Start-NativeRelay
        return
    }

    Write-Host "[2/3] Opening outbound Cloudflare Quick Tunnel (hides your home IP)..."
    $runTunnel = Invoke-Native "docker" @(
        "run", "-d", "--restart", "unless-stopped", "--name", $TunnelCtr, "--network", $Net,
        "--user", "65532:65532", "--read-only", "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges:true", "--pids-limit", "128", "--memory", "128m",
        $CloudflaredImage,
        "tunnel", "--no-autoupdate", "--metrics", "0.0.0.0:2000", "--url", "http://${RelayCtr}:8080"
    )
    if ($runTunnel.ExitCode -ne 0) {
        Write-Host "Docker tunnel container failed — automatically falling back to Native (Non-Docker) mode..."
        Stop-DockerRelay
        Start-NativeRelay
        return
    }

    $TunnelUrl = ""
    for ($i = 0; $i -lt 30; $i++) {
        $logs = (Invoke-Native "docker" @("logs", $TunnelCtr)).Output
        if ($logs -match 'https://[a-z0-9-]+\.trycloudflare\.com') {
            $TunnelUrl = $Matches[0]
            break
        }
        Start-Sleep -Seconds 1
    }

    if (-not $TunnelUrl) {
        Write-Host "Docker tunnel URL timed out — automatically falling back to Native (Non-Docker) mode..."
        Stop-DockerRelay
        Start-NativeRelay
        return
    }

    Write-Host "  Public tunnel URL: $TunnelUrl"
    Write-Host "[3/3] Waiting for XRPL Mainnet UNL sync & registering with Challenger Mesh..."

    for ($i = 0; $i -lt 30; $i++) {
        try {
            $health = Invoke-RestMethod -Uri "$TunnelUrl/health" -TimeoutSec 4
            if ($health.latest_ledger_seq -gt 0) { break }
        } catch {}
        Start-Sleep -Seconds 2
    }

    $Payload = @{ url = $TunnelUrl; region = $Region; label = $Label } | ConvertTo-Json -Compress
    try {
        $Resp = Invoke-RestMethod -Method Post -Uri $RegisterUrl -ContentType "application/json" -Body $Payload -TimeoutSec 8
        Write-Host "  Initial register -> $($Resp | ConvertTo-Json -Compress)"
    } catch {
        Write-Host "  Initial register warning: $($_.Exception.Message)"
    }

    # Hardened non-root, read-only heartbeat sidecar (zero apk-add, pinned curlimages/curl digest, no host key mounts).
    # Intentionally uses unsigned heartbeats (matching the initial registration payload above) so the sidecar never
    # requires root privileges, runtime apk installs, or access to a host node_identity.pem private key.
    $HbScript = @'
while true; do
  HOST=$(curl -fsS --max-time 4 "http://${TUNNEL_CTR}:2000/quicktunnel" 2>/dev/null | sed -n 's/.*"hostname":"\([^"]*\)".*/\1/p')
  if [ -n "$HOST" ]; then
    URL="https://${HOST}"
    BODY="{\"url\":\"${URL}\",\"region\":\"${REGION}\",\"label\":\"${LABEL}\"}"
    curl -sS --max-time 8 -X POST "$REGISTER_URL" -H "Content-Type: application/json" -d "$BODY" >/dev/null 2>&1 || true
  fi
  sleep 45
done
'@
    $HbB64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($HbScript))
    $hbResult = Invoke-Native "docker" @(
        "run", "-d", "--restart", "unless-stopped", "--name", $HbCtr, "--network", $Net,
        "--user", "100:101", "--read-only", "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges:true", "--pids-limit", "64", "--memory", "64m",
        "-e", "TUNNEL_CTR=$TunnelCtr", "-e", "REGISTER_URL=$RegisterUrl",
        "-e", "REGION=$Region", "-e", "LABEL=$Label",
        "--entrypoint", "/bin/sh", $CurlImage,
        "-c", "echo $HbB64 | base64 -d | sh"
    )
    if ($hbResult.ExitCode -ne 0) {
        throw "Failed to start hardened heartbeat sidecar (${HbCtr}): $($hbResult.Output)"
    }

    Write-Host ""
    Write-Host "  Live in 24/7 persistent mode! Your relay now serves real XRPL Mesh traffic."
    Write-Host '  Check status: $env:CHALLENGER_STATUS="1"; irm https://challenger.lukejudges.com/install-relay.ps1 | iex'
    Write-Host '  Stop anytime: $env:CHALLENGER_STOP="1"; irm https://challenger.lukejudges.com/install-relay.ps1 | iex'
}
