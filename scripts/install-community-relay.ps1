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
        $clean = ($val -replace '[\x00-\x1F"\\''`$%&|^<>]', '').Trim()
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

    $Region       = Sanitize-Region $env:CHALLENGER_REGION
    $RawLabel     = $env:CHALLENGER_LABEL
    $Label        = Sanitize-Json $RawLabel "Community Relay"
    $RegisterUrl  = if ($env:CHALLENGER_REGISTER_URL) { $env:CHALLENGER_REGISTER_URL } else { "https://challenger.lukejudges.com/api/mesh/register" }
    $LakehouseUrl = if ($env:LAKEHOUSE_PUBLIC_URL) { $env:LAKEHOUSE_PUBLIC_URL } else { "https://archive.lukejudges.com" }
    $MaxBwMbps    = if ($env:CHALLENGER_MAX_BANDWIDTH_MBPS) { $env:CHALLENGER_MAX_BANDWIDTH_MBPS } else { "10" }
    $Image        = if ($env:CHALLENGER_RELAY_IMAGE) { $env:CHALLENGER_RELAY_IMAGE } else { "ghcr.io/lj-xrpl/challenger-light:latest" }
    $ReleaseTag   = if ($env:CHALLENGER_LIGHT_VERSION) { $env:CHALLENGER_LIGHT_VERSION } else { "light-v0.4.0" }
    $ForceNative  = ($env:CHALLENGER_NATIVE -eq "1")

    $Net       = "challenger-mesh-net"
    $RelayCtr  = "challenger-community-relay"
    $TunnelCtr = "challenger-community-tunnel"
    $HbCtr     = "challenger-community-heartbeat"

    $NativeDir  = Join-Path $env:LOCALAPPDATA "challenger-relay"
    $LightExe   = Join-Path $NativeDir "challenger-light.exe"
    $CfExe      = Join-Path $NativeDir "cloudflared.exe"
    $LogFile    = Join-Path $NativeDir "relay.log"
    $PortFile   = Join-Path $NativeDir "relay.port"
    $RunCmd     = Join-Path $NativeDir "run-relay.cmd"
    $TaskName   = "ChallengerMeshRelay"

    function Test-DockerReady {
        if (-not (Get-Command docker -ErrorAction SilentlyContinue)) { return $false }
        $r = Invoke-Native "docker" @("info")
        return ($r.ExitCode -eq 0)
    }

    function Get-FreeLocalPort {
        if ($env:CHALLENGER_PORT) { return [int]$env:CHALLENGER_PORT }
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
        try { Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue } catch {}
        $null = Invoke-Native "schtasks.exe" @("/End", "/TN", $TaskName)
        $null = Invoke-Native "schtasks.exe" @("/Delete", "/TN", $TaskName, "/F")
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
                $qt = (Invoke-Native "docker" @("run", "--rm", "--network", $Net, "curlimages/curl:8.11.1", "-fsS", "--max-time", "4", "http://${TunnelCtr}:2000/quicktunnel")).Output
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
            Write-Host "[1/3] Downloading prebuilt challenger-light.exe ($ReleaseTag)..."
            $zipPath = Join-Path $NativeDir "challenger-light.zip"
            $extractDir = Join-Path $NativeDir "extract"
            Invoke-WebRequest -UseBasicParsing -Uri "https://github.com/LJ-XRPL/challenger/releases/download/${ReleaseTag}/challenger-light-windows-x86_64.zip" -OutFile $zipPath
            if (Test-Path $extractDir) { Remove-Item -Recurse -Force $extractDir }
            Expand-Archive -Path $zipPath -DestinationPath $extractDir -Force
            $foundExe = Get-ChildItem -Path $extractDir -Recurse -Filter "challenger-light.exe" | Select-Object -First 1
            if (-not $foundExe) { throw "challenger-light.exe not found inside release archive." }
            Move-Item -Force $foundExe.FullName $LightExe
            Remove-Item -Recurse -Force $extractDir, $zipPath -ErrorAction SilentlyContinue
            Unblock-File -Path $LightExe -ErrorAction SilentlyContinue
        } else {
            Write-Host "[1/3] Using existing $LightExe"
        }

        if (-not (Test-Path $CfExe) -and -not (Get-Command cloudflared -ErrorAction SilentlyContinue)) {
            Write-Host "[2/3] Downloading cloudflared.exe (outbound Cloudflare Quick Tunnel)..."
            Invoke-WebRequest -UseBasicParsing -Uri "https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-windows-amd64.exe" -OutFile $CfExe
            Unblock-File -Path $CfExe -ErrorAction SilentlyContinue
        } else {
            Write-Host "[2/3] cloudflared ready"
        }

        $Port = Get-FreeLocalPort
        [System.IO.File]::WriteAllText($PortFile, "$Port", [System.Text.UTF8Encoding]::new($false))
        if (Test-Path $LogFile) { Clear-Content $LogFile -ErrorAction SilentlyContinue }

        $callsignArg = if (-not [string]::IsNullOrWhiteSpace($RawLabel)) { " --callsign `"$Label`"" } else { "" }
        $cmdBody = @"
@echo off
chcp 65001 >nul
set "PATH=$NativeDir;%PATH%"
set "LAKEHOUSE_PUBLIC_URL=$LakehouseUrl"
set "CHALLENGER_MAX_BANDWIDTH_MBPS=$MaxBwMbps"
:loop
"$LightExe" --no-tui --rpc 127.0.0.1:0 --join-mesh --mesh-listen 127.0.0.1:$Port --mesh-region "$Region"$callsignArg >> "$LogFile" 2>&1
timeout /t 5 /nobreak >nul
goto loop
"@
        [System.IO.File]::WriteAllText($RunCmd, $cmdBody, [System.Text.UTF8Encoding]::new($false))

        Write-Host "[3/3] Starting persistent background relay on 127.0.0.1:$Port..."
        try {
            $action = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-NoProfile -WindowStyle Hidden -Command `"& '$RunCmd'`""
            $trigger = New-ScheduledTaskTrigger -AtLogOn
            $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Seconds 0) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
            Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Settings $settings -Force -ErrorAction Stop | Out-Null
        } catch {}
        Start-Process -FilePath "cmd.exe" -ArgumentList "/c", "`"$RunCmd`"" -WindowStyle Hidden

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
        "cloudflare/cloudflared:latest",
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

    # Persistent Ed25519 node identity (survives Quick-Tunnel URL rotations & reboots).
    if (-not (Test-Path $NativeDir)) { New-Item -ItemType Directory -Force -Path $NativeDir | Out-Null }
    $IdentityKey = Join-Path $NativeDir "node_identity.pem"
    if (-not (Test-Path $IdentityKey)) {
        $null = Invoke-Native "docker" @(
            "run", "--rm", "-v", "${NativeDir}:/keys", "alpine:3.20", "sh", "-c",
            "apk add --no-cache openssl >/dev/null 2>&1 && openssl genpkey -algorithm ED25519 -out /keys/node_identity.pem >/dev/null 2>&1"
        )
    }
    if (Test-Path $IdentityKey) {
        Write-Host "  Persistent Ed25519 node identity: $IdentityKey"
    }

    $Payload = @{ url = $TunnelUrl; region = $Region; label = $Label } | ConvertTo-Json -Compress
    try {
        $Resp = Invoke-RestMethod -Method Post -Uri $RegisterUrl -ContentType "application/json" -Body $Payload -TimeoutSec 8
        Write-Host "  Initial register -> $($Resp | ConvertTo-Json -Compress)"
    } catch {
        Write-Host "  Initial register warning: $($_.Exception.Message)"
    }

    # Base64-encode signed heartbeat script so PS 5.1-7.2 never strips embedded double quotes.
    $HbScript = @'
apk add --no-cache curl openssl >/dev/null 2>&1 || true
PK=$(openssl pkey -in /run/node_identity.pem -pubout -outform DER 2>/dev/null | tail -c 32 | od -An -v -tx1 | tr -d ' \n')
while true; do
  HOST=$(curl -fsS --max-time 4 "http://${TUNNEL_CTR}:2000/quicktunnel" 2>/dev/null | sed -n 's/.*"hostname":"\([^"]*\)".*/\1/p')
  if [ -n "$HOST" ]; then
    URL="https://${HOST}"
    TS=$(date -u +%s)
    printf 'challenger-mesh-v1:%s:%s' "$URL" "$TS" > /tmp/hb_msg
    SIG=$(openssl pkeyutl -sign -inkey /run/node_identity.pem -rawin -in /tmp/hb_msg 2>/dev/null | od -An -v -tx1 | tr -d ' \n')
    if [ "${#PK}" = "64" ] && [ "${#SIG}" = "128" ]; then
      BODY="{\"url\":\"${URL}\",\"region\":\"${REGION}\",\"label\":\"${LABEL}\",\"node_pubkey\":\"${PK}\",\"timestamp\":${TS},\"signature\":\"${SIG}\"}"
    else
      BODY="{\"url\":\"${URL}\",\"region\":\"${REGION}\",\"label\":\"${LABEL}\"}"
    fi
    curl -sS --max-time 8 -X POST "$REGISTER_URL" -H "Content-Type: application/json" -d "$BODY" >/dev/null 2>&1 || true
  fi
  sleep 45
done
'@
    $HbB64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($HbScript))
    if (Test-Path $IdentityKey) {
        $null = Invoke-Native "docker" @(
            "run", "-d", "--restart", "unless-stopped", "--name", $HbCtr, "--network", $Net,
            "-v", "${IdentityKey}:/run/node_identity.pem:ro",
            "-e", "TUNNEL_CTR=$TunnelCtr", "-e", "REGISTER_URL=$RegisterUrl",
            "-e", "REGION=$Region", "-e", "LABEL=$Label",
            "--entrypoint", "/bin/sh", "alpine:3.20",
            "-c", "echo $HbB64 | base64 -d | sh"
        )
    } else {
        $null = Invoke-Native "docker" @(
            "run", "-d", "--restart", "unless-stopped", "--name", $HbCtr, "--network", $Net,
            "-e", "TUNNEL_CTR=$TunnelCtr", "-e", "REGISTER_URL=$RegisterUrl",
            "-e", "REGION=$Region", "-e", "LABEL=$Label",
            "--entrypoint", "/bin/sh", "curlimages/curl:8.11.1",
            "-c", "echo $HbB64 | base64 -d | sh"
        )
    }

    Write-Host ""
    Write-Host "  Live in 24/7 persistent mode! Your relay now serves real XRPL Mesh traffic."
    Write-Host '  Check status: $env:CHALLENGER_STATUS="1"; irm https://challenger.lukejudges.com/install-relay.ps1 | iex'
    Write-Host '  Stop anytime: $env:CHALLENGER_STOP="1"; irm https://challenger.lukejudges.com/install-relay.ps1 | iex'
}
