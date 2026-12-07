# Challenger Mesh — One-Click Persistent Community Relay for Windows (x64 & ARM64)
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

$ErrorActionPreference = "Stop"

function Sanitize-Json([string]$val, [string]$fallback) {
    if ([string]::IsNullOrWhiteSpace($val)) { return $fallback }
    $clean = ($val -replace '[\r\n"\\`]', '').Trim()
    if ($clean.Length -gt 48) { $clean = $clean.Substring(0, 48) }
    if ([string]::IsNullOrWhiteSpace($clean)) { return $fallback }
    return $clean
}

$Region       = Sanitize-Json $env:CHALLENGER_REGION "community"
$Label        = Sanitize-Json $env:CHALLENGER_LABEL "Community Relay"
$RegisterUrl  = if ($env:CHALLENGER_REGISTER_URL) { $env:CHALLENGER_REGISTER_URL } else { "https://challenger.lukejudges.com/api/mesh/register" }
$LakehouseUrl = if ($env:LAKEHOUSE_PUBLIC_URL) { $env:LAKEHOUSE_PUBLIC_URL } else { "https://archive.lukejudges.com" }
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
    try {
        docker info 2>$null | Out-Null
        return ($LASTEXITCODE -eq 0)
    } catch {
        return $false
    }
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
    try { schtasks /End /TN $TaskName 2>$null | Out-Null } catch {}
    try { schtasks /Delete /TN $TaskName /F 2>$null | Out-Null } catch {}
    Get-Process -Name "challenger-light" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
}

function Stop-DockerRelay {
    if (Test-DockerReady) {
        docker rm -f $HbCtr $TunnelCtr $RelayCtr 2>$null | Out-Null
        docker network rm $Net 2>$null | Out-Null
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
    exit 0
}

if ($env:CHALLENGER_STATUS -eq "1") {
    $env:CHALLENGER_STATUS = $null
    Write-Host "=== Challenger Mesh · Community Relay Status (Windows) ==="
    $found = $false
    if (Test-DockerReady) {
        $running = docker ps --filter "name=challenger-community" --format "{{.Names}}" 2>$null
        if ($running) {
            $found = $true
            Write-Host "[Docker mode]"
            docker ps --filter "name=challenger-community" --format "table {{.Names}}`t{{.Status}}`t{{.Image}}"
            $qt = docker run --rm --network $Net curlimages/curl:8.11.1 -fsS --max-time 4 "http://${TunnelCtr}:2000/quicktunnel" 2>$null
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
            $matchesAll = [regex]::Matches($logText, 'https://[a-z0-9-]+\.trycloudflare\.com')
            if ($matchesAll.Count -gt 0) {
                $liveUrl = $matchesAll[$matchesAll.Count - 1].Value
                Write-Host "Live tunnel: $liveUrl"
                try { (Invoke-RestMethod -Uri "$liveUrl/health" -TimeoutSec 4) | ConvertTo-Json -Compress } catch { Write-Host "Health check pending..." }
            }
        }
        $port = if (Test-Path $PortFile) { (Get-Content $PortFile -Raw).Trim() } else { "18080" }
        try { (Invoke-RestMethod -Uri "http://127.0.0.1:${port}/health" -TimeoutSec 3) | ConvertTo-Json -Compress } catch {}
    }
    if (-not $found) {
        Write-Host "No Challenger Mesh community relay is currently running."
    }
    exit 0
}

function Start-NativeRelay {
    Write-Host "=== Challenger Mesh · Persistent Community Relay (Windows Native / Non-Docker) ==="
    Write-Host "  - Label: $Label · Region: $Region"
    Write-Host "  - Zero Docker · Zero open router ports · home IP hidden via Cloudflare Quick Tunnel"
    Write-Host ""

    New-Item -ItemType Directory -Force -Path $NativeDir | Out-Null
    Stop-NativeRelay

    if (-not (Test-Path $LightExe)) {
        Write-Host "[1/3] Downloading prebuilt challenger-light.exe ($ReleaseTag)..."
        $zipPath = Join-Path $NativeDir "challenger-light.zip"
        $extractDir = Join-Path $NativeDir "extract"
        Invoke-WebRequest -Uri "https://github.com/LJ-XRPL/challenger/releases/download/${ReleaseTag}/challenger-light-windows-x86_64.zip" -OutFile $zipPath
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
        Invoke-WebRequest -Uri "https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-windows-amd64.exe" -OutFile $CfExe
        Unblock-File -Path $CfExe -ErrorAction SilentlyContinue
    } else {
        Write-Host "[2/3] cloudflared ready"
    }

    $Port = Get-FreeLocalPort
    Set-Content -Path $PortFile -Value "$Port" -Encoding ASCII
    if (Test-Path $LogFile) { Clear-Content $LogFile -ErrorAction SilentlyContinue }

    $cmdBody = @"
@echo off
set "PATH=$NativeDir;%PATH%"
set "LAKEHOUSE_PUBLIC_URL=$LakehouseUrl"
"$LightExe" --no-tui --join-mesh --mesh-listen 127.0.0.1:$Port --mesh-region $Region >> "$LogFile" 2>&1
"@
    Set-Content -Path $RunCmd -Value $cmdBody -Encoding ASCII

    Write-Host "[3/3] Starting persistent background relay on 127.0.0.1:$Port..."
    try {
        schtasks /Create /TN $TaskName /TR "`"$RunCmd`"" /SC ONLOGON /RL LIMITED /F 2>$null | Out-Null
    } catch {}
    Start-Process -FilePath "cmd.exe" -ArgumentList "/c", "`"$RunCmd`"" -WindowStyle Hidden

    $TunnelUrl = ""
    for ($i = 0; $i -lt 25; $i++) {
        if (Test-Path $LogFile) {
            $logText = Get-Content $LogFile -Raw -ErrorAction SilentlyContinue
            if ($logText -match 'https://[a-z0-9-]+\.trycloudflare\.com') {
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
    exit 0
}

if ($ForceNative -or -not (Test-DockerReady)) {
    if (-not $ForceNative) {
        Write-Host "Docker Desktop not running — automatically using Native (Non-Docker) mode!"
        Write-Host ""
    }
    Start-NativeRelay
}

Write-Host "=== Challenger Mesh · Persistent Community Relay (Windows Docker) ==="
Write-Host "  - Image: $Image"
Write-Host "  - Label: $Label · Region: $Region"
Write-Host "  - Zero open router ports · home IP hidden via Cloudflare Tunnel"
Write-Host "  - Self-healing heartbeat: auto-updates tunnel URL after reboots"
Write-Host "  - Public R2 Lakehouse: $LakehouseUrl (zero credentials, zero disk)"
Write-Host ""

Stop-RelayAll
docker network create $Net 2>$null | Out-Null

Write-Host "Pulling $Image..."
try {
    docker pull $Image | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "docker pull failed" }
} catch {
    Write-Host "Docker pull failed — automatically falling back to Native (Non-Docker) mode..."
    Stop-DockerRelay
    Start-NativeRelay
}

Write-Host "[1/3] Starting hardened xrpl-light-relay container..."
docker run -d `
    --restart unless-stopped `
    --name $RelayCtr `
    --network $Net `
    --read-only `
    --cap-drop ALL `
    --security-opt no-new-privileges:true `
    -e "LAKEHOUSE_PUBLIC_URL=$LakehouseUrl" `
    $Image `
    --listen 0.0.0.0:8080 `
    --network mainnet `
    --peer r.ripple.com:51235 `
    --peer s1.ripple.com:51235 `
    --peer s2.ripple.com:51235 `
    --max-clients 500 `
    --max-clients-per-ip 16 `
    --max-connects-per-min 60 `
    --max-peers 6 `
    --max-proofs-per-min 60 `
    --max-global-proofs-per-min 1200 `
    --max-inflight-proofs 32 `
    --allowed-origin https://light.lukejudges.com `
    --allowed-origin https://challenger.lukejudges.com `
    --trust-cf-headers | Out-Null

Write-Host "[2/3] Opening outbound Cloudflare Quick Tunnel (hides your home IP)..."
docker run -d `
    --restart unless-stopped `
    --name $TunnelCtr `
    --network $Net `
    cloudflare/cloudflared:latest `
    tunnel --no-autoupdate --metrics 0.0.0.0:2000 --url "http://${RelayCtr}:8080" | Out-Null

$TunnelUrl = ""
for ($i = 0; $i -lt 30; $i++) {
    $logs = docker logs $TunnelCtr 2>&1 | Out-String
    if ($logs -match 'https://[a-z0-9-]+\.trycloudflare\.com') {
        $TunnelUrl = $Matches[0]
        break
    }
    Start-Sleep -Seconds 1
}

if (-not $TunnelUrl) {
    Write-Host "Docker tunnel failed — automatically falling back to Native (Non-Docker) mode..."
    Stop-DockerRelay
    Start-NativeRelay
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

$HbScript = "while true; do HOST=`$(curl -fsS --max-time 4 'http://${TunnelCtr}:2000/quicktunnel' 2>/dev/null | sed -n 's/.*`"hostname`":`"\([^`"]*\)`".*/\1/p'); if [ -n `"`$HOST`" ]; then curl -sS --max-time 8 -X POST '${RegisterUrl}' -H 'Content-Type: application/json' -d `"{`"url`":`"https://`${HOST}`",`"region`":`"${Region}`",`"label`":`"${Label}`"}`" >/dev/null 2>&1 || true; fi; sleep 45; done"

docker run -d `
    --restart unless-stopped `
    --name $HbCtr `
    --network $Net `
    --entrypoint /bin/sh `
    curlimages/curl:8.11.1 `
    -c $HbScript | Out-Null

Write-Host ""
Write-Host "  Live in 24/7 persistent mode! Your relay now serves real XRPL Mesh traffic."
Write-Host '  Check status: $env:CHALLENGER_STATUS="1"; irm https://challenger.lukejudges.com/install-relay.ps1 | iex'
Write-Host '  Stop anytime: $env:CHALLENGER_STOP="1"; irm https://challenger.lukejudges.com/install-relay.ps1 | iex'
