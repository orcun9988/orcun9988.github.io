<#
WakeBeam Helper 1.0
Runs on ONE always-on computer in the same network as the computers you want to wake.
It does two things for the WakeBeam iPhone app:
  1. Learns the IP address, MAC address and name of every device on its network and remembers them.
  2. Sends Wake-on-LAN packets from inside that network when the app asks.
It cannot shut down, control or read anything on other computers.

  Try it:      powershell -ExecutionPolicy Bypass -File WakeBeamHelper.ps1
  Install:     powershell -ExecutionPolicy Bypass -File WakeBeamHelper.ps1 -Install     (run as administrator)
  Uninstall:   powershell -ExecutionPolicy Bypass -File WakeBeamHelper.ps1 -Uninstall

Works with Windows PowerShell 5.1 and PowerShell 7.
#>
param(
    [int]$Port = 47009,
    [switch]$Install,
    [switch]$Uninstall,
    [int]$SweepMinutes = 5,
    [string]$DataDir = ""
)

$ErrorActionPreference = "Stop"
$HelperVersion = 1
$TaskName = "WakeBeamHelper"
$OnWindows = ($env:OS -eq "Windows_NT")
if ($DataDir -eq "") {
    if ($OnWindows) { $DataDir = Join-Path $env:ProgramData "WakeBeamHelper" }
    else { $DataDir = Join-Path $HOME ".wakebeam-helper" }
}
if (-not (Test-Path $DataDir)) { New-Item -ItemType Directory -Path $DataDir | Out-Null }
$TokenFile = Join-Path $DataDir "token.txt"
$CacheFile = Join-Path $DataDir "devices.json"

# ---------------------------------------------------------------- install / uninstall
if ($Uninstall) {
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
    Remove-NetFirewallRule -DisplayName "WakeBeam Helper" -ErrorAction SilentlyContinue
    Write-Host "WakeBeam Helper removed. Data folder kept: $DataDir"
    exit 0
}

function Get-Token {
    if (Test-Path $TokenFile) {
        $t = (Get-Content $TokenFile -Raw).Trim()
        if ($t.Length -ge 16) { return $t }
    }
    $bytes = New-Object byte[] 18
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $rng.GetBytes($bytes)
    $t = ([System.BitConverter]::ToString($bytes)).Replace("-", "").ToLower()
    Set-Content -Path $TokenFile -Value $t -Encoding ASCII
    return $t
}
$Token = Get-Token

if ($Install) {
    $target = Join-Path $DataDir "WakeBeamHelper.ps1"
    if ($PSCommandPath -ne $target) { Copy-Item -Path $PSCommandPath -Destination $target -Force }
    $action = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$target`" -Port $Port"
    $trigger = New-ScheduledTaskTrigger -AtStartup
    $principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
    Remove-NetFirewallRule -DisplayName "WakeBeam Helper" -ErrorAction SilentlyContinue
    New-NetFirewallRule -DisplayName "WakeBeam Helper" -Direction Inbound -Protocol TCP -LocalPort $Port -Action Allow | Out-Null
    Start-ScheduledTask -TaskName $TaskName
    Write-Host ""
    Write-Host "WakeBeam Helper is installed and running."
    Write-Host "Enter these in the app under Settings > Helper:"
    Write-Host "  Port : $Port"
    Write-Host "  Token: $Token"
    exit 0
}

# ---------------------------------------------------------------- network helpers
function ConvertTo-UInt32([System.Net.IPAddress]$ip) {
    $b = $ip.GetAddressBytes()
    return ([uint32]$b[0] -shl 24) -bor ([uint32]$b[1] -shl 16) -bor ([uint32]$b[2] -shl 8) -bor [uint32]$b[3]
}
function ConvertTo-IPString([uint32]$v) {
    return "{0}.{1}.{2}.{3}" -f (($v -shr 24) -band 255), (($v -shr 16) -band 255), (($v -shr 8) -band 255), ($v -band 255)
}
function Format-Mac([string]$raw) {
    $parts = $raw -split "[:-]"
    if ($parts.Count -ne 6) { return $null }
    $out = @()
    foreach ($p in $parts) {
        if ($p.Length -eq 1) { $p = "0" + $p }
        if ($p -notmatch "^[0-9A-Fa-f]{2}$") { return $null }
        $out += $p.ToUpper()
    }
    $mac = $out -join ":"
    if ($mac -eq "FF:FF:FF:FF:FF:FF" -or $mac -eq "00:00:00:00:00:00") { return $null }
    if (([Convert]::ToInt32($out[0], 16) -band 1) -eq 1) { return $null }   # multicast
    return $mac
}

# Local IPv4 networks of this machine: address, mask, network, broadcast, own MAC.
function Get-LocalNetworks {
    $list = @()
    foreach ($nic in [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
        if ($nic.OperationalStatus -ne [System.Net.NetworkInformation.OperationalStatus]::Up) { continue }
        if ($nic.NetworkInterfaceType -eq [System.Net.NetworkInformation.NetworkInterfaceType]::Loopback) { continue }
        foreach ($u in $nic.GetIPProperties().UnicastAddresses) {
            if ($u.Address.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) { continue }
            $mask = $null
            try { $mask = $u.IPv4Mask } catch { $mask = $null }
            if ($null -eq $mask -or $mask.ToString() -eq "0.0.0.0") { continue }
            $a = ConvertTo-UInt32 $u.Address
            if ((($a -shr 24) -band 255) -eq 169) { continue }                  # link-local
            $m = ConvertTo-UInt32 $mask
            $net = $a -band $m
            $bc = $net -bor ((-bnot $m) -band [uint32]::MaxValue)
            $macBytes = $nic.GetPhysicalAddress().GetAddressBytes()
            $mac = $null
            if ($macBytes.Length -eq 6) { $mac = Format-Mac (($macBytes | ForEach-Object { $_.ToString("X2") }) -join ":") }
            $list += [pscustomobject]@{ Address = $a; Mask = $m; Network = $net; Broadcast = $bc; Mac = $mac }
        }
    }
    return $list
}
function Test-InNetworks([uint32]$ip, $networks) {
    foreach ($n in $networks) { if (($ip -band $n.Mask) -eq $n.Network) { return $true } }
    return $false
}

# Pings every address so the operating system's ARP table fills up.
function Invoke-Sweep($networks) {
    $tasks = New-Object System.Collections.ArrayList
    foreach ($n in $networks) {
        $first = $n.Network + 1
        $last = $n.Broadcast - 1
        if (($last - $first) -gt 1022) {                                         # huge network: our own /24 only
            $first = ($n.Address -band [uint32]4294967040) + 1
            $last = $first + 253
        }
        for ($v = $first; $v -le $last; $v++) {
            try {
                $ping = New-Object System.Net.NetworkInformation.Ping
                [void]$tasks.Add($ping.SendPingAsync((ConvertTo-IPString $v), 700))
            } catch { }
        }
    }
    if ($tasks.Count -gt 0) {
        try {
            [System.Threading.Tasks.Task[]]$pending = $tasks.ToArray([System.Threading.Tasks.Task])
            [void][System.Threading.Tasks.Task]::WaitAll($pending, 4000)
        } catch { }
    }
}

# Parses `arp -a` (Windows and Unix formats).
function Read-ArpTable($networks) {
    $found = @{}
    $lines = @()
    try { $lines = & arp -a 2>$null } catch { $lines = @() }
    foreach ($line in $lines) {
        $ipMatch = [regex]::Match($line, "(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")
        $macMatch = [regex]::Match($line, "(?<![0-9A-Fa-f:-])([0-9A-Fa-f]{1,2}([:-])[0-9A-Fa-f]{1,2}(?:\2[0-9A-Fa-f]{1,2}){4})(?![0-9A-Fa-f:-])")
        if (-not $ipMatch.Success -or -not $macMatch.Success) { continue }
        $ip = $null
        if (-not [System.Net.IPAddress]::TryParse($ipMatch.Groups[1].Value, [ref]$ip)) { continue }
        if (-not (Test-InNetworks (ConvertTo-UInt32 $ip) $networks)) { continue }
        $mac = Format-Mac $macMatch.Groups[1].Value
        if ($null -eq $mac) { continue }
        $found[$mac] = $ip.ToString()
    }
    return $found
}

function Resolve-Name([string]$ip) {
    try {
        $task = [System.Net.Dns]::GetHostEntryAsync($ip)
        if ($task.Wait(400) -and $task.Status -eq [System.Threading.Tasks.TaskStatus]::RanToCompletion) {
            $name = $task.Result.HostName
            if ($name -and $name -ne $ip) { return ($name -split "\.")[0] }
        }
    } catch { }
    return $null
}

# ---------------------------------------------------------------- device cache
$Devices = @{}
if (Test-Path $CacheFile) {
    try {
        foreach ($d in (Get-Content $CacheFile -Raw | ConvertFrom-Json)) {
            $Devices[$d.mac] = @{ mac = $d.mac; ip = $d.ip; name = $d.name; lastSeen = $d.lastSeen }
        }
    } catch { $Devices = @{} }
}
function Save-Cache {
    $list = @($Devices.Values | ForEach-Object { [pscustomobject]$_ })
    $json = ConvertTo-Json -InputObject $list -Depth 4
    Set-Content -Path $CacheFile -Value $json -Encoding UTF8
}
function Update-Devices {
    $networks = Get-LocalNetworks
    if ($networks.Count -eq 0) { return }
    Invoke-Sweep $networks
    $now = (Get-Date).ToUniversalTime().ToString("o")
    $arp = Read-ArpTable $networks
    foreach ($n in $networks) { if ($n.Mac) { $arp[$n.Mac] = (ConvertTo-IPString $n.Address) } }
    $resolved = 0
    foreach ($mac in $arp.Keys) {
        $ip = $arp[$mac]
        if (-not $Devices.ContainsKey($mac)) { $Devices[$mac] = @{ mac = $mac; ip = $ip; name = $null; lastSeen = $now } }
        $entry = $Devices[$mac]
        $entry.ip = $ip
        $entry.lastSeen = $now
        if (-not $entry.name -and $resolved -lt 60) {
            $entry.name = Resolve-Name $ip
            $resolved++
        }
    }
    Save-Cache
}

# ---------------------------------------------------------------- wake
function Send-Wake([string[]]$macs, [int]$extraPort) {
    $networks = Get-LocalNetworks
    $targets = @("255.255.255.255")
    foreach ($n in $networks) { $targets += (ConvertTo-IPString $n.Broadcast) }
    $targets = $targets | Select-Object -Unique
    $ports = @(9, 7)
    if ($extraPort -gt 0 -and $ports -notcontains $extraPort) { $ports += $extraPort }
    $sent = 0
    $udp = New-Object System.Net.Sockets.UdpClient
    $udp.EnableBroadcast = $true
    try {
        foreach ($raw in $macs) {
            $mac = Format-Mac $raw
            if ($null -eq $mac) { continue }
            $macBytes = [byte[]]($mac -split ":" | ForEach-Object { [Convert]::ToByte($_, 16) })
            $packet = New-Object byte[] 102
            for ($i = 0; $i -lt 6; $i++) { $packet[$i] = 255 }
            for ($r = 0; $r -lt 16; $r++) { [Array]::Copy($macBytes, 0, $packet, 6 + $r * 6, 6) }
            $ok = $false
            for ($round = 0; $round -lt 3; $round++) {
                foreach ($t in $targets) {
                    foreach ($p in $ports) {
                        try { [void]$udp.Send($packet, $packet.Length, $t, $p); $ok = $true } catch { }
                    }
                }
                Start-Sleep -Milliseconds 60
            }
            if ($ok) { $sent++ }
        }
    } finally { $udp.Close() }
    return $sent
}

# ---------------------------------------------------------------- tiny HTTP server
function Send-Response($stream, [int]$code, $body) {
    $json = ConvertTo-Json -InputObject $body -Depth 6 -Compress
    $payload = [System.Text.Encoding]::UTF8.GetBytes($json)
    $reason = "OK"
    if ($code -eq 401) { $reason = "Unauthorized" } elseif ($code -eq 404) { $reason = "Not Found" } elseif ($code -eq 400) { $reason = "Bad Request" }
    $head = "HTTP/1.1 $code $reason`r`nContent-Type: application/json; charset=utf-8`r`nContent-Length: $($payload.Length)`r`nConnection: close`r`n`r`n"
    $headBytes = [System.Text.Encoding]::ASCII.GetBytes($head)
    $stream.Write($headBytes, 0, $headBytes.Length)
    $stream.Write($payload, 0, $payload.Length)
    $stream.Flush()
}
function Test-Token([string]$given) {
    if ($null -eq $given -or $given.Length -ne $Token.Length) { return $false }
    $diff = 0
    for ($i = 0; $i -lt $Token.Length; $i++) { $diff = $diff -bor ([int][char]$given[$i] -bxor [int][char]$Token[$i]) }
    return ($diff -eq 0)
}
function Invoke-Client($client) {
    $client.ReceiveTimeout = 3000
    $client.SendTimeout = 3000
    $stream = $client.GetStream()
    $buffer = New-Object byte[] 65536
    $total = 0
    $headerEnd = -1
    while ($total -lt $buffer.Length -and $headerEnd -lt 0) {
        $n = $stream.Read($buffer, $total, $buffer.Length - $total)
        if ($n -le 0) { break }
        $total += $n
        $text = [System.Text.Encoding]::ASCII.GetString($buffer, 0, $total)
        $headerEnd = $text.IndexOf("`r`n`r`n")
    }
    if ($headerEnd -lt 0) { return }
    $headText = [System.Text.Encoding]::ASCII.GetString($buffer, 0, $headerEnd)
    $lines = $headText -split "`r`n"
    $request = $lines[0] -split " "
    if ($request.Count -lt 2) { return }
    $method = $request[0]
    $path = ($request[1] -split "\?")[0]
    $headers = @{}
    for ($i = 1; $i -lt $lines.Count; $i++) {
        $idx = $lines[$i].IndexOf(":")
        if ($idx -gt 0) { $headers[$lines[$i].Substring(0, $idx).Trim().ToLower()] = $lines[$i].Substring($idx + 1).Trim() }
    }
    $length = 0
    if ($headers.ContainsKey("content-length")) { [void][int]::TryParse($headers["content-length"], [ref]$length) }
    if ($length -gt 60000) { Send-Response $stream 400 @{ error = "too large" }; return }
    $bodyStart = $headerEnd + 4
    while (($total - $bodyStart) -lt $length) {
        $n = $stream.Read($buffer, $total, $buffer.Length - $total)
        if ($n -le 0) { break }
        $total += $n
    }
    $bodyText = ""
    if ($length -gt 0) { $bodyText = [System.Text.Encoding]::UTF8.GetString($buffer, $bodyStart, [Math]::Min($length, $total - $bodyStart)) }

    if (-not (Test-Token $headers["x-wakebeam-token"])) {
        Start-Sleep -Milliseconds 400
        Send-Response $stream 401 @{ error = "bad token" }
        return
    }
    if ($method -eq "GET" -and $path -eq "/v1/ping") {
        Send-Response $stream 200 @{ ok = $true; version = $HelperVersion; host = [System.Net.Dns]::GetHostName(); devices = $Devices.Count }
    } elseif ($method -eq "GET" -and $path -eq "/v1/devices") {
        $nets = @(Get-LocalNetworks | ForEach-Object { "{0}/{1}" -f (ConvertTo-IPString $_.Network), ([Convert]::ToString([int64]$_.Mask, 2).Replace("0", "").Length) })
        $list = @($Devices.Values | Sort-Object { $_.ip } | ForEach-Object { [pscustomobject]$_ })
        Send-Response $stream 200 @{ networks = $nets; devices = $list }
    } elseif ($method -eq "POST" -and $path -eq "/v1/wake") {
        $req = $null
        try { $req = $bodyText | ConvertFrom-Json } catch { $req = $null }
        if ($null -eq $req -or $null -eq $req.macs) { Send-Response $stream 400 @{ error = "macs required" }; return }
        $extra = 0
        if ($req.port) { $extra = [int]$req.port }
        $sent = Send-Wake @($req.macs) $extra
        Send-Response $stream 200 @{ sent = $sent }
    } elseif ($method -eq "POST" -and $path -eq "/v1/refresh") {
        Update-Devices
        Send-Response $stream 200 @{ devices = $Devices.Count }
    } else {
        Send-Response $stream 404 @{ error = "not found" }
    }
}

$listener = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Any, $Port)
$listener.Start()
Write-Host "WakeBeam Helper $HelperVersion listening on port $Port"
Write-Host "Token: $Token"
Write-Host "Data : $DataDir"
$nextSweep = Get-Date
try {
    while ($true) {
        if ((Get-Date) -ge $nextSweep) {
            try { Update-Devices } catch { Write-Host "sweep failed: $_" }
            $nextSweep = (Get-Date).AddMinutes($SweepMinutes)
            Write-Host ("{0} known devices" -f $Devices.Count)
        }
        if ($listener.Pending()) {
            $client = $listener.AcceptTcpClient()
            try { Invoke-Client $client } catch { } finally { $client.Close() }
        } else {
            Start-Sleep -Milliseconds 150
        }
    }
} finally { $listener.Stop() }
