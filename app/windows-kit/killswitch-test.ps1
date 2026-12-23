# Veil kill switch check on a real Windows: drives the helper service directly and tries to get past the block.
#
#     powershell -ExecutionPolicy Bypass -File .\killswitch-test.ps1
#
# Run it as administrator from the folder of an installed Veil (C:\Program Files\Veil), with Veil closed. It takes
# about three minutes and CUTS THE INTERNET several times on the way. No VPN server is used: the tunnel stays on
# standby, so this checks the block, not the traffic inside the tunnel. Whatever happens, a second process
# removes the block after eight minutes, and so does veil-rescue.ps1.
#
# At the end nothing is blocked, "block after reboot" is off, and the helper service is as it was before (a
# service this script installed is removed; -Keep keeps it). The result is also in killswitch-report.txt.
# -BuildMachine is for the build machine only: it also puts a program in Tailscale's place for a while and starts
# Windows' own filtering service again.
param([switch]$Keep, [switch]$BuildMachine)

$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$helper = Join-Path $here 'veil-helper.exe'
$installed = Join-Path $env:ProgramFiles 'Veil\Helper\veil-helper.exe'
$serviceName = 'dev.veil.helper'
$site = '1.1.1.1'          # answers on 443 and 53
$direct = '1.0.0.1'        # the same, with a "direct" rule
$asset = 'https://github.com/orioshavfx/Veil/releases/latest/download/latest.json'
$vpn = '203.0.113.10'      # a documentation address: nothing is there
$lines = New-Object System.Collections.Generic.List[string]
$script:failures = 0

function Log([string]$text) { $lines.Add($text); Write-Host $text }
function Check([string]$what, [bool]$ok, [string]$detail = '') {
    if ($ok) { Log ('  ok   ' + $what) }
    else {
        $script:failures++
        Log ('  FAIL ' + $what + $(if ($detail) { ' (' + $detail + ')' } else { '' }))
    }
}

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$isAdmin = ([Security.Principal.WindowsPrincipal]$identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { Write-Host 'Run this script as administrator.'; exit 2 }
if (-not (Test-Path -LiteralPath $helper)) { Write-Host "veil-helper.exe is not next to this script ($here)."; exit 2 }
if (Get-Process -Name 'Veil' -ErrorAction SilentlyContinue) { Write-Host 'Quit Veil first (tray icon, Quit Veil).'; exit 2 }
$sid = $identity.User.Value

# ---- probes -------------------------------------------------------------------------------------------------

$physical = Get-NetRoute -DestinationPrefix '0.0.0.0/0' |
    Where-Object { $_.InterfaceAlias -ne 'Veil' } |
    Sort-Object { $_.RouteMetric + (Get-NetIPInterface -InterfaceIndex $_.ifIndex -AddressFamily IPv4).InterfaceMetric } |
    Select-Object -First 1
if (-not $physical) { Write-Host 'No internet connection found.'; exit 2 }
$gateway = $physical.NextHop
$address = (Get-NetIPAddress -InterfaceIndex $physical.ifIndex -AddressFamily IPv4 | Select-Object -First 1).IPAddress

# A TCP connection that answers. With $from the socket is bound to that address, so that it leaves through the
# physical adapter whatever the routes say. The tunnel accepts connections by itself: only an answer counts.
function Test-Tcp([string]$ip, [int]$port, [string]$from = '') {
    $client = $null
    try {
        $client = if ($from) { [Net.Sockets.TcpClient]::new([Net.IPEndPoint]::new([Net.IPAddress]::Parse($from), 0)) }
            else { [Net.Sockets.TcpClient]::new() }
        if (-not $client.ConnectAsync($ip, $port).Wait(4000)) { return $false }
        $stream = $client.GetStream()
        $stream.ReadTimeout = 4000
        # A TLS alert or an HTTP error is an answer too.
        $ask = [Text.Encoding]::ASCII.GetBytes("GET / HTTP/1.0`r`n`r`n")
        $stream.Write($ask, 0, $ask.Length)
        $buffer = [byte[]]::new(16)
        return ($stream.Read($buffer, 0, 16) -gt 0)
    } catch { return $false } finally { if ($client) { $client.Close() } }
}

# A DNS question over UDP, from the physical address when $from is given.
function Test-Dns([string]$server, [string]$from = '') {
    $udp = $null
    try {
        $udp = if ($from) { [Net.Sockets.UdpClient]::new([Net.IPEndPoint]::new([Net.IPAddress]::Parse($from), 0)) }
            else { [Net.Sockets.UdpClient]::new() }
        $udp.Client.ReceiveTimeout = 4000
        $udp.Connect($server, 53)
        [byte[]]$q = 0x12,0x34,1,0,0,1,0,0,0,0,0,0,7 + [Text.Encoding]::ASCII.GetBytes('example') + 3 +
            [Text.Encoding]::ASCII.GetBytes('com') + 0,0,1,0,1
        [void]$udp.Send($q, $q.Length)
        $peer = [Net.IPEndPoint]::new([Net.IPAddress]::Any, 0)
        return ($udp.Receive([ref]$peer).Length -gt 12)
    } catch { return $false } finally { if ($udp) { $udp.Close() } }
}

# The system's resolver answers from the tunnel's own range. A new name each time, so that no cache answers.
function Test-TunnelName {
    try {
        $name = 'veil-' + [Guid]::NewGuid().ToString('N') + '.example.com'
        $found = [Net.Dns]::GetHostAddresses($name) | Select-Object -First 1
        return ("$found" -match '^198\.1[89]\.')
    } catch { return $false }
}

function Test-Gateway { [bool](Test-Connection -ComputerName $gateway -Count 2 -Quiet -ErrorAction SilentlyContinue) }

# ---- the helper ----------------------------------------------------------------------------------------------

# One request over the pipe, as the app sends it.
$askCode = {
    param($json)
    $pipe = [IO.Pipes.NamedPipeClientStream]::new('.', 'dev.veil.helper', [IO.Pipes.PipeDirection]::InOut,
        [IO.Pipes.PipeOptions]::None, [Security.Principal.TokenImpersonationLevel]::Identification)
    $pipe.Connect(10000)
    $bytes = [Text.Encoding]::UTF8.GetBytes($json + "`n")
    $pipe.Write($bytes, 0, $bytes.Length)
    $reader = [IO.StreamReader]::new($pipe)
    $answer = $reader.ReadLine()
    $pipe.Close()
    $answer
}
function Ask($request) { & $askCode (ConvertTo-Json $request -Depth 10 -Compress) | ConvertFrom-Json }
function Get-Status { Ask @{ cmd = 'status' } }
function Wait-For([string]$what, [scriptblock]$condition, [int]$seconds) {
    $end = (Get-Date).AddSeconds($seconds)
    while ((Get-Date) -lt $end) {
        try { if (& $condition) { Check $what $true; return } } catch { }
        Start-Sleep -Milliseconds 300
    }
    Check $what $false "not within $seconds s"
}
function Get-Server {
    @{ address = $vpn; port = 443; protocol = @{ type = 'trojan'; password = 'test' }; transport = @{ type = 'tcp' }
       security = @{ type = 'tls'; sni = 'vpn.example'; alpn = @(); fingerprint = $null; insecure = $false } }
}

# Starts a session on standby from a process of its own, which stands for the app. Returns that process.
function Start-Session([bool]$killswitch) {
    $request = @{
        cmd = 'start'; server = (Get-Server); geo_dir = $geo; mixed_port = 23080; routes = 'all'; standby = $true
        routing = @{ rules = @(@{ action = 'direct'; ip = @('geoip:private', $direct) }); final = 'proxy' }; killswitch = $killswitch
    }
    $answerFile = Join-Path $geo ('answer-' + [Guid]::NewGuid().ToString('N'))
    $code = "`$ErrorActionPreference='Stop'; try { `$a = & { $askCode } '" + (ConvertTo-Json $request -Depth 10 -Compress) +
        "' } catch { `$a = [string]`$_ }; Set-Content -LiteralPath '$answerFile' -Value `$a; Start-Sleep 600"
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($code))
    $p = Start-Process -FilePath (Get-Process -Id $PID).Path -PassThru -WindowStyle Hidden `
        -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', $encoded
    for ($i = 0; $i -lt 200 -and -not (Test-Path -LiteralPath $answerFile); $i++) { Start-Sleep -Milliseconds 300 }
    Start-Sleep -Milliseconds 200
    $answer = Get-Content -LiteralPath $answerFile -Raw -ErrorAction SilentlyContinue
    Check ('start (kill switch ' + $(if ($killswitch) { 'on' } else { 'off' }) + ')') ($answer -match '"result":"ok"') $answer
    $p
}

function Expect-Blocked([string]$phase) {
    Check "${phase}: a program cannot reach the internet past the tunnel" (-not (Test-Tcp $site 443 $address))
    Check "${phase}: nor the internet through the default route" (-not (Test-Tcp $site 443))
    Check "${phase}: nor a public DNS server" (-not (Test-Dns $site $address))
    Check "${phase}: loopback works" (Test-Loopback)
    if ($gatewayAnswers) { Check "${phase}: the local network answers ($gateway)" (Test-Gateway) }
}

function Test-Loopback {
    $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
    $listener.Start()
    $c = [Net.Sockets.TcpClient]::new()
    try { $c.ConnectAsync('127.0.0.1', $listener.LocalEndpoint.Port).Wait(2000) }
    catch { $false }
    finally { $c.Close(); $listener.Stop() }
}

# Veil's running filters as Windows lists them (netsh leaves out those of "block after reboot").
function Get-FilterCount {
    $file = Join-Path $geo 'filters.xml'
    & netsh.exe wfp show filters "file=$file" verbose=on | Out-Null
    $n = ([regex]::Matches((Get-Content -LiteralPath $file -Raw), '<name>veil:[a-z-]+</name>')).Count
    Remove-Item -LiteralPath $file -Force
    $n
}

# The start of Windows as the filters see it, without a restart: the filtering service starts again while Veil's
# helper is stopped. All that is left then is what Windows itself keeps for "block after reboot".
function Test-Boot {
    Stop-Service -Name $serviceName -Force
    $old = (Get-CimInstance Win32_Service -Filter "Name='BFE'").ProcessId
    try { Restart-Service -Name 'BFE' -Force -ErrorAction Stop }
    catch {
        Log "  (the filtering service does not stop: $($_.Exception.Message))"
        try { Stop-Process -Id $old -Force -ErrorAction Stop } catch { Log "  (nor can it be ended: $($_.Exception.Message))" }
        for ($i = 0; $i -lt 20; $i++) {
            Start-Sleep -Seconds 1
            Start-Service -Name 'BFE' -ErrorAction SilentlyContinue
            if ((Get-Service -Name 'BFE').Status -eq 'Running') { break }
        }
    }
    $new = (Get-CimInstance Win32_Service -Filter "Name='BFE'").ProcessId
    if ($new -and $new -ne $old) {
        Check 'boot: without the helper a program cannot reach the internet' (-not (Test-Tcp $site 443 $address))
        Check 'boot: nor a public DNS server' (-not (Test-Dns $site $address))
        Check 'boot: loopback works' (Test-Loopback)
        Start-Service -Name 'mpssvc' -ErrorAction SilentlyContinue
        Start-Service -Name $serviceName
        Wait-For 'boot: the helper starts and keeps the block' { (Get-Status).block -eq 'boot' } 20
        Check 'boot: a program still cannot reach the internet' (-not (Test-Tcp $site 443 $address))
        [void](Ask @{ cmd = 'stop' })
        Check 'boot: stop opens the internet' ((Test-Tcp $site 443) -and (Test-Dns $site $address))
    } else {
        Log '  (the start of Windows cannot be played here: not checked)'
        Start-Service -Name $serviceName
    }
}

# ---- Tailscale ------------------------------------------------------------------------------------------------

$tailnet = '100.101.1.1'   # this computer in the played Tailscale network
$peer = '100.101.1.2'      # another one (nobody answers: only "blocked" and "sent" are told apart)
$magicDns = '100.100.100.100'
$behindExit = '203.0.113.77' # a site behind an exit node

# An adapter like Tailscale's: made with the same driver, with a Tailscale address. False when it cannot be made.
function New-Tailnet {
    if (Get-NetAdapter -Name 'Tailscale*' -ErrorAction SilentlyContinue) { return $false }
    $dll = (Join-Path $here 'wintun.dll').Replace('\', '\\')
    Add-Type -Namespace VeilTest -Name Wintun -MemberDefinition @"
[System.Runtime.InteropServices.DllImport("$dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode, SetLastError = true)]
public static extern System.IntPtr WintunCreateAdapter(string name, string type, System.IntPtr guid);
[System.Runtime.InteropServices.DllImport("$dll", SetLastError = true)]
public static extern System.IntPtr WintunStartSession(System.IntPtr adapter, uint capacity);
[System.Runtime.InteropServices.DllImport("$dll")]
public static extern void WintunEndSession(System.IntPtr session);
[System.Runtime.InteropServices.DllImport("$dll")]
public static extern void WintunCloseAdapter(System.IntPtr adapter);
[System.Runtime.InteropServices.DllImport("$dll", SetLastError = true)]
public static extern System.IntPtr WintunReceivePacket(System.IntPtr session, out uint size);
[System.Runtime.InteropServices.DllImport("$dll")]
public static extern void WintunReleaseReceivePacket(System.IntPtr session, System.IntPtr packet);
"@
    $script:tailAdapter = [VeilTest.Wintun]::WintunCreateAdapter('VeilTestTailnet', 'VeilTest', [IntPtr]::Zero)
    if ($script:tailAdapter -eq [IntPtr]::Zero) { return $false }
    $script:tailSession = [VeilTest.Wintun]::WintunStartSession($script:tailAdapter, 0x400000)
    New-NetIPAddress -InterfaceAlias 'VeilTestTailnet' -IPAddress $tailnet -PrefixLength 10 -SkipAsSource $false | Out-Null
    for ($i = 0; $i -lt 40; $i++) {
        $a = Get-NetIPAddress -IPAddress $tailnet -ErrorAction SilentlyContinue
        if ($a.AddressState -eq 'Preferred') {
            New-NetRoute -DestinationPrefix "$behindExit/32" -InterfaceAlias 'VeilTestTailnet' -PolicyStore ActiveStore | Out-Null
            return $true
        }
        Start-Sleep -Milliseconds 500
    }
    $false
}
function Remove-Tailnet {
    if ($script:tailSession -and $script:tailSession -ne [IntPtr]::Zero) { [VeilTest.Wintun]::WintunEndSession($script:tailSession) }
    if ($script:tailAdapter -and $script:tailAdapter -ne [IntPtr]::Zero) { [VeilTest.Wintun]::WintunCloseAdapter($script:tailAdapter) }
    $script:tailSession = $script:tailAdapter = [IntPtr]::Zero
}

# The packets that Windows gave to the adapter since the last call, as "protocol address port".
function Read-Tailnet {
    while ($true) {
        $size = [uint32]0
        $packet = [VeilTest.Wintun]::WintunReceivePacket($script:tailSession, [ref]$size)
        if ($packet -eq [IntPtr]::Zero) { return }
        $b = [byte[]]::new($size)
        [Runtime.InteropServices.Marshal]::Copy($packet, $b, 0, $size)
        [VeilTest.Wintun]::WintunReleaseReceivePacket($script:tailSession, $packet)
        $at = ($b[0] -band 15) * 4
        if (($b[0] -shr 4) -eq 4 -and $size -ge $at + 4) {
            "$($b[9]) $($b[16]).$($b[17]).$($b[18]).$($b[19]) $([int]$b[$at + 2] * 256 + $b[$at + 3])"
        }
    }
}

# Whether a datagram that a program sends from the Tailscale address comes out of the adapter. Windows does not
# tell a program that its datagram was blocked, so only the adapter knows.
function Test-Tailnet([string]$to, [int]$port) {
    [void]@(Read-Tailnet)
    $udp = $null
    try {
        $udp = [Net.Sockets.UdpClient]::new([Net.IPEndPoint]::new([Net.IPAddress]::Parse($tailnet), 0))
        [void]$udp.Send([byte[]](1, 2, 3), 3, $to, $port)
    } catch { } finally { if ($udp) { $udp.Close() } }
    for ($i = 0; $i -lt 10; $i++) {
        Start-Sleep -Milliseconds 100
        if (@(Read-Tailnet) -contains "17 $to $port") { return $true }
    }
    $false
}

# Whether Windows refuses a TCP connection at once, as the filters do. Without them it waits for an answer.
function Test-Refused([string]$to, [int]$port, [string]$from) {
    $client = [Net.Sockets.TcpClient]::new([Net.IPEndPoint]::new([Net.IPAddress]::Parse($from), 0))
    try { [void]$client.ConnectAsync($to, $port).Wait(1500); $false }
    catch { $_.Exception.GetBaseException().ErrorCode -eq 10013 }
    finally { $client.Close() }
}

# -BuildMachine: curl under the name and path of Tailscale's service, run by the system account ($user: by
# this user instead), leaving through the physical adapter as the real one does.
$tailFolder = Join-Path $env:ProgramFiles 'Tailscale'
$tailProgram = Join-Path $tailFolder 'tailscaled.exe'
function Test-Tailscaled([switch]$user) {
    $arguments = "--interface $address -s -k -m 6 -o NUL https://$site/"
    if ($user) {
        $p = Start-Process -FilePath $tailProgram -ArgumentList $arguments -Wait -PassThru -WindowStyle Hidden
        return ($p.ExitCode -eq 0)
    }
    $name = 'VeilTestTailscaled'
    $task = @{
        TaskName = $name
        Action = New-ScheduledTaskAction -Execute $tailProgram -Argument $arguments
        Principal = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
        Settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    }
    Register-ScheduledTask @task -Force | Out-Null
    try {
        Start-ScheduledTask -TaskName $name
        for ($i = 0; $i -lt 60; $i++) {
            Start-Sleep -Milliseconds 300
            $result = (Get-ScheduledTaskInfo -TaskName $name).LastTaskResult
            # Running, not run yet, queued.
            if ($result -notin 267009, 267011, 267045) { return ($result -eq 0) }
        }
        return $false
    } finally { Unregister-ScheduledTask -TaskName $name -Confirm:$false }
}

# ---- the run --------------------------------------------------------------------------------------------------

$geo = Join-Path $env:USERPROFILE ('veil-ks-test-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $geo | Out-Null
# An elevated process makes folders that belong to the administrators; the helper wants the user's own.
& icacls.exe $geo /setowner "*$sid" | Out-Null

Log ('Veil kill switch check, ' + (Get-Date -Format s) + ', Windows ' + [Environment]::OSVersion.Version)
Log ('physical adapter: ' + $physical.InterfaceAlias)
$hadService = [bool](Get-Service -Name $serviceName -ErrorAction SilentlyContinue)
$app = $null
$tailnetUp = $tailscaled = $false
$failsafe = Start-Process -FilePath (Get-Process -Id $PID).Path -PassThru -WindowStyle Hidden -ArgumentList '-NoProfile', '-Command',
    ('"Start-Sleep 480; & ''' + $helper + ''' --rescue"')
try {
    Log 'Before'
    Check 'the internet answers' ((Test-Tcp $site 443) -and (Test-Tcp $site 443 $address))
    Check 'a public DNS server answers' (Test-Dns $site $address)
    $githubAddress = try {
        [Net.Dns]::GetHostAddresses('github.com') | Where-Object { $_.AddressFamily -eq 'InterNetwork' } |
            Select-Object -First 1 | ForEach-Object { $_.ToString() }
    } catch { $null }
    $gatewayAnswers = Test-Gateway
    if (-not $gatewayAnswers) { Log '  (the router does not answer pings: the local network is not checked)' }

    Log 'Helper service'
    # The helper explains a failure on stderr: keep it for the report.
    $errFile = Join-Path $geo 'install-error.txt'
    $p = Start-Process -FilePath $helper -ArgumentList '--install', '--sid', $sid -Wait -PassThru -NoNewWindow -RedirectStandardError $errFile
    $why = if (Test-Path -LiteralPath $errFile) { (Get-Content -LiteralPath $errFile -Raw) } else { '' }
    Check 'the service is installed' ($p.ExitCode -eq 0) "exit code $($p.ExitCode) $why"
    if ($p.ExitCode -ne 0) { throw 'no helper service, nothing else can be checked' }
    Wait-For 'and answers' { (Get-Status).result -eq 'status' } 15

    Log 'Tailscale (played by a virtual adapter)'
    $tailnetUp = try { New-Tailnet } catch { Log "  $($_.Exception.Message)"; $false }
    if ($tailnetUp) {
        $kind = (Get-NetAdapter -Name 'VeilTestTailnet').InterfaceType
        Check 'its adapter is of the kind the rules name' ($kind -eq 53) "type $kind"
        Check 'a program can send to a Tailscale address' (Test-Tailnet $peer 5000)
        Check 'and to Tailscale''s DNS' (Test-Tailnet $magicDns 53)
        Check 'and to a site behind an exit node' (Test-Tailnet $behindExit 5000)
        Check 'and to a Tailscale address past the adapter' (-not (Test-Refused $peer 5000 $address))
    } elseif ($BuildMachine) { Check 'the adapter could be made' $false }
    else { Log '  (the adapter could not be made, or Tailscale is running: not checked)' }
    if ($BuildMachine -and -not (Test-Path -LiteralPath $tailFolder)) {
        $tailscaled = $true
        New-Item -ItemType Directory -Path $tailFolder | Out-Null
        Copy-Item -LiteralPath (Join-Path $env:SystemRoot 'System32\curl.exe') -Destination $tailProgram
        Check 'the played Tailscale service reaches the internet' (Test-Tailscaled)
    }

    Log 'No kill switch'
    $app = Start-Session $false
    Check 'nothing is blocked past the tunnel' (Test-Tcp $site 443 $address)
    Check 'but names are asked inside the tunnel only' (-not (Test-Dns $site $address))
    Check 'the tunnel carries a site with a "direct" rule' (Test-Tcp $direct 443)
    Check 'names get the tunnel''s own addresses' (Test-TunnelName)
    [void](Ask @{ cmd = 'stop' })
    Stop-Process -Id $app.Id -Force
    Check 'stop: the internet and DNS answer again' ((Test-Tcp $site 443) -and (Test-Dns $site $address))

    Log 'Session (standby)'
    $app = Start-Session $true
    $s = Get-Status
    Check 'the helper reports a session' ($s.block -eq 'session' -and $s.running -and $s.standby) ($s | ConvertTo-Json -Compress)
    Check 'Windows lists the filters' ((Get-FilterCount) -gt 20)
    Expect-Blocked 'session'
    # Only the helper may leave past the tunnel: this shows that Windows recognises it.
    Check 'session: a site with a "direct" rule opens through the tunnel' (Test-Tcp $direct 443)
    Check 'session: but not past it' (-not (Test-Tcp $direct 443 $address))
    Check 'session: names get the tunnel''s own addresses' (Test-TunnelName)

    if ($tailnetUp) {
        Check 'session: a program can send to a Tailscale address' (Test-Tailnet $peer 5000)
        Check 'session: and connect to it' (-not (Test-Refused $peer 5000 $tailnet))
        Check 'session: Tailscale''s DNS stays closed' (-not (Test-Tailnet $magicDns 53))
        Check 'session: a site behind an exit node stays closed' (-not (Test-Tailnet $behindExit 5000))
        Check 'session: a Tailscale address past its adapter stays closed' (Test-Refused $peer 5000 $address)
    }
    if ($tailscaled) {
        Check 'session: Tailscale''s service reaches the internet' (Test-Tailscaled)
        Check 'session: the same program run by someone else does not' (-not (Test-Tailscaled -user))
    }

    Log 'Held'
    Stop-Process -Id $app.Id -Force
    Wait-For 'the app dies: the tunnel ends, the block stays' { $s = Get-Status; $s.block -eq 'held' -and -not $s.running } 15
    Expect-Blocked 'held'
    if ($tailnetUp) { Check 'held: Tailscale addresses are closed' (-not (Test-Tailnet $peer 5000)) }
    if ($tailscaled) { Check 'held: and so is its service' (-not (Test-Tailscaled)) }
    $r = Ask @{ cmd = 'github_direct'; on = $true }
    Check 'held: the helper can ask for names' ($r.result -eq 'ok') ($r | ConvertTo-Json -Compress)
    $r = Ask @{ cmd = 'fetch_github'; url = $asset; name = 'latest.json' }
    Check 'held: and download from GitHub' ($r.result -eq 'fetched' -and (Test-Path -LiteralPath $r.path)) ($r | ConvertTo-Json -Compress)
    if ($githubAddress) { Check 'held: other programs cannot' (-not (Test-Tcp $githubAddress 443 $address)) }
    [void](Ask @{ cmd = 'github_direct'; on = $false })
    $before = (Get-CimInstance Win32_Service -Filter "Name='$serviceName'").ProcessId
    Stop-Process -Id $before -Force
    Check 'the helper is killed: the block stays' (-not (Test-Tcp $site 443 $address))
    Wait-For 'Windows starts it again, and it keeps the block' { (Get-Status).block -eq 'held' } 20

    Log 'Block after reboot (armed only: this script does not restart Windows)'
    $r = Ask @{ cmd = 'persist'; armed = $true; server = (Get-Server); bundle = $helper }
    Check 'arming answers' ($r.result -eq 'ok' -and (Get-Status).persist_armed) ($r | ConvertTo-Json -Compress)
    [void](Ask @{ cmd = 'stop' })
    Check 'off: the internet is back although the boot block is armed' ((Test-Tcp $site 443) -and (Test-Dns $site $address))
    if ($BuildMachine) { Test-Boot }
    Restart-Service -Name $serviceName -Force
    Wait-For 'a restarted service leaves the internet open' { (Get-Status).block -eq 'off' } 15
    Check 'and it is open' (Test-Tcp $site 443)
    $r = Ask @{ cmd = 'persist'; armed = $false }
    Check 'disarming answers' ($r.result -eq 'ok' -and -not (Get-Status).persist_armed) ($r | ConvertTo-Json -Compress)
    Check 'no filter is left' ((Get-FilterCount) -eq 0)

    Log 'Rescue'
    $app = Start-Session $true
    Expect-Blocked 'session again'
    $p = Start-Process -FilePath $helper -ArgumentList '--rescue' -Wait -PassThru -WindowStyle Hidden
    Check 'rescue ends well' ($p.ExitCode -eq 0) "exit code $($p.ExitCode)"
    Check 'the internet is back' ((Test-Tcp $site 443) -and (Test-Dns $site $address))
    Check 'no filter is left after the rescue' ((Get-FilterCount) -eq 0)
} catch {
    $script:failures++
    Log ('  FAIL ' + $_.Exception.Message + ' ' + $_.InvocationInfo.PositionMessage)
} finally {
    if ($app) { Stop-Process -Id $app.Id -Force -ErrorAction SilentlyContinue }
    try { Remove-Tailnet } catch { }
    if ($tailscaled) { Remove-Item -LiteralPath $tailFolder -Recurse -Force -ErrorAction SilentlyContinue }
    Start-Process -FilePath $helper -ArgumentList '--rescue' -Wait -WindowStyle Hidden
    if ($hadService -or $Keep) {
        Start-Service -Name $serviceName -ErrorAction SilentlyContinue
    } else {
        $p = Start-Process -FilePath $helper -ArgumentList '--uninstall' -Wait -PassThru -WindowStyle Hidden
        Check 'the service is removed again' ($p.ExitCode -eq 0 -and -not (Test-Path -LiteralPath $installed)) "exit code $($p.ExitCode)"
    }
    Stop-Process -Id $failsafe.Id -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $geo -Recurse -Force -ErrorAction SilentlyContinue
}

Log $(if ($script:failures -eq 0) { 'RESULT: all checks passed' } else { "RESULT: $($script:failures) check(s) failed" })
$report = Join-Path $(if ($env:VEIL_REPORT_DIR) { $env:VEIL_REPORT_DIR } else { [Environment]::GetFolderPath('Desktop') }) 'killswitch-report.txt'
try { $lines | Out-File -FilePath $report -Encoding utf8; Write-Host "Report: $report" } catch { Write-Host $_.Exception.Message }
exit $(if ($script:failures -eq 0) { 0 } else { 1 })
