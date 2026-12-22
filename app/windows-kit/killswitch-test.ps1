# Veil kill switch check on a real Windows: drives the helper service directly and tries to get past the block.
#
#     powershell -ExecutionPolicy Bypass -File .\killswitch-test.ps1
#
# Run it as administrator from the folder of an installed Veil (C:\Program Files\Veil), with Veil closed. It takes
# about two minutes and CUTS THE INTERNET several times on the way. No VPN server is used: the tunnel stays on
# standby, so this checks the block, not the traffic inside the tunnel. Whatever happens, a second process
# removes the block after five minutes, and so does veil-rescue.ps1.
#
# At the end nothing is blocked, "block after reboot" is off, and the helper service is as it was before (a
# service this script installed is removed; -Keep keeps it). The result is also in killswitch-report.txt.
param([switch]$Keep)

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

# Veil's filters as Windows lists them.
function Get-FilterCount {
    $file = Join-Path $geo 'filters.xml'
    & netsh.exe wfp show filters "file=$file" verbose=on | Out-Null
    $n = ([regex]::Matches((Get-Content -LiteralPath $file -Raw), '<name>veil:[a-z-]+</name>')).Count
    Remove-Item -LiteralPath $file -Force
    $n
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
$failsafe = Start-Process -FilePath (Get-Process -Id $PID).Path -PassThru -WindowStyle Hidden -ArgumentList '-NoProfile', '-Command',
    ('"Start-Sleep 300; & ''' + $helper + ''' --rescue"')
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

    Log 'Held'
    Stop-Process -Id $app.Id -Force
    Wait-For 'the app dies: the tunnel ends, the block stays' { $s = Get-Status; $s.block -eq 'held' -and -not $s.running } 15
    Expect-Blocked 'held'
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
    $armed = Get-FilterCount
    [void](Ask @{ cmd = 'stop' })
    Check 'off: the internet is back although the boot block is armed' ((Test-Tcp $site 443) -and (Test-Dns $site $address))
    Check 'off: the boot filters are still there' ((Get-FilterCount) -gt 20) "$armed before"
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
