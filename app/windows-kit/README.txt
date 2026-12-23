Veil for Windows

Two packages:

  Veil-windows-x64-setup.exe   the installer. Veil goes to C:\Program Files\Veil and updates itself from
                               Settings -> Updates. Needed for TUN mode and the kill switch. It downloads
                               nothing; if the WebView2 runtime is missing (Windows 11 and an up to date
                               Windows 10 have it), it says where to get it.
  Veil-windows-x64.zip         this folder: the portable copy, for Proxy mode. It does not update itself, and
                               TUN mode is refused from a folder that ordinary programs can write to: the
                               helper service runs with administrator rights, so its files must be safe.

Windows may warn about files from the internet ("Windows protected your PC"): the packages are not signed
with a Windows certificate. Compare the file with SHA256SUMS-windows of the release first:
       Get-FileHash .\Veil-windows-x64-setup.exe
Then "More info" -> "Run anyway".

Files in the portable folder: Veil.exe (the app), veil-helper.exe and wintun.dll (the helper service and the
TUN driver), veil-cli.exe (command-line tool, used by windows-test.ps1), veil-rescue.ps1 (opens the network if
something went wrong), windows-test.ps1 and killswitch-test.ps1 (checks). Keep them together.

1. Proxy mode
   - Start Veil. A window opens and a shield icon appears in the tray (maybe under the ^ arrow).
   - Add a server or a subscription, pick a server and press the power button.
   - https://api.ipify.org in a browser shows the server's IP. Windows Settings -> Network & internet -> Proxy
     shows "Use a proxy server", 127.0.0.1.
   - X closes the window only; Veil stays in the tray. Tray menu -> Quit Veil turns the proxy off again.
   - Automatic check of every protocol (portable folder, about a minute):
         powershell -ExecutionPolicy Bypass -File .\windows-test.ps1 -Subscription "https://your-subscription-url"

2. TUN mode (all traffic, also of apps that ignore the proxy; needs the installer)
   - Settings -> Mode -> TUN, then the power button. The first time Windows asks once for administrator
     permission: Veil installs its helper service (C:\Program Files\Veil\Helper, state in
     C:\ProgramData\Veil\helper). The app itself never runs as administrator. After an update of Veil the
     installer updates the service too.
   - Names are asked through the tunnel only, never at your router's or provider's DNS server.

3. Kill switch (TUN mode; off by default): Settings -> "Block sites that use VPN while it is off"
   - All traffic outside the VPN is blocked, from the start of Veil until you quit it. The local network,
     printers and DHCP keep working.
   - "Keep the block when Veil quits": the block stays after Quit, until Veil starts and connects.
   - "Block after reboot": Windows itself holds the block from its start, before any program runs, until Veil
     starts at login and connects. With "fast startup" (the default) Shut down does not restart Windows
     completely; Veil keeps the block in place then.
   - Tailscale works while Veil is connected: other machines answer by address (100.x.y.z), not by name.
     An exit node of Tailscale stays blocked.
   - Not covered: virtual machines and WSL2 that are bridged to the network adapter, and programs with
     administrator rights that change the filters themselves.

4. If the internet does not work, even with Veil closed
       powershell -ExecutionPolicy Bypass -File "C:\Program Files\Veil\veil-rescue.ps1"
   It asks for administrator permission, removes only what Veil created (the kill switch, its routes and DNS
   settings), and can be run any number of times. The same from an administrator prompt:
       "C:\Program Files\Veil\veil-helper.exe" --rescue
   Then turn the kill switch off in Veil's settings, or it blocks again when Veil starts.

5. Check the kill switch (administrator PowerShell, Veil closed; cuts the internet for about three minutes)
       powershell -ExecutionPolicy Bypass -File "C:\Program Files\Veil\killswitch-test.ps1"
   It writes killswitch-report.txt to the desktop.

Removing Veil in Windows Settings lifts the kill switch and removes the helper service.

Settings and profiles: %APPDATA%\veil\veil\data. Optional geoip.dat / geosite.dat for geosite:/geoip: rules
go there too; Veil does not ship or download them. Log: %LOCALAPPDATA%\Veil\veil.log; the helper's log
(administrators only): C:\ProgramData\Veil\helper\helper.log. Remove server addresses and passwords before
you send a log to anyone.
