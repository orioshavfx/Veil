Veil for Windows — test build (app + system proxy + TUN)

What works: the Veil app (window + tray icon), subscriptions, all protocols
(VLESS/REALITY/Vision, VMess, Trojan, Shadowsocks, Hysteria2), Proxy mode with
the Windows system proxy, TUN mode, site and app rules.

Files: Veil.exe (the app), veil-helper.exe (the helper service for TUN mode; Veil
installs it once, see step 5), veil-cli.exe (command-line tool: the test script uses it,
and Veil starts it in TUN mode to clean up if the app dies), wintun.dll (TUN driver,
needed for TUN mode), veil-rescue.ps1 (puts the network back
if something went wrong, see step 5). Keep them all together in one folder.

1. Unzip this folder anywhere (e.g. Documents\Veil).
2. Windows may block files downloaded from the internet. In PowerShell, in this folder:
       Get-ChildItem -Recurse | Unblock-File
   If SmartScreen warns: "More info" -> "Run anyway".

3. Automatic check (about a minute):
       powershell -ExecutionPolicy Bypass -File .\windows-test.ps1 -Subscription "https://your-subscription-url"

4. Check the app by hand:
   - Start Veil.exe. A window opens and a shield icon appears in the tray
     (it may be hidden under the ^ arrow next to the clock).
   - The servers from step 3 are already there (the app and the test share settings).
     Pick a server and press the power button.
   - Open https://api.ipify.org in Edge/Chrome: it should show the server's IP, not yours.
   - Settings -> Windows Settings -> Network & internet -> Proxy: "Use a proxy server" is on, 127.0.0.1.
   - Close the window with X: Veil keeps running in the tray. Left click on the
     tray icon opens the window, right click shows the menu.
   - Tray menu -> Quit Veil. The proxy setting in Windows Settings turns off again,
     and sites open normally without Veil.
   - Switch Windows between light and dark mode: the tray icon should stay visible.

5. TUN mode (all traffic, including apps that ignore the proxy):
   - wintun.dll and veil-helper.exe must be next to Veil.exe, otherwise Veil says
     "wintun.dll not found next to Veil.exe" or "veil-helper not found next to Veil.exe".
   - Settings -> Mode -> TUN, then press the power button. The first time, Windows
     shows one UAC prompt: Veil installs the helper service (it copies veil-helper.exe
     to C:\Program Files\Veil\Helper and keeps its state in C:\ProgramData\Veil\helper),
     and then connects by itself. The app itself does not restart as administrator.
     Later connections do not ask again.
   - If you decline the UAC prompt, nothing is installed and Veil shows
     "Administrator permission was declined, so it was not installed; TUN mode cannot
     start without it". Connect again and approve the prompt.
   - Check https://api.ipify.org: it should show the server's IP. The system
     proxy stays off in TUN mode.
   - To undo everything: press the power button again or Quit Veil from the tray.
     Next time you start Veil normally (no administrator) in Proxy mode.
   - If the network does not work afterwards (sites do not open, even with Veil
     closed), run the rescue script in this folder:
         powershell -ExecutionPolicy Bypass -File .\veil-rescue.ps1
     It asks for administrator rights, removes only what Veil created (its DNS rule,
     its routes on the TUN adapter) and can be run any number of times. It writes
     veil-rescue.txt: please send that file too.
     The same from an administrator prompt: veil-cli.exe tun-cleanup

Settings and profiles are kept in %APPDATA%\veil\veil\data (paste that path into
the Explorer address bar). Optional geoip.dat / geosite.dat for geosite:/geoip:
rules go there too; Veil does not ship or download them.

6. Send back: veil-report.txt, %LOCALAPPDATA%\Veil\veil.log (paste that path
   into the Explorer address bar), veil-rescue.txt if you ran the rescue script,
   and a note on anything that looked wrong.
