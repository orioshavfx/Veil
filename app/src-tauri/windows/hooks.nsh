; What Veil's Windows installer does besides copying files. Nothing is downloaded: when the WebView2
; runtime is missing (Windows 11 and an up to date Windows 10 have it), the installer only says so.

!define VEIL_WEBVIEW2 "Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"

!macro NSIS_HOOK_POSTINSTALL
  ; A helper service from an earlier version gets the new files now, while the installer has administrator
  ; rights. Without one nothing happens: the first TUN connection installs it. A kill switch block stays
  ; in place while the service restarts.
  nsExec::ExecToLog '"$INSTDIR\veil-helper.exe" --upgrade'
  Pop $0
  ${If} $0 != 0
    DetailPrint "The helper service was not updated ($0). Veil updates it at the next TUN connection."
  ${EndIf}

  ReadRegStr $0 HKLM "SOFTWARE\WOW6432Node\${VEIL_WEBVIEW2}" "pv"
  ${If} $0 == ""
    ReadRegStr $0 HKLM "SOFTWARE\${VEIL_WEBVIEW2}" "pv"
  ${EndIf}
  ${If} $0 == ""
    ReadRegStr $0 HKCU "Software\${VEIL_WEBVIEW2}" "pv"
  ${EndIf}
  ${If} $0 == ""
  ${OrIf} $0 == "0.0.0.0"
    DetailPrint "The Microsoft Edge WebView2 runtime is missing: Veil's window needs it."
    MessageBox MB_OK|MB_ICONEXCLAMATION "Veil needs the Microsoft Edge WebView2 runtime, which is not on this computer. Install it from Microsoft (developer.microsoft.com/microsoft-edge/webview2), then start Veil." /SD IDOK
  ${EndIf}
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  ; An update keeps the helper and its kill switch block.
  ${If} $UpdateMode <> 1
    ; Lifts the kill switch, then removes the service and its files. If the block cannot be lifted, Veil stays
    ; installed: it is what can still open the network.
    nsExec::ExecToLog '"$INSTDIR\veil-helper.exe" --uninstall'
    Pop $0
    ${If} $0 != 0
      MessageBox MB_OK|MB_ICONSTOP "Veil's helper service could not be removed ($0), so Veil stays installed. Restart Windows and try again. If the internet is blocked, run veil-rescue.ps1 or veil-helper.exe --rescue as administrator." /SD IDOK
      SetErrorLevel 1
      Quit
    ${EndIf}
  ${EndIf}
!macroend
