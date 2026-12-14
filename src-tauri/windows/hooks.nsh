; ofVPN NSIS installer hooks (Tauri bundle.windows.nsis.installerHooks, installMode perMachine).
;
; The core service (ofVPNCore) runs as LocalSystem and starts ofvpn-service.exe, sing-box.exe and
; rules\*.srs from $INSTDIR, so $INSTDIR must not be writable by normal users. The installer only
; installs per machine (Program Files, elevated); these hooks
;   * before files are replaced / removed (install, upgrade, uninstall): refuse to go on while
;     ofVPN is connected or its kill switch is armed — an orderly service stop removes the
;     kill-switch filters, so the user disconnects first (or cancels); then stop ofVPNCore and
;     POLL until the service is STOPPED, its process has exited and the core files can be opened
;     for writing again (the service holds sing-box.exe / the rule sets open with write sharing
;     denied while a core runs), with a timeout and a retry / cancel prompt,
;   * run `ofvpn-service.exe migrate` afterwards: it re-checks that $INSTDIR is under Program Files,
;     resets + verifies the ACL of the whole install dir (core-data: SYSTEM + Administrators only),
;     re-points an existing ofVPNCore service here (e.g. one an older per-user install registered
;     under %LOCALAPPDATA%), keeping its owner, restarts it, and deletes the old per-user copies of
;     ofvpn-service.exe (their unchecked "repair" could point the service back there),
;   * tell the user (never when silent) to uninstall an older per-user copy of the app of the
;     current account themselves — nothing in a user-writable folder is ever run from here,
;   * register the clash:// and ofvpn:// deep links (a provider's 一键订阅 link), and remove them
;     again on uninstall — but only when they still point at this install;
;   * remove the service on a real uninstall (not on /UPDATE).

; Previous install location (set by the ofVPN installer template, see installer.nsi "ofVPN
; PATCH"): differs from $INSTDIR when an install outside Program Files is being migrated.
Var OfvpnOldDir

; ---------------------------------------------------------------------------------------------
; Helpers, defined once for the installer and once ("un.") for the uninstaller.
!macro OFVPN_DEFINE_HELPERS un

; Push haystack, push needle → pops "1" if needle occurs in haystack (case-insensitive), else "0".
Function ${un}OfvpnContains
  Exch $R1
  Exch
  Exch $R0
  Push $R2
  Push $R3
  Push $R4
  StrLen $R2 $R1
  StrCpy $R3 0
  ${Do}
    StrCpy $R4 $R0 $R2 $R3
    ${If} $R4 == ""
      StrCpy $R0 0
      ${Break}
    ${EndIf}
    ${If} $R4 == $R1
      StrCpy $R0 1
      ${Break}
    ${EndIf}
    IntOp $R3 $R3 + 1
  ${Loop}
  Pop $R4
  Pop $R3
  Pop $R2
  Exch $R0
  Exch
  Pop $R1
FunctionEnd

; Push path → pops "1" if the file exists and cannot be opened for writing (still in use: a
; running image, or the service's pinned handle), else "0". Never creates a file.
Function ${un}OfvpnFileBusy
  Exch $R0
  Push $R1
  StrCpy $R1 0
  ${If} ${FileExists} $R0
    ClearErrors
    FileOpen $R1 $R0 a
    ${If} ${Errors}
      StrCpy $R1 1
    ${Else}
      FileClose $R1
      StrCpy $R1 0
    ${EndIf}
  ${EndIf}
  StrCpy $R0 $R1
  Pop $R1
  Exch $R0
FunctionEnd

; Pops "1" if any file the service / core keeps open is still in use.
Function ${un}OfvpnCoreFilesBusy
  Push $R0
  Push $R1
  StrCpy $R1 0
  Push "$INSTDIR\ofvpn-service.exe"
  Call ${un}OfvpnFileBusy
  Pop $R0
  IntOp $R1 $R1 | $R0
  Push "$INSTDIR\sing-box.exe"
  Call ${un}OfvpnFileBusy
  Pop $R0
  IntOp $R1 $R1 | $R0
  Push "$INSTDIR\rules\geosite-cn.srs"
  Call ${un}OfvpnFileBusy
  Pop $R0
  IntOp $R1 $R1 | $R0
  Push "$INSTDIR\rules\geoip-cn.srs"
  Call ${un}OfvpnFileBusy
  Pop $R0
  IntOp $R1 $R1 | $R0
  StrCpy $R0 $R1
  Pop $R1
  Exch $R0
FunctionEnd

; Pops "1" while the ofVPNCore service exists and is not STOPPED, or its process is still alive.
Function ${un}OfvpnServiceAlive
  Push $R0
  Push $R1
  Push $R2
  StrCpy $R2 0
  nsExec::ExecToStack '"$SYSDIR\sc.exe" query ofVPNCore'
  Pop $R0
  Pop $R1
  ${If} $R0 = 0
    Push $R1
    Push "STOPPED"
    Call ${un}OfvpnContains
    Pop $R0
    ${If} $R0 = 0
      StrCpy $R2 1
    ${EndIf}
  ${EndIf}
  ${If} $R2 = 0
    nsExec::ExecToStack '"$SYSDIR\tasklist.exe" /NH /FI "IMAGENAME eq ofvpn-service.exe"'
    Pop $R0
    Pop $R1
    Push $R1
    Push "ofvpn-service.exe"
    Call ${un}OfvpnContains
    Pop $R2
  ${EndIf}
  StrCpy $R0 $R2
  Pop $R2
  Pop $R1
  Exch $R0
FunctionEnd

; Push "upgrade" or "uninstall" → pops "ok" once the service is stopped and every core file is
; released, or "cancel" (connected and the user did not disconnect, or the stop timed out).
Function ${un}OfvpnReleaseCore
  Exch $R9
  Push $R0
  Push $R1
  Push $R2

  ; 1. Connected (core running from $INSTDIR) or kill switch armed (crash marker)? Stopping the
  ;    service normally would remove the kill-switch filters → ask the user to disconnect first.
  connected_check:
  StrCpy $R0 0
  ${If} ${FileExists} "$INSTDIR\core-data\protect.json"
    StrCpy $R0 1
  ${Else}
    Push "$INSTDIR\sing-box.exe"
    Call ${un}OfvpnFileBusy
    Pop $R0
  ${EndIf}
  ${If} $R0 = 1
    ${If} ${Silent}
      ${If} $R9 == "uninstall"
        ; unattended uninstall: removing everything, the kill switch included, is what was
        ; asked for (by design, see DESIGN.md "Installer and the running core")
        Goto stop_service
      ${EndIf}
      StrCpy $R9 cancel
      Goto done
    ${EndIf}
    ${If} $R9 == "uninstall"
      MessageBox MB_ICONEXCLAMATION|MB_ABORTRETRYIGNORE "$(OfvpnConnectedUninstall)" IDRETRY connected_check IDIGNORE stop_service
    ${Else}
      MessageBox MB_ICONEXCLAMATION|MB_RETRYCANCEL "$(OfvpnConnectedUpgrade)" IDRETRY connected_check
    ${EndIf}
    StrCpy $R9 cancel
    Goto done
  ${EndIf}

  ; 2. Stop the service and poll (0.5 s steps, 30 s) until it is STOPPED, its process has exited
  ;    and the files are released.
  stop_service:
  Call ${un}OfvpnServiceAlive
  Pop $R0
  ${If} $R0 = 1
    nsExec::Exec '"$SYSDIR\sc.exe" stop ofVPNCore'
    Pop $R0
  ${EndIf}
  StrCpy $R2 0
  ${Do}
    Call ${un}OfvpnServiceAlive
    Pop $R0
    ${If} $R0 = 0
      Call ${un}OfvpnCoreFilesBusy
      Pop $R0
      ${If} $R0 = 0
        StrCpy $R9 ok
        Goto done
      ${EndIf}
    ${EndIf}
    ${If} $R2 >= 60
      ${Break}
    ${EndIf}
    Sleep 500
    IntOp $R2 $R2 + 1
  ${Loop}
  MessageBox MB_ICONEXCLAMATION|MB_RETRYCANCEL "$(OfvpnServiceBusy)" /SD IDCANCEL IDRETRY stop_service
  StrCpy $R9 cancel

  done:
  Pop $R2
  Pop $R1
  Pop $R0
  Exch $R9
FunctionEnd

!macroend

!insertmacro OFVPN_DEFINE_HELPERS ""
!insertmacro OFVPN_DEFINE_HELPERS "un."

; ---------------------------------------------------------------------------------------------

!macro NSIS_HOOK_PREINSTALL
  Push "upgrade"
  Call OfvpnReleaseCore
  Pop $0
  ${If} $0 != "ok"
    Abort "$(OfvpnBusyAbort)"
  ${EndIf}
!macroend

; Registers one URL scheme → this exe. HKLM (not HKCU): the installer is elevated and per machine.
; A per-user entry (Clash Verge, Clash for Windows) wins over HKLM, so installing ofVPN never takes
; the scheme away from a user who already has one of those.
!macro OfvpnRegisterScheme scheme
  WriteRegStr HKLM "Software\Classes\${scheme}" "" "URL:${scheme} link"
  WriteRegStr HKLM "Software\Classes\${scheme}" "URL Protocol" ""
  WriteRegStr HKLM "Software\Classes\${scheme}\DefaultIcon" "" "$INSTDIR\${MAINBINARYNAME}.exe,0"
  WriteRegStr HKLM "Software\Classes\${scheme}\shell\open\command" "" '"$INSTDIR\${MAINBINARYNAME}.exe" "%1"'
!macroend

!macro NSIS_HOOK_POSTINSTALL
  ; An nsExec launch failure, timeout, or non-zero child status must not
  ; reach the success page, /R relaunch or shortcut/protocol registration.
  ; Keep copied files and the uninstaller available for recovery.
  nsExec::Exec '"$INSTDIR\ofvpn-service.exe" migrate'
  Pop $0
  ${If} $0 != "0"
    ${If} $0 == "3"
      StrCpy $1 "$(OfvpnUnsafeDirectory)"
    ${ElseIf} $0 == "4"
      StrCpy $1 "$(OfvpnPermissions)"
    ${Else}
      StrCpy $1 "$(OfvpnServiceSetupFailed)"
    ${EndIf}
    DetailPrint "$1"
    SetErrorLevel 2
    ${If} ${Silent}
    ${OrIf} $PassiveMode = 1
    ${OrIf} $UpdateMode = 1
      Quit
    ${EndIf}
    MessageBox MB_ICONSTOP|MB_OK "$1" /SD IDOK
    Abort "$(OfvpnInstallIncomplete)"
  ${EndIf}

  !insertmacro OfvpnRegisterScheme "clash"
  !insertmacro OfvpnRegisterScheme "ofvpn"
  ; Migrated from an install outside Program Files (e.g. an older build installed elsewhere):
  ; nothing was run from there and nothing is deleted there (it may be user-writable — deleting
  ; in it as administrator is as risky as running from it); it is no longer used: the shortcuts
  ; and the uninstall entry now point here. The user removes the old folder.
  ${IfNot} ${Silent}
  ${AndIf} $OfvpnOldDir != ""
  ${AndIf} $OfvpnOldDir != "$INSTDIR"
    MessageBox MB_ICONINFORMATION|MB_OK "$(OfvpnMigrated)"
  ${EndIf}
  ; An older per-user copy of this account (installed before installs went to Program Files):
  ; migrate has already removed its ofvpn-service.exe (its unchecked "repair" is gone). Its
  ; folder is user-writable, so NOTHING in it is ever run from this elevated installer (that
  ; would run user-controlled code as administrator): the user is only told to uninstall it
  ; themselves, from 「设置 → 应用」 (that runs it with their own rights). Skipped when silent.
  ${IfNot} ${Silent}
    ReadEnvStr $1 LOCALAPPDATA
    ${If} $1 != ""
    ${AndIf} ${FileExists} "$1\${PRODUCTNAME}\${MAINBINARYNAME}.exe"
    ${AndIf} "$1\${PRODUCTNAME}" != "$INSTDIR"
      MessageBox MB_ICONINFORMATION|MB_OK "$(OfvpnOldVersion)"
    ${EndIf}
  ${EndIf}
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  ${If} $UpdateMode = 1
    ; Upgrade: keep the service registration (owner, recovery); just release the files.
    Push "upgrade"
  ${Else}
    Push "uninstall"
  ${EndIf}
  Call un.OfvpnReleaseCore
  Pop $0
  ${If} $0 != "ok"
    Abort "$(OfvpnBusyAbort)"
  ${EndIf}
  ${If} $UpdateMode <> 1
    ; Clean up per-user WinINet proxy leftover and HKCU Run autostart before uninstalling files.
    nsExec::Exec '"$INSTDIR\ofVPN.exe" --cleanup-user-state'
    Pop $0
    DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "ofVPN"
    ; Deletes the (already stopped) service; also removes its firewall filters if any remain.
    nsExec::Exec '"$INSTDIR\ofvpn-service.exe" uninstall'
    Pop $0
    ${If} $0 != 0
      MessageBox MB_ICONEXCLAMATION|MB_OK "$(OfvpnCleanupFailed)" /SD IDOK
      Abort "$(OfvpnCleanupAbort)"
    ${EndIf}
  ${EndIf}
!macroend

!macro NSIS_HOOK_POSTUNINSTALL
  ${If} $UpdateMode <> 1
    ; Only remove a scheme that still points here: if the user installed another Clash client
    ; since, that one owns the scheme now and must keep it.
    ReadRegStr $0 HKLM "Software\Classes\clash\shell\open\command" ""
    Push $0
    Push "$INSTDIR"
    Call un.OfvpnContains
    Pop $1
    ${If} $1 = 1
      DeleteRegKey HKLM "Software\Classes\clash"
    ${EndIf}
    ReadRegStr $0 HKLM "Software\Classes\ofvpn\shell\open\command" ""
    Push $0
    Push "$INSTDIR"
    Call un.OfvpnContains
    Pop $1
    ${If} $1 = 1
      DeleteRegKey HKLM "Software\Classes\ofvpn"
    ${EndIf}
    ; core-data (service work dir, SYSTEM/Administrators only) is not in the file list.
    RMDir /r "$INSTDIR\core-data"
    RMDir "$INSTDIR"
  ${EndIf}
!macroend
