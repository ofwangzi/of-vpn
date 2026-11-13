; ofVPN NSIS installer hooks (Tauri bundle.windows.nsis.installerHooks, installMode perMachine).
;
; The core service (ofVPNCore) runs as LocalSystem and starts ofvpn-service.exe, sing-box.exe and
; rules\*.srs from $INSTDIR, so $INSTDIR must not be writable by normal users (security review
; round 3, item 1). The installer only installs per machine (Program Files, elevated); these hooks
;   * stop the service before files are replaced (it holds sing-box.exe / the rule sets open with
;     write sharing denied),
;   * run `ofvpn-service.exe migrate` afterwards: it re-checks that $INSTDIR is under Program Files,
;     resets the directory ACL (owner Administrators; SYSTEM + Administrators full control, Users
;     read & execute; inheritance off), verifies it, and re-points an existing ofVPNCore service
;     here (e.g. one an older per-user install registered under %LOCALAPPDATA%), keeping its owner,
;     and restarts it,
;   * remove the service on a real uninstall (not on /UPDATE).
; NEEDS REAL-WINDOWS TESTING (makensis is not available on the build box).

!macro NSIS_HOOK_PREINSTALL
  ; Errors are fine here (service not installed / already stopped).
  nsExec::Exec '"$SYSDIR\sc.exe" stop ofVPNCore'
  Pop $0
  ${If} $0 == 0
    Sleep 2000
  ${EndIf}
!macroend

!macro NSIS_HOOK_POSTINSTALL
  nsExec::Exec '"$INSTDIR\ofvpn-service.exe" migrate'
  Pop $0
  ${If} $0 == 3
    MessageBox MB_ICONEXCLAMATION|MB_OK "ofVPN 必须安装在 Program Files 里，连接组件才能安全运行。请重新运行安装程序，使用默认安装位置。" /SD IDOK
  ${ElseIf} $0 != 0
    MessageBox MB_ICONEXCLAMATION|MB_OK "ofVPN 已安装，但没能设置好安装文件夹的权限（代码 $0），连接组件会拒绝启动。请重新运行安装程序。" /SD IDOK
  ${EndIf}
  ; An older per-user copy (installed before installs went to Program Files) is no longer used by
  ; the service, but its shortcut would still start the old app. Tell the user; never delete it
  ; ourselves (it may belong to another account's profile).
  ReadEnvStr $1 LOCALAPPDATA
  ${If} $1 != ""
  ${AndIf} ${FileExists} "$1\${PRODUCTNAME}\${MAINBINARYNAME}.exe"
  ${AndIf} "$1\${PRODUCTNAME}" != "$INSTDIR"
    MessageBox MB_ICONINFORMATION|MB_OK "发现旧版 ofVPN（装在 $1\${PRODUCTNAME}）。新版已装到 $INSTDIR，请在「设置 → 应用」里卸载旧版。" /SD IDOK
  ${EndIf}
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  ${If} $UpdateMode = 1
    ; Upgrade: keep the service registration (owner, recovery); just release the files.
    nsExec::Exec '"$SYSDIR\sc.exe" stop ofVPNCore'
    Pop $0
    ${If} $0 == 0
      Sleep 2000
    ${EndIf}
  ${Else}
    ; Stops the core (removes its firewall filters) and deletes the service.
    nsExec::Exec '"$INSTDIR\ofvpn-service.exe" uninstall'
    Pop $0
  ${EndIf}
!macroend

!macro NSIS_HOOK_POSTUNINSTALL
  ${If} $UpdateMode <> 1
    ; core-data (service work dir, SYSTEM/Administrators only) is not in the file list.
    RMDir /r "$INSTDIR\core-data"
    RMDir "$INSTDIR"
  ${EndIf}
!macroend
