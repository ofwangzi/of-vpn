; ofVPN copy of the Tauri NSIS installer template (tauri-bundler, tauri-cli v2.12.4,
; crates/tauri-bundler/src/bundle/windows/nsis/installer.nsi; Tauri is MIT / Apache-2.0).
; Used via tauri.conf.json > bundle > windows > nsis > template. Every change against upstream is
; marked "ofVPN PATCH" (search for it) — re-apply them when Tauri is upgraded:
;   1. no install-directory page: ofVPN always installs to $PROGRAMFILES64\ofVPN (the LocalSystem
;      core service runs from there; any other place could be user-writable);
;   2. /D=<dir> on the command line is refused (exit code 2), the previous install location is
;      NOT restored (it is only remembered in $OfvpnOldDir);
;   3. a previous install that is not at that Program Files path is migrated, not uninstalled:
;      nothing from the old folder (uninstaller, exe, DLL) is ever run by this elevated
;      installer; the new copy takes over the shortcuts and registry entries and the user is told
;      to delete the old folder (see hooks.nsh).
Unicode true
ManifestDPIAware true
; Add in `dpiAwareness` `PerMonitorV2` to manifest for Windows 10 1607+ (note this should not affect lower versions since they should be able to ignore this and pick up `dpiAware` `true` set by `ManifestDPIAware true`)
; Currently undocumented on NSIS's website but is in the Docs folder of source tree, see
; https://github.com/kichik/nsis/blob/5fc0b87b819a9eec006df4967d08e522ddd651c9/Docs/src/attributes.but#L286-L300
; https://github.com/tauri-apps/tauri/pull/10106
ManifestDPIAwareness PerMonitorV2

!if "{{compression}}" == "none"
  SetCompress off
!else
  ; Set the compression algorithm. We default to LZMA.
  SetCompressor /SOLID "{{compression}}"
!endif

; Keep above !include to stay ahead of any plugin command
; see https://github.com/tauri-apps/tauri/pull/15422#discussion_r3289239624
{{#if signed_plugins_path}}
!addplugindir "{{signed_plugins_path}}"
{{/if}}

!include MUI2.nsh
!include FileFunc.nsh
!include x64.nsh
!include WordFunc.nsh
!include "utils.nsh"
!include "FileAssociation.nsh"
!include "Win\COM.nsh"
!include "Win\Propkey.nsh"
!include "Win\RestartManager.nsh"
!include "StrFunc.nsh"
${StrCase}
${StrLoc}

{{#if installer_hooks}}
!include "{{installer_hooks}}"
{{/if}}

!define WEBVIEW2APPGUID "{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"

!define MANUFACTURER "{{manufacturer}}"
!define PRODUCTNAME "{{product_name}}"
!define VERSION "{{version}}"
!define VERSIONWITHBUILD "{{version_with_build}}"
!define HOMEPAGE "{{homepage}}"
!define INSTALLMODE "{{install_mode}}"
!define LICENSE "{{license}}"
!define INSTALLERICON "{{installer_icon}}"
!define SIDEBARIMAGE "{{sidebar_image}}"
!define HEADERIMAGE "{{header_image}}"
!define UNINSTALLERICON "{{uninstaller_icon}}"
!define UNINSTALLERHEADERIMAGE "{{uninstaller_header_image}}"
!define MAINBINARYNAME "{{main_binary_name}}"
!define MAINBINARYSRCPATH "{{main_binary_path}}"
!define BUNDLEID "{{bundle_id}}"
!define COPYRIGHT "{{copyright}}"
!define OUTFILE "{{out_file}}"
!define ARCH "{{arch}}"
!define ADDITIONALPLUGINSPATH "{{additional_plugins_path}}"
!define ALLOWDOWNGRADES "{{allow_downgrades}}"
!define DISPLAYLANGUAGESELECTOR "{{display_language_selector}}"
!define INSTALLWEBVIEW2MODE "{{install_webview2_mode}}"
!define WEBVIEW2INSTALLERARGS "{{webview2_installer_args}}"
!define WEBVIEW2BOOTSTRAPPERPATH "{{webview2_bootstrapper_path}}"
!define WEBVIEW2INSTALLERPATH "{{webview2_installer_path}}"
!define MINIMUMWEBVIEW2VERSION "{{minimum_webview2_version}}"
!define UNINSTKEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\${PRODUCTNAME}"
!define MANUKEY "Software\${MANUFACTURER}"
!define MANUPRODUCTKEY "${MANUKEY}\${PRODUCTNAME}"
!define UNINSTALLERSIGNCOMMAND "{{uninstaller_sign_cmd}}"
!define ESTIMATEDSIZE "{{estimated_size}}"
!define STARTMENUFOLDER "{{start_menu_folder}}"

Var PassiveMode
Var UpdateMode
Var NoShortcutMode
Var OfvpnInstalledVersion
Var OfvpnInitialVersion
Var OldMainBinaryName

Name "${PRODUCTNAME}"
BrandingText "${COPYRIGHT}"
OutFile "${OUTFILE}"

; We don't actually use this value as default install path,
; it's just for nsis to append the product name folder in the directory selector
; https://nsis.sourceforge.io/Reference/InstallDir
!define PLACEHOLDER_INSTALL_DIR "placeholder\${PRODUCTNAME}"
InstallDir "${PLACEHOLDER_INSTALL_DIR}"

VIProductVersion "${VERSIONWITHBUILD}"
VIAddVersionKey "ProductName" "${PRODUCTNAME}"
VIAddVersionKey "FileDescription" "${PRODUCTNAME}"
VIAddVersionKey "LegalCopyright" "${COPYRIGHT}"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "ProductVersion" "${VERSION}"

# additional plugins
!addplugindir "${ADDITIONALPLUGINSPATH}"

; Uninstaller signing command
!if "${UNINSTALLERSIGNCOMMAND}" != ""
  !uninstfinalize '${UNINSTALLERSIGNCOMMAND}'
!endif

; Handle install mode, `perUser`, `perMachine` or `both`
!if "${INSTALLMODE}" == "perMachine"
  RequestExecutionLevel admin
!endif

!if "${INSTALLMODE}" == "currentUser"
  RequestExecutionLevel user
!endif

!if "${INSTALLMODE}" == "both"
  !define MULTIUSER_MUI
  !define MULTIUSER_INSTALLMODE_INSTDIR "${PRODUCTNAME}"
  !define MULTIUSER_INSTALLMODE_COMMANDLINE
  !if "${ARCH}" == "x64"
    !define MULTIUSER_USE_PROGRAMFILES64
  !else if "${ARCH}" == "arm64"
    !define MULTIUSER_USE_PROGRAMFILES64
  !endif
  !define MULTIUSER_INSTALLMODE_DEFAULT_REGISTRY_KEY "${UNINSTKEY}"
  !define MULTIUSER_INSTALLMODE_DEFAULT_REGISTRY_VALUENAME "CurrentUser"
  !define MULTIUSER_INSTALLMODEPAGE_SHOWUSERNAME
  !define MULTIUSER_INSTALLMODE_FUNCTION RestorePreviousInstallLocation
  !define MULTIUSER_EXECUTIONLEVEL Highest
  !include MultiUser.nsh
!endif

; Installer icon
!if "${INSTALLERICON}" != ""
  !define MUI_ICON "${INSTALLERICON}"
!endif

; Installer sidebar image
!if "${SIDEBARIMAGE}" != ""
  !define MUI_WELCOMEFINISHPAGE_BITMAP "${SIDEBARIMAGE}"
!endif

; Enable header images for installer and uninstaller pages when either image is configured.
!if "${HEADERIMAGE}" != ""
  !define MUI_HEADERIMAGE
!else if "${UNINSTALLERHEADERIMAGE}" != ""
  !define MUI_HEADERIMAGE
!endif

; Installer header image
!if "${HEADERIMAGE}" != ""
  !define MUI_HEADERIMAGE_BITMAP "${HEADERIMAGE}"
!endif

; Uninstaller header image
!if "${UNINSTALLERHEADERIMAGE}" != ""
  !define MUI_HEADERIMAGE_UNBITMAP "${UNINSTALLERHEADERIMAGE}"
!endif

; Uninstaller icon
!if "${UNINSTALLERICON}" != ""
  !define MUI_UNICON "${UNINSTALLERICON}"
!endif

; Define registry key to store installer language
!define MUI_LANGDLL_REGISTRY_ROOT "HKCU"
!define MUI_LANGDLL_REGISTRY_KEY "${MANUPRODUCTKEY}"
!define MUI_LANGDLL_REGISTRY_VALUENAME "Installer Language"

; NSIS applies a new $LANGUAGE to $(LangString) only after .onInit returns.
; Run interactive preflight in the first GUI callback, before any wizard page.
!define MUI_CUSTOMFUNCTION_GUIINIT OfvpnInteractivePreflight

; Installer pages, must be ordered as they appear
; 1. Welcome Page
!define MUI_PAGE_CUSTOMFUNCTION_PRE SkipIfPassive
!insertmacro MUI_PAGE_WELCOME

; 2. License Page (if defined)
!if "${LICENSE}" != ""
  !define MUI_PAGE_CUSTOMFUNCTION_PRE SkipIfPassive
  !insertmacro MUI_PAGE_LICENSE "${LICENSE}"
!endif

; 3. Install mode (if it is set to `both`)
!if "${INSTALLMODE}" == "both"
  !define MUI_PAGE_CUSTOMFUNCTION_PRE SkipIfPassive
  !insertmacro MULTIUSER_PAGE_INSTALLMODE
!endif

; ofVPN PATCH 3: the stock maintenance page defaults to executing the
; previous uninstaller during an upgrade. v0.5.1 interprets that as a real
; removal (service owner, autostart and core data). Use only in-place setup;
; removal stays an explicit operation in Windows Settings.
; 5. Choose install directory page
; ofVPN PATCH 1: no directory page — fixed $PROGRAMFILES64\${PRODUCTNAME} (set in .onInit).

; 6. Start menu shortcut page
Var AppStartMenuFolder
!if "${STARTMENUFOLDER}" != ""
  !define MUI_PAGE_CUSTOMFUNCTION_PRE SkipIfPassive
  !define MUI_STARTMENUPAGE_DEFAULTFOLDER "${STARTMENUFOLDER}"
!else
  !define MUI_PAGE_CUSTOMFUNCTION_PRE Skip
!endif
!insertmacro MUI_PAGE_STARTMENU Application $AppStartMenuFolder

; 7. Installation page
!insertmacro MUI_PAGE_INSTFILES

; 8. Finish page
;
; Don't auto jump to finish page after installation page,
; because the installation page has useful info that can be used debug any issues with the installer.
!define MUI_FINISHPAGE_NOAUTOCLOSE
; Use show readme button in the finish page as a button create a desktop shortcut
!define MUI_FINISHPAGE_SHOWREADME
!define MUI_FINISHPAGE_SHOWREADME_TEXT "$(createDesktop)"
!define MUI_FINISHPAGE_SHOWREADME_FUNCTION CreateOrUpdateDesktopShortcut
; Show run app after installation.
!define MUI_FINISHPAGE_RUN
!define MUI_FINISHPAGE_RUN_FUNCTION RunMainBinary
!define MUI_PAGE_CUSTOMFUNCTION_PRE SkipIfPassive
!insertmacro MUI_PAGE_FINISH

Function RunMainBinary
  nsis_tauri_utils::RunAsUser "$INSTDIR\${MAINBINARYNAME}.exe" ""
FunctionEnd

; Uninstaller Pages
; 1. Confirm uninstall page
Var DeleteAppDataCheckbox
Var DeleteAppDataCheckboxState
!define /ifndef WS_EX_LAYOUTRTL         0x00400000
!define MUI_PAGE_CUSTOMFUNCTION_SHOW un.ConfirmShow
Function un.ConfirmShow ; Add add a `Delete app data` check box
  ; $1 inner dialog HWND
  ; $2 window DPI
  ; $3 style
  ; $4 x
  ; $5 y
  ; $6 width
  ; $7 height
  FindWindow $1 "#32770" "" $HWNDPARENT ; Find inner dialog
  System::Call "user32::GetDpiForWindow(p r1) i .r2"
  ${If} $(^RTL) = 1
    StrCpy $3 "${__NSD_CheckBox_EXSTYLE} | ${WS_EX_LAYOUTRTL}"
    IntOp $4 50 * $2
  ${Else}
    StrCpy $3 "${__NSD_CheckBox_EXSTYLE}"
    IntOp $4 0 * $2
  ${EndIf}
  IntOp $5 100 * $2
  IntOp $6 400 * $2
  IntOp $7 25 * $2
  IntOp $4 $4 / 96
  IntOp $5 $5 / 96
  IntOp $6 $6 / 96
  IntOp $7 $7 / 96
  System::Call 'user32::CreateWindowEx(i r3, w "${__NSD_CheckBox_CLASS}", w "$(deleteAppData)", i ${__NSD_CheckBox_STYLE}, i r4, i r5, i r6, i r7, p r1, i0, i0, i0) i .s'
  Pop $DeleteAppDataCheckbox
  SendMessage $HWNDPARENT ${WM_GETFONT} 0 0 $1
  SendMessage $DeleteAppDataCheckbox ${WM_SETFONT} $1 1
FunctionEnd
!define MUI_PAGE_CUSTOMFUNCTION_LEAVE un.ConfirmLeave
Function un.ConfirmLeave
  SendMessage $DeleteAppDataCheckbox ${BM_GETCHECK} 0 0 $DeleteAppDataCheckboxState
FunctionEnd
!define MUI_PAGE_CUSTOMFUNCTION_PRE un.SkipIfPassive
!insertmacro MUI_UNPAGE_CONFIRM

; 2. Uninstalling Page
!insertmacro MUI_UNPAGE_INSTFILES

;Languages
{{#each languages}}
!if "{{this}}" == "SimpChinese"
  !define MUI_TEXT_WELCOME_INFO_TITLE "欢迎安装 ofVPN"
  !define MUI_TEXT_WELCOME_INFO_TEXT "安装位置：$\r$\n$INSTDIR$\r$\n$\r$\n如果 ofVPN 正在运行，请先断开连接并退出应用。$\r$\n$\r$\n点击“下一步”继续。"
!endif
!insertmacro MUI_LANGUAGE "{{this}}"
{{/each}}
!insertmacro MUI_RESERVEFILE_LANGDLL
{{#each language_files}}
  !include "{{this}}"
{{/each}}

LangString OfvpnWebviewConsent ${LANG_ENGLISH} "Microsoft Edge WebView2 Runtime is not installed. ofVPN needs this Microsoft component to display its interface.$\n$\nChoose OK to connect to Microsoft and install WebView2. If the online installer fails, Setup will try the larger standalone download (about 300 MB).$\n$\nChoose Cancel to quit without changing ofVPN."
LangString OfvpnWebviewConsent ${LANG_SIMPCHINESE} "此电脑缺少 Microsoft Edge WebView2。$\nofVPN 需要它来显示界面。$\n$\n点击“确定”，将联网从微软下载并安装 WebView2。如果在线安装失败，将自动尝试下载完整安装包（约 300 MB）。$\n$\n点击“取消”将退出安装，不会更改 ofVPN。"
LangString OfvpnWebviewOnline ${LANG_ENGLISH} "Downloading the online installer…"
LangString OfvpnWebviewOnline ${LANG_SIMPCHINESE} "正在从微软下载 WebView2 安装程序…"
LangString OfvpnWebviewFallback ${LANG_ENGLISH} "Downloading the standalone installer…"
LangString OfvpnWebviewFallback ${LANG_SIMPCHINESE} "正在下载 WebView2 完整安装包（约 300 MB）…"
LangString OfvpnWebviewVerify ${LANG_ENGLISH} "Verifying and installing WebView2…"
LangString OfvpnWebviewVerify ${LANG_SIMPCHINESE} "正在验证数字签名并安装 WebView2…"
LangString OfvpnWebviewFailed ${LANG_ENGLISH} "WebView2 setup failed. ofVPN has not been changed.$\n$\nOpen the Microsoft download page? Install the x64 Evergreen Standalone Installer, then run ofVPN Setup again."
LangString OfvpnWebviewFailed ${LANG_SIMPCHINESE} "未能安装 WebView2，ofVPN 尚未更改。$\n$\n是否打开微软下载页？请在“常青独立安装程序”下选择 x64。安装完成后，重新运行 ofVPN 安装程序。"
LangString OfvpnWebviewStop ${LANG_ENGLISH} "WebView2 is missing. Run ofVPN Setup interactively to install it."
LangString OfvpnWebviewStop ${LANG_SIMPCHINESE} "缺少 WebView2，无法继续安装。请手动运行 ofVPN 安装程序，按提示安装此组件。"
LangString OfvpnFixedDirectory ${LANG_ENGLISH} "ofVPN can only be installed in Program Files ($PROGRAMFILES64\${PRODUCTNAME}). A custom location set with /D= is not supported."
LangString OfvpnFixedDirectory ${LANG_SIMPCHINESE} "ofVPN 只能安装在 $PROGRAMFILES64\${PRODUCTNAME}。请去掉 /D= 参数后重新运行安装程序。"
LangString OfvpnNeedsX64 ${LANG_ENGLISH} "ofVPN requires 64-bit Windows."
LangString OfvpnNeedsX64 ${LANG_SIMPCHINESE} "此版本的 ofVPN 需要 64 位 Windows。"
LangString OfvpnConnectedUninstall ${LANG_ENGLISH} "ofVPN is connected or disconnect protection is active.$\n$\nUninstalling removes the connection service and disconnect protection. Traffic will then use your regular network without ofVPN protection.$\n$\nDisconnect in ofVPN and choose Retry. Ignore uninstalls now and removes protection. Abort cancels."
LangString OfvpnConnectedUninstall ${LANG_SIMPCHINESE} "ofVPN 仍处于连接状态，或已开启断网保护。卸载将断开连接并关闭断网保护，之后 ofVPN 将不再接管网络流量。$\n$\n建议先在 ofVPN 中断开连接，再点击“重试”。$\n点击“忽略”立即卸载，点击“中止”取消卸载。"
LangString OfvpnConnectedUpgrade ${LANG_ENGLISH} "ofVPN is connected or disconnect protection is active. Upgrading stops the connection service and temporarily removes protection. Traffic may go directly to your network.$\n$\nDisconnect in ofVPN, then choose Retry. Cancel keeps the current version. Reconnect when the upgrade finishes."
LangString OfvpnConnectedUpgrade ${LANG_SIMPCHINESE} "ofVPN 仍处于连接状态，或已开启断网保护。升级时断网保护会暂时关闭，网络流量可能不经过 ofVPN。$\n$\n请先在 ofVPN 中断开连接，再点击“重试”。升级完成后可重新连接。$\n点击“取消”退出升级。"
LangString OfvpnServiceBusy ${LANG_ENGLISH} "The connection service (ofVPNCore) did not stop within 30 seconds. Continuing could leave a mixed installation.$\n$\nGive it a moment, then choose Retry. If it still fails, restart Windows and rerun Setup. Cancel keeps the current version."
LangString OfvpnServiceBusy ${LANG_SIMPCHINESE} "已等待 30 秒，ofVPN 的连接服务仍在运行，或有文件正被占用。$\n$\n请稍后点击“重试”。如果问题仍然存在，请重启电脑后再试。点击“取消”退出。"
LangString OfvpnBusyAbort ${LANG_ENGLISH} "Cancelled: the ofVPN connection service is still running. No files were changed."
LangString OfvpnBusyAbort ${LANG_SIMPCHINESE} "操作已取消。请先断开 ofVPN 连接并退出应用，然后重试。"
LangString OfvpnUnsafeDirectory ${LANG_ENGLISH} "ofVPN files were copied, but the connection service rejected the installation location (code $0). Setup is incomplete. Run Setup again using the default Program Files folder."
LangString OfvpnUnsafeDirectory ${LANG_SIMPCHINESE} "安装未完成（错误代码：$0）。文件已复制，但连接服务无法使用当前安装位置。$\n$\n请使用默认安装位置重新安装 ofVPN。"
LangString OfvpnPermissions ${LANG_ENGLISH} "ofVPN files were copied, but the connection service could not secure the installation folder (code $0). Setup is incomplete. Check folder permissions and run Setup again."
LangString OfvpnPermissions ${LANG_SIMPCHINESE} "安装未完成（错误代码：$0）。文件已复制，但连接服务无法确认安装目录的权限是否安全。$\n$\n请保留此错误代码并联系管理员或向 ofVPN 反馈。请勿自行放宽文件夹权限。"
LangString OfvpnServiceSetupFailed ${LANG_ENGLISH} "ofVPN files were copied, but connection service setup failed (code $0). Setup is incomplete. Restart Windows and run Setup again. If the problem persists, include the code when reporting it."
LangString OfvpnServiceSetupFailed ${LANG_SIMPCHINESE} "安装未完成（错误代码：$0）。文件已复制，但未能配置 ofVPN 连接服务。$\n$\n请重启电脑后重新安装。如果问题仍然存在，请在反馈时附上错误代码。"
LangString OfvpnInstallIncomplete ${LANG_ENGLISH} "Setup is incomplete. Files have been kept for recovery."
LangString OfvpnInstallIncomplete ${LANG_SIMPCHINESE} "安装未完成。已保留安装文件，以便稍后修复。"
LangString OfvpnUpgradeBlocked ${LANG_ENGLISH} "Setup cannot verify a supported ofVPN installation. It will not uninstall or overwrite it.$\n$\nUse the same or a newer installer for a standard installation of version 0.5.1 or later. For a different installation type, back up your settings and request migration help."
LangString OfvpnUpgradeBlocked ${LANG_SIMPCHINESE} "无法确认当前的 ofVPN 是否支持直接升级。安装已停止，原有版本未被卸载或覆盖。$\n$\n只有安装在默认位置的 ofVPN 0.5.1 及以上版本才支持直接升级或修复。请使用与当前版本相同或更新的安装包。$\n$\n如果仍无法安装，请先备份设置，再联系开发者。"
LangString OfvpnInPlace ${LANG_ENGLISH} "ofVPN $OfvpnInstalledVersion is installed. Setup will replace the program files in place without running the old uninstaller.$\n$\nDisconnect ofVPN before continuing. Choose Cancel to quit without changing ofVPN."
LangString OfvpnInPlace ${LANG_SIMPCHINESE} "检测到已安装 ofVPN $OfvpnInstalledVersion。可以直接升级或修复，无需先卸载。$\n$\n请先断开 ofVPN 连接，再点击“确定”继续。$\n点击“取消”退出安装，不会更改 ofVPN。"
LangString OfvpnSecretsLeft ${LANG_ENGLISH} "The saved subscription links and passwords could not be deleted. ofVPN will still be uninstalled.$\n$\nTo delete them yourself, open Credential Manager in Windows, choose Windows Credentials, and remove the entries that start with ofVPN/."
LangString OfvpnSecretsLeft ${LANG_SIMPCHINESE} "未能删除已保存的订阅地址和密码，ofVPN 仍会继续卸载。$\n$\n如需手动删除，请打开 Windows 的“凭据管理器”，选择“Windows 凭据”，删除以 ofVPN/ 开头的条目。"
LangString OfvpnOldVersion ${LANG_ENGLISH} "Found an older per-user copy of ofVPN in $1\${PRODUCTNAME}. The new version is installed in $INSTDIR.$\n$\nYou can remove the old copy in Settings > Apps. Your settings and nodes will not be affected."
LangString OfvpnOldVersion ${LANG_SIMPCHINESE} "新版 ofVPN 已安装到 $INSTDIR。此电脑上还保留着旧版，位置为：$\n$1\${PRODUCTNAME}$\n$\n如需移除旧版，请在 Windows“设置”中打开“应用”，核对安装位置后再卸载。"
LangString OfvpnCleanupFailed ${LANG_ENGLISH} "Setup could not remove the connection service or firewall protection (code $0). Uninstall stopped to preserve repair options. Restart Windows and try again."
LangString OfvpnCleanupFailed ${LANG_SIMPCHINESE} "卸载已停止（错误代码：$0）。未能移除 ofVPN 连接服务或清除防火墙规则。$\n$\n请重启电脑后重新卸载。如果问题仍然存在，请在反馈时附上错误代码。"
LangString OfvpnCleanupAbort ${LANG_ENGLISH} "Connection service or firewall cleanup failed. Files were kept for repair."
LangString OfvpnCleanupAbort ${LANG_SIMPCHINESE} "卸载未完成。已保留程序文件，以便稍后修复。"

; Read only. Never launch a registry command or delete a registry-supplied
; filename. A stale location value alone can remain after a real uninstall.
Function OfvpnRefuseUpgrade
  ${IfNot} ${Silent}
  ${AndIf} $PassiveMode != 1
    MessageBox MB_ICONSTOP|MB_OK "$(OfvpnUpgradeBlocked)" /SD IDOK
  ${EndIf}
  SetErrorLevel 2
  Quit
FunctionEnd

Function OfvpnCheckUpgrade
  ; A separate package (e.g. MSI) must not be uninstalled or superseded.
  StrCpy $R0 0
  ${Do}
    EnumRegKey $R1 HKLM "SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall" $R0
    ${IfThen} $R1 == "" ${|} ${ExitDo} ${|}
    IntOp $R0 $R0 + 1
    ${If} $R1 != "${PRODUCTNAME}"
      ReadRegStr $R2 HKLM "SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\$R1" "DisplayName"
      ${If} $R2 == "${PRODUCTNAME}"
        ReadRegStr $R3 HKLM "SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\$R1" "Publisher"
        ${IfThen} $R3 == "${MANUFACTURER}" ${|} Call OfvpnRefuseUpgrade ${|}
      ${EndIf}
    ${EndIf}
  ${Loop}

  Call RestorePreviousInstallLocation
  ReadRegStr $R0 SHCTX "${UNINSTKEY}" "DisplayName"
  ReadRegStr $R1 SHCTX "${UNINSTKEY}" "UninstallString"
  ReadRegStr $R2 SHCTX "${UNINSTKEY}" "InstallLocation"
  ReadRegStr $R3 SHCTX "${UNINSTKEY}" "Publisher"
  ReadRegStr $R4 SHCTX "${UNINSTKEY}" "MainBinaryName"
  ReadRegStr $OfvpnInstalledVersion SHCTX "${UNINSTKEY}" "DisplayVersion"
  ${If} "$R0$R1$R2$R3$R4$OfvpnInstalledVersion" == ""
    ; A missing record does not make an existing install a clean target.
    ReadRegStr $R5 HKLM "SYSTEM\CurrentControlSet\Services\ofVPNCore" "ImagePath"
    ReadRegStr $R6 HKCU "${UNINSTKEY}" "UninstallString"
    ${If} $UpdateMode = 1
    ${OrIf} "$R5$R6" != ""
    ${OrIf} ${FileExists} "$INSTDIR\*.exe"
    ${OrIf} ${FileExists} "$INSTDIR\core-data\*.*"
      Call OfvpnRefuseUpgrade
    ${EndIf}
    ClearErrors
    Return
  ${EndIf}

  ; Match the fixed per-machine NSIS record written by v0.5.1. The
  ; UninstallString is compared as data only; it is never evaluated.
  ${If} $OfvpnOldDir != "$INSTDIR"
  ${OrIf} $R0 != "${PRODUCTNAME}"
  ${OrIf} $R1 != "$\"$INSTDIR\uninstall.exe$\""
  ${OrIf} $R2 != "$\"$INSTDIR$\""
  ${OrIf} $R3 != "${MANUFACTURER}"
  ${OrIf} $R4 != "${MAINBINARYNAME}.exe"
  ${OrIf} $OfvpnInstalledVersion == ""
  ${OrIfNot} ${FileExists} "$INSTDIR\${MAINBINARYNAME}.exe"
  ${OrIfNot} ${FileExists} "$INSTDIR\ofvpn-service.exe"
  ${OrIfNot} ${FileExists} "$INSTDIR\uninstall.exe"
    Call OfvpnRefuseUpgrade
  ${EndIf}

  ; The plugin treats an unknown version as older. Bound on both sides.
  nsis_tauri_utils::SemverCompare "0.5.1" "$OfvpnInstalledVersion"
  Pop $R0
  nsis_tauri_utils::SemverCompare "${VERSION}" "$OfvpnInstalledVersion"
  Pop $R1
  ${If} $R0 != "0"
  ${AndIf} $R0 != "-1"
    Call OfvpnRefuseUpgrade
  ${EndIf}
  ${If} $R1 != "0"
  ${AndIf} $R1 != "1"
    Call OfvpnRefuseUpgrade
  ${EndIf}
  ClearErrors
FunctionEnd

Function .onInit
  ${GetOptions} $CMDLINE "/P" $PassiveMode
  ${IfNot} ${Errors}
    StrCpy $PassiveMode 1
  ${EndIf}

  ${GetOptions} $CMDLINE "/NS" $NoShortcutMode
  ${IfNot} ${Errors}
    StrCpy $NoShortcutMode 1
  ${EndIf}

  ${GetOptions} $CMDLINE "/UPDATE" $UpdateMode
  ${IfNot} ${Errors}
    StrCpy $UpdateMode 1
  ${EndIf}

  !if "${DISPLAYLANGUAGESELECTOR}" == "true"
    ${IfNot} ${Silent}
    ${AndIf} $PassiveMode != 1
    ${AndIf} $UpdateMode != 1
      !insertmacro MUI_LANGDLL_DISPLAY
    ${EndIf}
  !endif

  !insertmacro SetContext

  ; Silent runs skip .onGUIInit. Keep passive and updater runs on their
  ; original path too, without a second preflight if their GUI initializes.
  ${If} ${Silent}
  ${OrIf} $PassiveMode == 1
  ${OrIf} $UpdateMode == 1
    Call OfvpnPreflight
  ${EndIf}
FunctionEnd

Function OfvpnInteractivePreflight
  ${IfNot} ${Silent}
  ${AndIf} $PassiveMode != 1
  ${AndIf} $UpdateMode != 1
    Call OfvpnPreflight
  ${EndIf}
FunctionEnd

Function OfvpnPreflight
  ; ofVPN PATCH 2: the install location is fixed. `/D=<dir>` (which NSIS puts into $INSTDIR
  ; before .onInit) is refused, and the previous location is not restored.
  !if "${INSTALLMODE}" != "perMachine"
    !error "ofVPN installs per machine only"
  !endif
  ${If} $INSTDIR != "${PLACEHOLDER_INSTALL_DIR}"
    MessageBox MB_ICONSTOP|MB_OK "$(OfvpnFixedDirectory)" /SD IDOK
    SetErrorLevel 2
    Quit
  ${EndIf}
  ${IfNot} ${RunningX64}
    MessageBox MB_ICONSTOP|MB_OK "$(OfvpnNeedsX64)" /SD IDOK
    SetErrorLevel 2
    Quit
  ${EndIf}
  StrCpy $INSTDIR "$PROGRAMFILES64\${PRODUCTNAME}"


  !if "${INSTALLMODE}" == "both"
    !insertmacro MULTIUSER_INIT
  !endif

  ; Decide before downloading a runtime, stopping the service, or writing files.
  ; Keep /UPDATE distinct: manual upgrades must still ask WebView2 consent.
  Call OfvpnCheckUpgrade
  StrCpy $OfvpnInitialVersion "$OfvpnInstalledVersion"
  ${If} $OfvpnInstalledVersion != ""
  ${AndIfNot} ${Silent}
  ${AndIf} $PassiveMode != 1
  ${AndIf} $UpdateMode != 1
    MessageBox MB_ICONINFORMATION|MB_OKCANCEL|MB_DEFBUTTON2 "$(OfvpnInPlace)" /SD IDCANCEL IDOK ofvpn_upgrade_allowed
    SetErrorLevel 2
    Quit
    ofvpn_upgrade_allowed:
  ${EndIf}

  !if "${INSTALLWEBVIEW2MODE}" == "downloadBootstrapper"
    Call OfvpnRequireWebview
  !endif
FunctionEnd

Function OfvpnFindWebview
  ${If} ${RunningX64}
    ReadRegStr $4 HKLM "SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\${WEBVIEW2APPGUID}" "pv"
  ${Else}
    ReadRegStr $4 HKLM "SOFTWARE\Microsoft\EdgeUpdate\Clients\${WEBVIEW2APPGUID}" "pv"
  ${EndIf}
  ${If} $4 == ""
  ${OrIf} $4 == "0.0.0.0"
    ReadRegStr $4 HKCU "SOFTWARE\Microsoft\EdgeUpdate\Clients\${WEBVIEW2APPGUID}" "pv"
  ${EndIf}
  ${If} $4 == "0.0.0.0"
    StrCpy $4 ""
  ${EndIf}
FunctionEnd

!if "${INSTALLWEBVIEW2MODE}" == "downloadBootstrapper"
; The bundled NSISdl plugin only speaks HTTP. Use Windows' system curl,
; ignoring any per-user curl configuration, with HTTPS-only redirects.
; $5 is a fixed Microsoft URL, $6 is an installer-owned temporary path.
Function OfvpnFetchWebview
  nsExec::ExecToStack /TIMEOUT=930000 '"$SYSDIR\curl.exe" --disable --fail --silent --show-error --location --proto "=https" --proto-redir "=https" --max-redirs 8 --connect-timeout 15 --speed-limit 1024 --speed-time 25 --max-time $9 --output "$6" "$5"'
  Pop $1
  Pop $8
FunctionEnd

; Lock the downloaded file against replacement across signature verification
; and execution. Pass the path as data, never PowerShell source code.
Function OfvpnInstallVerifiedWebview
  StrCpy $1 1
  System::Call 'Kernel32::SetEnvironmentVariableW(w "OFVPN_INTERNAL_WEBVIEW_PAYLOAD", w "$6") i.r7'
  ${If} $7 = 0
    Return
  ${EndIf}
  nsExec::ExecToStack /TIMEOUT=300000 '"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -Command "$$ErrorActionPreference = $\'Stop$\'; $$env:PSModulePath = $$PSHOME + $\'\Modules$\'; $$p = $$env:OFVPN_INTERNAL_WEBVIEW_PAYLOAD; try { $$f = [IO.File]::Open($$p, 3, 1, 1); try { $$s = Get-AuthenticodeSignature -LiteralPath $$p; if ($$s.Status -ne $\'Valid$\' -or !$$s.SignerCertificate -or $$s.SignerCertificate.GetNameInfo(0,$$false) -ne $\'Microsoft Corporation$\') { exit 17 }; $$r = Start-Process -FilePath $$p -ArgumentList $\'/silent /install$\' -WindowStyle Hidden -Wait -PassThru; exit $$r.ExitCode } finally { $$f.Dispose() } } catch { exit 1 }"'
  Pop $1
  Pop $8
  System::Call 'Kernel32::SetEnvironmentVariableW(w "OFVPN_INTERNAL_WEBVIEW_PAYLOAD", p 0)'
  Call OfvpnFindWebview
  ${If} $4 == ""
    StrCpy $1 1
  ${EndIf}
FunctionEnd

; Never interpret "error"/"timeout" from nsExec as a numeric zero.
Function OfvpnTryWebview
  Banner::show /set 76 "Microsoft Edge WebView2" "$7"
  Call OfvpnFetchWebview
  Banner::destroy
  ${If} $1 == "0"
    Banner::show /set 76 "Microsoft Edge WebView2" "$(OfvpnWebviewVerify)"
    Call OfvpnInstallVerifiedWebview
    Banner::destroy
  ${EndIf}
  Delete "$6"
FunctionEnd

Function OfvpnRequireWebview
  Call OfvpnFindWebview
  ${If} $4 != ""
    Return
  ${EndIf}

  ; An unattended installer cannot collect consent. Do not fetch a runtime
  ; silently, leave an earlier installation intact and return failure.
  ${If} ${Silent}
  ${OrIf} $PassiveMode = 1
  ${OrIf} $UpdateMode = 1
    SetErrorLevel 2
    Quit
  ${EndIf}

  MessageBox MB_ICONINFORMATION|MB_OKCANCEL|MB_DEFBUTTON2 "$(OfvpnWebviewConsent)" /SD IDCANCEL IDOK ofvpn_webview_allowed
  SetErrorLevel 2
  Quit

  ofvpn_webview_allowed:
    InitPluginsDir
    StrCpy $5 "https://go.microsoft.com/fwlink/p/?LinkId=2124703"
    StrCpy $6 "$PLUGINSDIR\WebView2Online.exe"
    StrCpy $7 "$(OfvpnWebviewOnline)"
    StrCpy $9 90
    Call OfvpnTryWebview
    ${If} $1 == "0"
      Return
    ${EndIf}

    ; Same official publisher, different installation path. This package
    ; contains the runtime; it is not an independent regional mirror.
    StrCpy $5 "https://go.microsoft.com/fwlink/?linkid=2124701"
    StrCpy $6 "$PLUGINSDIR\WebView2StandaloneX64.exe"
    StrCpy $7 "$(OfvpnWebviewFallback)"
    StrCpy $9 900
    Call OfvpnTryWebview
    ${If} $1 == "0"
      Return
    ${EndIf}

    MessageBox MB_ICONEXCLAMATION|MB_YESNO|MB_DEFBUTTON2 "$(OfvpnWebviewFailed)" /SD IDNO IDNO ofvpn_webview_fail
    ExecShell "open" "https://developer.microsoft.com/microsoft-edge/webview2/#download-section"
  ofvpn_webview_fail:
    SetErrorLevel 2
    Quit
FunctionEnd
!endif

Section WebView2
  Call OfvpnFindWebview
  ${If} $4 == ""
    !if "${INSTALLWEBVIEW2MODE}" == "downloadBootstrapper"
      ; It was present at preflight but disappeared while the wizard ran.
      SetErrorLevel 2
      Abort "$(OfvpnWebviewStop)"
    !endif
    ${If} $UpdateMode <> 1
      !if "${INSTALLWEBVIEW2MODE}" == "embedBootstrapper"
        Delete "$TEMP\MicrosoftEdgeWebview2Setup.exe"
        File "/oname=$TEMP\MicrosoftEdgeWebview2Setup.exe" "${WEBVIEW2BOOTSTRAPPERPATH}"
        DetailPrint "$(installingWebview2)"
        StrCpy $6 "$TEMP\MicrosoftEdgeWebview2Setup.exe"
        Goto install_webview2
      !endif

      !if "${INSTALLWEBVIEW2MODE}" == "offlineInstaller"
        Delete "$TEMP\MicrosoftEdgeWebView2RuntimeInstaller.exe"
        File "/oname=$TEMP\MicrosoftEdgeWebView2RuntimeInstaller.exe" "${WEBVIEW2INSTALLERPATH}"
        DetailPrint "$(installingWebview2)"
        StrCpy $6 "$TEMP\MicrosoftEdgeWebView2RuntimeInstaller.exe"
        Goto install_webview2
      !endif

      Goto webview2_done

      install_webview2:
        DetailPrint "$(installingWebview2)"
        ; $6 holds the path to the webview2 installer
        ExecWait "$6 ${WEBVIEW2INSTALLERARGS} /install" $1
        ${If} $1 = 0
          DetailPrint "$(webview2InstallSuccess)"
        ${Else}
          DetailPrint "$(webview2InstallError)"
          Abort "$(webview2AbortError)"
        ${EndIf}
      webview2_done:
    ${EndIf}
  ${Else}
    !if "${MINIMUMWEBVIEW2VERSION}" != ""
      ${VersionCompare} "${MINIMUMWEBVIEW2VERSION}" "$4" $R0
      ${If} $R0 = 1
        update_webview:
          DetailPrint "$(installingWebview2)"
          ${If} ${RunningX64}
            ReadRegStr $R1 HKLM "SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate" "path"
          ${Else}
            ReadRegStr $R1 HKLM "SOFTWARE\Microsoft\EdgeUpdate" "path"
          ${EndIf}
          ${If} $R1 == ""
            ReadRegStr $R1 HKCU "SOFTWARE\Microsoft\EdgeUpdate" "path"
          ${EndIf}
          ${If} $R1 != ""
            ; Chromium updater docs: https://source.chromium.org/chromium/chromium/src/+/main:docs/updater/user_manual.md
            ; Modified from "HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\Microsoft EdgeWebView\ModifyPath"
            ExecWait `"$R1" /install appguid=${WEBVIEW2APPGUID}&needsadmin=true` $1
            ${If} $1 = 0
              DetailPrint "$(webview2InstallSuccess)"
            ${Else}
              MessageBox MB_ICONEXCLAMATION|MB_ABORTRETRYIGNORE "$(webview2InstallError)" IDIGNORE ignore IDRETRY update_webview
              Quit
              ignore:
            ${EndIf}
          ${EndIf}
      ${EndIf}
    !endif
  ${EndIf}
SectionEnd

Section Install
  ; A second installer may have changed the target while the wizard was open.
  Call OfvpnCheckUpgrade
  ${If} $OfvpnInitialVersion != "$OfvpnInstalledVersion"
    Call OfvpnRefuseUpgrade
  ${EndIf}
  SetOutPath $INSTDIR

  !ifmacrodef NSIS_HOOK_PREINSTALL
    !insertmacro NSIS_HOOK_PREINSTALL
  !endif

  !insertmacro CheckIfAppIsRunning "$INSTDIR\${MAINBINARYNAME}.exe" "${PRODUCTNAME}"

  ; Copy main executable
  File "${MAINBINARYSRCPATH}"

  ; Copy resources
  {{#each resources_dirs}}
    CreateDirectory "$INSTDIR\\{{this}}"
  {{/each}}
  {{#each resources}}
    File /a "/oname={{this.[1]}}" "{{no-escape @key}}"
  {{/each}}

  ; Copy external binaries
  {{#each binaries}}
    File /a "/oname={{this}}" "{{no-escape @key}}"
  {{/each}}

  ; Create file associations
  {{#each file_associations as |association| ~}}
    {{#each association.ext as |ext| ~}}
       !insertmacro APP_ASSOCIATE "{{ext}}" "{{or association.name ext}}" "{{association-description association.description ext}}" "$\"$INSTDIR\${MAINBINARYNAME}.exe$\",0" "Open with ${PRODUCTNAME}" "$\"$INSTDIR\${MAINBINARYNAME}.exe$\" $\"%1$\""
    {{/each}}
  {{/each}}

  ; Register deep links
  {{#each deep_link_protocols as |protocol| ~}}
    WriteRegStr SHCTX "Software\Classes\\{{protocol}}" "URL Protocol" ""
    WriteRegStr SHCTX "Software\Classes\\{{protocol}}" "" "URL:${BUNDLEID} protocol"
    WriteRegStr SHCTX "Software\Classes\\{{protocol}}\DefaultIcon" "" "$\"$INSTDIR\${MAINBINARYNAME}.exe$\",0"
    WriteRegStr SHCTX "Software\Classes\\{{protocol}}\shell\open\command" "" "$\"$INSTDIR\${MAINBINARYNAME}.exe$\" $\"%1$\""
  {{/each}}

  ; Create uninstaller
  WriteUninstaller "$INSTDIR\uninstall.exe"

  ; Save $INSTDIR in registry for future installations
  WriteRegStr SHCTX "${MANUPRODUCTKEY}" "" $INSTDIR

  !if "${INSTALLMODE}" == "both"
    ; Save install mode to be selected by default for the next installation such as updating
    ; or when uninstalling
    WriteRegStr SHCTX "${UNINSTKEY}" $MultiUser.InstallMode 1
  !endif

  ; Only the known executable name is supported for in-place setup.
  StrCpy $OldMainBinaryName "${MAINBINARYNAME}.exe"
  ; Save current MAINBINARYNAME for future updates
  WriteRegStr SHCTX "${UNINSTKEY}" "MainBinaryName" "${MAINBINARYNAME}.exe"

  ; Registry information for add/remove programs
  WriteRegStr SHCTX "${UNINSTKEY}" "DisplayName" "${PRODUCTNAME}"
  WriteRegStr SHCTX "${UNINSTKEY}" "DisplayIcon" "$\"$INSTDIR\${MAINBINARYNAME}.exe$\""
  WriteRegStr SHCTX "${UNINSTKEY}" "DisplayVersion" "${VERSION}"
  WriteRegStr SHCTX "${UNINSTKEY}" "Publisher" "${MANUFACTURER}"
  WriteRegStr SHCTX "${UNINSTKEY}" "InstallLocation" "$\"$INSTDIR$\""
  WriteRegStr SHCTX "${UNINSTKEY}" "UninstallString" "$\"$INSTDIR\uninstall.exe$\""
  WriteRegDWORD SHCTX "${UNINSTKEY}" "NoModify" "1"
  WriteRegDWORD SHCTX "${UNINSTKEY}" "NoRepair" "1"

  ${GetSize} "$INSTDIR" "/M=uninstall.exe /S=0K /G=0" $0 $1 $2
  IntOp $0 $0 + ${ESTIMATEDSIZE}
  IntFmt $0 "0x%08X" $0
  WriteRegDWORD SHCTX "${UNINSTKEY}" "EstimatedSize" "$0"

  !if "${HOMEPAGE}" != ""
    WriteRegStr SHCTX "${UNINSTKEY}" "URLInfoAbout" "${HOMEPAGE}"
    WriteRegStr SHCTX "${UNINSTKEY}" "URLUpdateInfo" "${HOMEPAGE}"
    WriteRegStr SHCTX "${UNINSTKEY}" "HelpLink" "${HOMEPAGE}"
  !endif

  !ifmacrodef NSIS_HOOK_POSTINSTALL
    !insertmacro NSIS_HOOK_POSTINSTALL
  !endif

  ; Create start menu shortcut
  !insertmacro MUI_STARTMENU_WRITE_BEGIN Application
    Call CreateOrUpdateStartMenuShortcut
  !insertmacro MUI_STARTMENU_WRITE_END

  ; Create desktop shortcut for silent and passive installers
  ; because finish page will be skipped
  ${If} $PassiveMode = 1
  ${OrIf} ${Silent}
    Call CreateOrUpdateDesktopShortcut
  ${EndIf}

  ; Auto close this page for passive mode
  ${If} $PassiveMode = 1
    SetAutoClose true
  ${EndIf}
SectionEnd

Function .onInstSuccess
  ; Check for `/R` flag only in silent and passive installers because
  ; GUI installer has a toggle for the user to (re)start the app
  ${If} $PassiveMode = 1
  ${OrIf} ${Silent}
    ${GetOptions} $CMDLINE "/R" $R0
    ${IfNot} ${Errors}
      ${GetOptions} $CMDLINE "/ARGS" $R0
      nsis_tauri_utils::RunAsUser "$INSTDIR\${MAINBINARYNAME}.exe" "$R0"
    ${EndIf}
  ${EndIf}
FunctionEnd

Function un.onInit
  !insertmacro SetContext

  !if "${INSTALLMODE}" == "both"
    !insertmacro MULTIUSER_UNINIT
  !endif

  ${GetOptions} $CMDLINE "/P" $PassiveMode
  ${IfNot} ${Errors}
    StrCpy $PassiveMode 1
  ${EndIf}

  ${GetOptions} $CMDLINE "/UPDATE" $UpdateMode
  ${IfNot} ${Errors}
    StrCpy $UpdateMode 1
  ${EndIf}
  ${IfNot} ${Silent}
  ${AndIf} $PassiveMode != 1
  ${AndIf} $UpdateMode != 1
    !insertmacro MUI_UNGETLANGUAGE
  ${EndIf}
FunctionEnd

Section Uninstall

  !ifmacrodef NSIS_HOOK_PREUNINSTALL
    !insertmacro NSIS_HOOK_PREUNINSTALL
  !endif

  !insertmacro CheckIfAppIsRunning "$INSTDIR\${MAINBINARYNAME}.exe" "${PRODUCTNAME}"

  ; "Delete the application data" also covers what the app keeps in the Windows Credential Manager.
  ; Needs the program, so it runs before its removal, and after the app was closed.
  ${If} $DeleteAppDataCheckboxState = 1
  ${AndIf} $UpdateMode <> 1
    nsExec::Exec '"$INSTDIR\${MAINBINARYNAME}.exe" --delete-secrets'
    Pop $0
    ${If} $0 != "0"
      MessageBox MB_ICONEXCLAMATION|MB_OK "$(OfvpnSecretsLeft)" /SD IDOK
    ${EndIf}
  ${EndIf}

  ; Delete the app directory and its content from disk
  ; Copy main executable
  Delete "$INSTDIR\${MAINBINARYNAME}.exe"

  ; Delete resources
  {{#each resources}}
    Delete "$INSTDIR\\{{this.[1]}}"
  {{/each}}

  ; Delete external binaries
  {{#each binaries}}
    Delete "$INSTDIR\\{{this}}"
  {{/each}}

  ; Delete app associations
  {{#each file_associations as |association| ~}}
    {{#each association.ext as |ext| ~}}
      !insertmacro APP_UNASSOCIATE "{{ext}}" "{{or association.name ext}}"
    {{/each}}
  {{/each}}

  ; Delete deep links
  {{#each deep_link_protocols as |protocol| ~}}
    ReadRegStr $R7 SHCTX "Software\Classes\\{{protocol}}\shell\open\command" ""
    ${If} $R7 == "$\"$INSTDIR\${MAINBINARYNAME}.exe$\" $\"%1$\""
      DeleteRegKey SHCTX "Software\Classes\\{{protocol}}"
    ${EndIf}
  {{/each}}


  ; Delete uninstaller
  Delete "$INSTDIR\uninstall.exe"

  {{#each resources_ancestors}}
  RMDir /REBOOTOK "$INSTDIR\\{{this}}"
  {{/each}}
  RMDir "$INSTDIR"

  ; Remove shortcuts if not updating
  ${If} $UpdateMode <> 1
    !insertmacro DeleteAppUserModelId

    ; Remove start menu shortcut
    !insertmacro MUI_STARTMENU_GETFOLDER Application $AppStartMenuFolder
    !insertmacro IsShortcutTarget "$SMPROGRAMS\$AppStartMenuFolder\${PRODUCTNAME}.lnk" "$INSTDIR\${MAINBINARYNAME}.exe"
    Pop $0
    ${If} $0 = 1
      !insertmacro UnpinShortcut "$SMPROGRAMS\$AppStartMenuFolder\${PRODUCTNAME}.lnk"
      Delete "$SMPROGRAMS\$AppStartMenuFolder\${PRODUCTNAME}.lnk"
      RMDir "$SMPROGRAMS\$AppStartMenuFolder"
    ${EndIf}
    !insertmacro IsShortcutTarget "$SMPROGRAMS\${PRODUCTNAME}.lnk" "$INSTDIR\${MAINBINARYNAME}.exe"
    Pop $0
    ${If} $0 = 1
      !insertmacro UnpinShortcut "$SMPROGRAMS\${PRODUCTNAME}.lnk"
      Delete "$SMPROGRAMS\${PRODUCTNAME}.lnk"
    ${EndIf}

    ; Remove desktop shortcuts
    !insertmacro IsShortcutTarget "$DESKTOP\${PRODUCTNAME}.lnk" "$INSTDIR\${MAINBINARYNAME}.exe"
    Pop $0
    ${If} $0 = 1
      !insertmacro UnpinShortcut "$DESKTOP\${PRODUCTNAME}.lnk"
      Delete "$DESKTOP\${PRODUCTNAME}.lnk"
    ${EndIf}
  ${EndIf}

  ; Remove registry information for add/remove programs
  !if "${INSTALLMODE}" == "both"
    DeleteRegKey SHCTX "${UNINSTKEY}"
  !else if "${INSTALLMODE}" == "perMachine"
    DeleteRegKey HKLM "${UNINSTKEY}"
  !else
    DeleteRegKey HKCU "${UNINSTKEY}"
  !endif

  ; Removes the Autostart entry for ${PRODUCTNAME} from the HKCU Run key if it exists.
  ; This ensures the program does not launch automatically after uninstallation if it exists.
  ; If it doesn't exist, it does nothing.
  ; We do this when not updating (to preserve the registry value on updates)
  ${If} $UpdateMode <> 1
    DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "${PRODUCTNAME}"
  ${EndIf}

  ; Delete app data if the checkbox is selected
  ; and if not updating
  ${If} $DeleteAppDataCheckboxState = 1
  ${AndIf} $UpdateMode <> 1
    ; Clear the install location $INSTDIR from registry
    DeleteRegKey SHCTX "${MANUPRODUCTKEY}"
    DeleteRegKey /ifempty SHCTX "${MANUKEY}"

    ; Clear the install language from registry
    DeleteRegValue HKCU "${MANUPRODUCTKEY}" "Installer Language"
    DeleteRegKey /ifempty HKCU "${MANUPRODUCTKEY}"
    DeleteRegKey /ifempty HKCU "${MANUKEY}"

    SetShellVarContext current
    RmDir /r "$APPDATA\${BUNDLEID}"
    RmDir /r "$LOCALAPPDATA\${BUNDLEID}"
  ${EndIf}

  !ifmacrodef NSIS_HOOK_POSTUNINSTALL
    !insertmacro NSIS_HOOK_POSTUNINSTALL
  !endif

  ; Auto close if passive mode or updating
  ${If} $PassiveMode = 1
  ${OrIf} $UpdateMode = 1
    SetAutoClose true
  ${EndIf}
SectionEnd

; ofVPN PATCH 2: only reads the previous location for validation; never
; changes $INSTDIR.
Function RestorePreviousInstallLocation
  ReadRegStr $OfvpnOldDir SHCTX "${MANUPRODUCTKEY}" ""
FunctionEnd

Function Skip
  Abort
FunctionEnd

Function SkipIfPassive
  ${IfThen} $PassiveMode = 1  ${|} Abort ${|}
FunctionEnd
Function un.SkipIfPassive
  ${IfThen} $PassiveMode = 1  ${|} Abort ${|}
FunctionEnd

Function CreateOrUpdateStartMenuShortcut
  ; We used to use product name as MAINBINARYNAME
  ; migrate old shortcuts to target the new MAINBINARYNAME
  StrCpy $R0 0

  !insertmacro IsShortcutTarget "$SMPROGRAMS\$AppStartMenuFolder\${PRODUCTNAME}.lnk" "$INSTDIR\$OldMainBinaryName"
  Pop $0
  ${If} $0 = 1
    !insertmacro SetShortcutTarget "$SMPROGRAMS\$AppStartMenuFolder\${PRODUCTNAME}.lnk" "$INSTDIR\${MAINBINARYNAME}.exe"
    StrCpy $R0 1
  ${EndIf}

  !insertmacro IsShortcutTarget "$SMPROGRAMS\${PRODUCTNAME}.lnk" "$INSTDIR\$OldMainBinaryName"
  Pop $0
  ${If} $0 = 1
    !insertmacro SetShortcutTarget "$SMPROGRAMS\${PRODUCTNAME}.lnk" "$INSTDIR\${MAINBINARYNAME}.exe"
    StrCpy $R0 1
  ${EndIf}

  ${If} $R0 = 1
    Return
  ${EndIf}

  ; Do not recreate shortcuts the user removed before an in-place upgrade.
  ${If} $UpdateMode = 1
  ${OrIf} $OfvpnInstalledVersion != ""
  ${OrIf} $NoShortcutMode = 1
    Return
  ${EndIf}

  !if "${STARTMENUFOLDER}" != ""
    CreateDirectory "$SMPROGRAMS\$AppStartMenuFolder"
    CreateShortcut "$SMPROGRAMS\$AppStartMenuFolder\${PRODUCTNAME}.lnk" "$INSTDIR\${MAINBINARYNAME}.exe"
    !insertmacro SetLnkAppUserModelId "$SMPROGRAMS\$AppStartMenuFolder\${PRODUCTNAME}.lnk"
  !else
    CreateShortcut "$SMPROGRAMS\${PRODUCTNAME}.lnk" "$INSTDIR\${MAINBINARYNAME}.exe"
    !insertmacro SetLnkAppUserModelId "$SMPROGRAMS\${PRODUCTNAME}.lnk"
  !endif
FunctionEnd

Function CreateOrUpdateDesktopShortcut
  ; We used to use product name as MAINBINARYNAME
  ; migrate old shortcuts to target the new MAINBINARYNAME
  !insertmacro IsShortcutTarget "$DESKTOP\${PRODUCTNAME}.lnk" "$INSTDIR\$OldMainBinaryName"
  Pop $0
  ${If} $0 = 1
    !insertmacro SetShortcutTarget "$DESKTOP\${PRODUCTNAME}.lnk" "$INSTDIR\${MAINBINARYNAME}.exe"
    Return
  ${EndIf}

  ; Do not recreate shortcuts the user removed before an in-place upgrade.
  ${If} $UpdateMode = 1
  ${OrIf} $OfvpnInstalledVersion != ""
  ${OrIf} $NoShortcutMode = 1
    Return
  ${EndIf}

  CreateShortcut "$DESKTOP\${PRODUCTNAME}.lnk" "$INSTDIR\${MAINBINARYNAME}.exe"
  !insertmacro SetLnkAppUserModelId "$DESKTOP\${PRODUCTNAME}.lnk"
FunctionEnd
