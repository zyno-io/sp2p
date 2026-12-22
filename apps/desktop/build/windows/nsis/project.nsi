; SPDX-License-Identifier: MIT
;
; Hand-owned installer script, derived from the Wails v3 template. Do NOT
; regenerate it (never run `wails3 update build-assets`): the template writes an
; unquoted protocol command and a Desktop shortcut, and has no Send To entry.
;
; Build (from this directory; scripts/build-windows.ps1 does this for you):
;   makensis -DWAILS_INSTALL_SCOPE=user -DREQUEST_EXECUTION_LEVEL=user ^
;     -DARG_WAILS_AMD64_BINARY=<absolute path to sp2p-desktop.exe> ^
;     -DINFO_PRODUCTVERSION=x.y.z project.nsi
;
; wails_tools.nsh is generated: leave it alone and override its defaults here.
Unicode true

!define INFO_PROJECTNAME "sp2p-desktop" ; PRODUCT_EXECUTABLE becomes sp2p-desktop.exe
!define INFO_COMPANYNAME "Signal 24"
!define INFO_PRODUCTNAME "SP2P"
!define UNINST_KEY_NAME  "SP2P"

; Per-user install by default: $LOCALAPPDATA\Programs\SP2P, HKCU only, no UAC.
!ifndef WAILS_INSTALL_SCOPE
    !define WAILS_INSTALL_SCOPE "user"
!endif
!ifndef REQUEST_EXECUTION_LEVEL
    !define REQUEST_EXECUTION_LEVEL "user"
!endif

!include "wails_tools.nsh"

; The version information for these two must consist of 4 parts.
VIProductVersion "${INFO_PRODUCTVERSION}.0"
VIFileVersion    "${INFO_PRODUCTVERSION}.0"

VIAddVersionKey "CompanyName"     "${INFO_COMPANYNAME}"
VIAddVersionKey "FileDescription" "${INFO_PRODUCTNAME} Installer"
VIAddVersionKey "ProductVersion"  "${INFO_PRODUCTVERSION}"
VIAddVersionKey "FileVersion"     "${INFO_PRODUCTVERSION}"
VIAddVersionKey "LegalCopyright"  "${INFO_COPYRIGHT}"
VIAddVersionKey "ProductName"     "${INFO_PRODUCTNAME}"

; Enable HiDPI support. https://nsis.sourceforge.io/Reference/ManifestDPIAware
ManifestDPIAware true

!include "MUI.nsh"

!define MUI_ICON "..\icon.ico"
!define MUI_UNICON "..\icon.ico"
!define MUI_FINISHPAGE_NOAUTOCLOSE ; Wait on the INSTFILES page so the user can read the details.
!define MUI_ABORTWARNING           ; Warn the user if they exit from the installer.
!define MUI_FINISHPAGE_RUN "$INSTDIR\${PRODUCT_EXECUTABLE}"
!define MUI_FINISHPAGE_RUN_TEXT "Launch ${INFO_PRODUCTNAME}"

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "English"

; Signing hooks for Phase 2b (the exe is signed before makensis runs):
;!uninstfinalize 'signtool --file "%1"'
;!finalize 'signtool --file "%1"'

Name "${INFO_PRODUCTNAME}"
OutFile "..\..\..\bin\sp2p-desktop_windows_${ARCH}.exe"
!if "${WAILS_INSTALL_SCOPE}" == "user"
    InstallDir "$LOCALAPPDATA\Programs\${INFO_PRODUCTNAME}"
!else
    InstallDir "$PROGRAMFILES64\${INFO_COMPANYNAME}\${INFO_PRODUCTNAME}"
!endif
ShowInstDetails show

Function .onInit
    !insertmacro wails.checkArchitecture
FunctionEnd

Section
    !insertmacro wails.setShellContext
    SetShellVarContext current ; per-user $SMPROGRAMS and $SENDTO, even if built with machine scope

    !insertmacro wails.webview2runtime

    SetOutPath $INSTDIR

    !insertmacro wails.files

    CreateShortcut "$SMPROGRAMS\${INFO_PRODUCTNAME}.lnk" "$INSTDIR\${PRODUCT_EXECUTABLE}"

    ; Send To entry: Explorer launches the exe with the selected paths as argv.
    CreateShortcut "$SENDTO\${INFO_PRODUCTNAME}.lnk" "$INSTDIR\${PRODUCT_EXECUTABLE}"

    ; sp2p:// protocol handler, HKCU only. Both the exe path and %1 are quoted
    ; (the Wails template leaves the exe path unquoted).
    SetRegView 64
    DeleteRegKey HKCU "Software\Classes\sp2p"
    WriteRegStr HKCU "Software\Classes\sp2p" "" "URL:SP2P link"
    WriteRegStr HKCU "Software\Classes\sp2p" "URL Protocol" ""
    WriteRegStr HKCU "Software\Classes\sp2p\DefaultIcon" "" "$INSTDIR\${PRODUCT_EXECUTABLE},0"
    WriteRegStr HKCU "Software\Classes\sp2p\shell\open\command" "" "$\"$INSTDIR\${PRODUCT_EXECUTABLE}$\" $\"%1$\""

    ; Classic context-menu verb for files and folders, HKCU only. Explorer runs
    ; the command once per selected item (up to 15; more hides the verb);
    ; --shell-menu lets the app batch those into one send. On Windows 11 it
    ; sits under "Show more options".
    DeleteRegKey HKCU "Software\Classes\*\shell\SP2P"
    WriteRegStr HKCU "Software\Classes\*\shell\SP2P" "" "Send with SP2P"
    WriteRegStr HKCU "Software\Classes\*\shell\SP2P" "Icon" "$INSTDIR\${PRODUCT_EXECUTABLE},0"
    WriteRegStr HKCU "Software\Classes\*\shell\SP2P\command" "" "$\"$INSTDIR\${PRODUCT_EXECUTABLE}$\" --shell-menu $\"%1$\""
    DeleteRegKey HKCU "Software\Classes\Directory\shell\SP2P"
    WriteRegStr HKCU "Software\Classes\Directory\shell\SP2P" "" "Send with SP2P"
    WriteRegStr HKCU "Software\Classes\Directory\shell\SP2P" "Icon" "$INSTDIR\${PRODUCT_EXECUTABLE},0"
    WriteRegStr HKCU "Software\Classes\Directory\shell\SP2P\command" "" "$\"$INSTDIR\${PRODUCT_EXECUTABLE}$\" --shell-menu $\"%1$\""

    !insertmacro wails.writeUninstaller
SectionEnd

Section "uninstall"
    !insertmacro wails.setShellContext
    SetShellVarContext current

    RMDir /r "$AppData\${PRODUCT_EXECUTABLE}" ; Remove the WebView2 DataPath

    RMDir /r $INSTDIR

    Delete "$SMPROGRAMS\${INFO_PRODUCTNAME}.lnk"
    Delete "$SENDTO\${INFO_PRODUCTNAME}.lnk"

    SetRegView 64
    DeleteRegKey HKCU "Software\Classes\sp2p"
    DeleteRegKey HKCU "Software\Classes\*\shell\SP2P"
    DeleteRegKey HKCU "Software\Classes\Directory\shell\SP2P"

    !insertmacro wails.deleteUninstaller
SectionEnd
