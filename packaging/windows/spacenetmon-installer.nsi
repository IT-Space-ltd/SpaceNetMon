; Space Net Monitor application installer — Windows x86_64
; NSIS installer script, modeled on the TestOrchestrator installer structure.
; The privileged daemon payload is installed beside the GUI, but the daemon
; service is never enabled by this installer: the user opts in from the app.
!define PRODUCT "Space Net Monitor"
!define PUBLISHER "IT Space Ltd."
!ifndef VERSION
!define VERSION "1.0.2"
!endif
!define PAYLOAD_DIR "dist\windows\payload"

Name "${PRODUCT} ${VERSION} (unsigned)"
OutFile "dist/windows/NetMoninstall.exe"
InstallDir "$PROGRAMFILES64\SpaceNetMon"
RequestExecutionLevel admin
ShowInstDetails show

!include "MUI2.nsh"
!include "LogicLib.nsh"
!define MUI_ICON "spacenetmon.ico"
!define MUI_UNICON "spacenetmon.ico"
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!define MUI_FINISHPAGE_RUN
!define MUI_FINISHPAGE_RUN_TEXT "Start Space Net Monitor"
!define MUI_FINISHPAGE_RUN_FUNCTION LaunchApplication
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"

Function LaunchApplication
    ExecShell "" "$INSTDIR\spacenetmon.exe"
FunctionEnd

Section "Install Space Net Monitor" SecMain
    ; If a previous daemon service exists, stop it before replacing the
    ; executable. Failure is ignored because a first install has no service.
    ; The service installation and its policy database are preserved; the
    ; daemon binary is replaced in place and the service can be started again.
    nsExec::ExecToLog 'sc.exe stop SpaceNetMonDaemon'
    Sleep 1500

    SetOutPath "$INSTDIR"
    File /r "${PAYLOAD_DIR}\*.*"
    File "spacenetmon.ico"

    WriteUninstaller "$INSTDIR\uninstall.exe"

    CreateDirectory "$SMPROGRAMS\Space Net Monitor"
    CreateShortcut "$SMPROGRAMS\Space Net Monitor\Space Net Monitor.lnk" "$INSTDIR\spacenetmon.exe" "" "$INSTDIR\spacenetmon.exe" 0
    CreateShortcut "$SMPROGRAMS\Space Net Monitor\Uninstall Space Net Monitor.lnk" "$INSTDIR\uninstall.exe" "" "$INSTDIR\uninstall.exe" 0
    CreateShortcut "$DESKTOP\Space Net Monitor.lnk" "$INSTDIR\spacenetmon.exe" "" "$INSTDIR\spacenetmon.exe" 0

    WriteRegStr HKLM "SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\SpaceNetMon" "DisplayName" "${PRODUCT}"
    WriteRegStr HKLM "SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\SpaceNetMon" "DisplayVersion" "${VERSION}"
    WriteRegStr HKLM "SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\SpaceNetMon" "Publisher" "${PUBLISHER}"
    WriteRegStr HKLM "SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\SpaceNetMon" "DisplayIcon" "$INSTDIR\spacenetmon.exe,0"
    WriteRegStr HKLM "SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\SpaceNetMon" "InstallLocation" "$INSTDIR"
    WriteRegStr HKLM "SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\SpaceNetMon" "UninstallString" "$INSTDIR\uninstall.exe"
    WriteRegDWORD HKLM "SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\SpaceNetMon" "NoModify" 1
    WriteRegDWORD HKLM "SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\SpaceNetMon" "NoRepair" 1
SectionEnd

Section "Uninstall"
    ; Best-effort service removal first. The service is optional and may not exist.
    ${If} ${FileExists} "$INSTDIR\spacenetmond.exe"
        nsExec::ExecToLog '"$INSTDIR\spacenetmond.exe" uninstall'
        Sleep 1500
    ${EndIf}

    Delete "$SMPROGRAMS\Space Net Monitor\Space Net Monitor.lnk"
    Delete "$SMPROGRAMS\Space Net Monitor\Uninstall Space Net Monitor.lnk"
    RMDir "$SMPROGRAMS\Space Net Monitor"
    Delete "$DESKTOP\Space Net Monitor.lnk"

    RMDir /r "$INSTDIR"
    DeleteRegKey HKLM "SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\SpaceNetMon"
SectionEnd
