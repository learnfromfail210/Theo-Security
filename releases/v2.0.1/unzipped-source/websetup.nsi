; Theo Security web installer (NSIS 3.08 or newer).
; Downloads the newest verified release from GitHub with get-latest.ps1 and installs it
; for the current user. Run with /FORCE to reinstall, /S for silent mode.

Unicode true
!include "LogicLib.nsh"
!include "FileFunc.nsh"

!define NAME      "Theo Security"
!define VERSION   "2.0.2.0"
!define RELEASES  "https://github.com/learnfromfail210/Theo-Security/releases"
!define UNKEY     "Software\Microsoft\Windows\CurrentVersion\Uninstall\TheoSecurity"
!define APP       "$INSTDIR\TheoSecurity.exe"

Name "${NAME}"
OutFile "dist/TheoSecurity-WebSetup.exe"
InstallDir "$LOCALAPPDATA\Programs\TheoSecurity"

; ELEVATION: standard user rights (asInvoker). Everything installed here is per-user
; (LocalAppData, HKCU), so no administrator prompt is ever needed. If a future payload
; needs system-wide changes (a service or driver, say), put that in a separate, signed,
; verified installer that requests elevation itself. Do not raise this level.
RequestExecutionLevel user

; CODE SIGNING HOOK: signing reduces SmartScreen warnings as the certificate gains
; reputation. Build with, for example:
;   makensis -DSIGN_CMD="signtool sign /fd SHA256 /tr <timestamp-url> /td SHA256 /a" websetup.nsi
; Sign TheoSecurity.exe BEFORE creating its .sha256 file (see build.sh).
!ifdef SIGN_CMD
  !finalize    '${SIGN_CMD} "%1"'
  !uninstfinalize '${SIGN_CMD} "%1"'
!endif

; Version details for the installer and uninstaller. ProductName also lets
; get-latest.ps1 recognise this product's temporary uninstaller copies.
VIProductVersion "${VERSION}"
VIAddVersionKey "ProductName" "${NAME}"
VIAddVersionKey "CompanyName" "Learnfromfail"
VIAddVersionKey "FileDescription" "${NAME} Web Setup"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "ProductVersion" "${VERSION}"
VIAddVersionKey "LegalCopyright" "Learnfromfail"

!include "finish.nsh"
!insertmacro TheoPages
ShowInstDetails show

; Show an error, offer the Releases page, set a non-zero exit code and stop.
; NSIS deletes $PLUGINSDIR (all downloads) when setup exits, including after Abort.
Function Fail
  Exch $0
  SetErrorLevel 2
  DetailPrint "$0"
  MessageBox MB_YESNO|MB_ICONSTOP "$0$\r$\n$\r$\nOpen the download page to get Theo Security yourself?$\r$\n${RELEASES}" /SD IDNO IDNO done
    ExecShell "open" "${RELEASES}"
  done:
  Abort "$0"
FunctionEnd
!macro Fail Message
  Push "${Message}"
  Call Fail
!macroend

Section
  InitPluginsDir
  File "/oname=$PLUGINSDIR\get-latest.ps1" "get-latest.ps1"

  StrCpy $R9 ""
  ${GetParameters} $0
  ClearErrors
  ${GetOptions} $0 "/FORCE" $1
  ${IfNot} ${Errors}
    StrCpy $R9 "-Force"
  ${EndIf}

  ; ---- 1. download and verify -------------------------------------------------
  DetailPrint "Checking GitHub for the newest version..."
  nsExec::ExecToLog '"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$PLUGINSDIR\get-latest.ps1" -OutDir "$PLUGINSDIR" -InstalledExe "${APP}" $R9'
  Pop $0
  ${Switch} $0
    ${Case} "0"
      ${Break}
    ${Case} "10"
      DetailPrint "You already have the newest version. Nothing to do."
      MessageBox MB_OK|MB_ICONINFORMATION "${NAME} is already up to date." /SD IDOK
      Return
    ${Case} "20"
      !insertmacro Fail "Could not reach GitHub. Check your internet connection and try again."
    ${Case} "21"
      !insertmacro Fail "A secure connection to GitHub failed. Check your PC's date and time, and any HTTPS-inspecting antivirus or proxy."
    ${Case} "22"
      !insertmacro Fail "GitHub's rate limit was reached. Please try again in an hour."
    ${Case} "23"
      !insertmacro Fail "Your proxy requires a sign-in that setup cannot provide."
    ${Case} "24"
      !insertmacro Fail "No suitable release was found on GitHub."
    ${Case} "25"
      !insertmacro Fail "The downloaded file failed verification and was deleted. Nothing was installed."
    ${Default}
      !insertmacro Fail "Setup could not run its download step (code $0). PowerShell may be blocked on this PC."
  ${EndSwitch}

  FileOpen $1 "$PLUGINSDIR\version.txt" r
  FileRead $1 $R0                      ; version being installed
  FileClose $1

  ; ---- 2. replace the old copy, keeping it until the new one works -------------
  ${If} ${FileExists} "${APP}"
    ; A running program cannot be opened for writing.
    ClearErrors
    FileOpen $1 "${APP}" a
    ${If} ${Errors}
      !insertmacro Fail "Theo Security is running. Exit it from the tray icon, then run setup again."
    ${EndIf}
    FileClose $1
  ${EndIf}

  SetOutPath "$INSTDIR"
  Delete "${APP}.old"
  ${If} ${FileExists} "${APP}"
    Rename "${APP}" "${APP}.old"
  ${EndIf}
  ClearErrors
  CopyFiles /SILENT "$PLUGINSDIR\TheoSecurity.exe" "${APP}"
  ${If} ${Errors}
    StrCpy $R1 "The new version could not be copied. Your antivirus may have blocked it."
    Goto rollback
  ${EndIf}

  ; ---- 3. post-install check ---------------------------------------------------
  ; The installed bytes must still be the verified ones, carry the right version,
  ; and start. --selftest loads the app and exits without showing a window.
  ${GetFileVersion} "${APP}" $1
  ${If} $1 != $R0
    StrCpy $R1 "The installed file has version $1 instead of $R0."
    Goto rollback
  ${EndIf}
  nsExec::Exec /TIMEOUT=30000 '"${APP}" --selftest'
  Pop $1
  ${If} $1 != "0"
    StrCpy $R1 "The new version did not start correctly (result: $1). Check that .NET Framework 4 is available."
    Goto rollback
  ${EndIf}

  ; ---- 4. register ---------------------------------------------------------------
  Delete "${APP}.old"
  File "PRIVACY_NOTICE.txt"
  WriteUninstaller "$INSTDIR\Uninstall.exe"
  CreateShortcut "$SMPROGRAMS\Theo Security.lnk" "${APP}"
  CreateShortcut "$DESKTOP\Theo Security.lnk" "${APP}"
  WriteRegStr HKCU "${UNKEY}" "DisplayName" "${NAME}"
  WriteRegStr HKCU "${UNKEY}" "Publisher" "Learnfromfail"
  WriteRegStr HKCU "${UNKEY}" "DisplayVersion" "$R0"
  WriteRegStr HKCU "${UNKEY}" "DisplayIcon" "${APP}"
  WriteRegStr HKCU "${UNKEY}" "UninstallString" '"$INSTDIR\Uninstall.exe"'
  DetailPrint "Installed version $R0."
  Return

  rollback:
  Delete "${APP}"
  ${If} ${FileExists} "${APP}.old"
    Rename "${APP}.old" "${APP}"
  ${Else}
    SetOutPath "$TEMP"                 ; so the empty folder can be removed
    RMDir "$INSTDIR"
  ${EndIf}
  !insertmacro Fail "$R1"
SectionEnd

Section "Uninstall"
  ClearErrors
  Delete "${APP}"
  ${If} ${Errors}
    MessageBox MB_OK|MB_ICONEXCLAMATION "Exit Theo Security from the tray icon first, then uninstall again." /SD IDOK
    SetErrorLevel 2
    Abort
  ${EndIf}
  Delete "${APP}.old"
  Delete "$INSTDIR\PRIVACY_NOTICE.txt"
  Delete "$INSTDIR\Uninstall.exe"
  RMDir "$INSTDIR"
  Delete "$SMPROGRAMS\Theo Security.lnk"
  Delete "$DESKTOP\Theo Security.lnk"
  DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "TheoSecurity"
  DeleteRegKey HKCU "Software\Learnfromfail\TheoSecurity"
  DeleteRegKey HKCU "${UNKEY}"
  ; NSIS runs the uninstaller from a temporary ~nsu copy; remove it at next restart.
  Delete /REBOOTOK "$EXEPATH"
SectionEnd
