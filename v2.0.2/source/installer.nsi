Unicode true
!include "LogicLib.nsh"
Name "Theo Security"
OutFile "dist/TheoSecurity-Setup.exe"
InstallDir "$LOCALAPPDATA\Programs\TheoSecurity"
RequestExecutionLevel user
!include "finish.nsh"
!insertmacro TheoPages
Section
  SetOutPath "$INSTDIR"
  File "dist/TheoSecurity.exe"
  File "PRIVACY_NOTICE.txt"
  WriteUninstaller "$INSTDIR\Uninstall.exe"
  CreateShortcut "$SMPROGRAMS\Theo Security.lnk" "$INSTDIR\TheoSecurity.exe"
  CreateShortcut "$DESKTOP\Theo Security.lnk" "$INSTDIR\TheoSecurity.exe"
  !define UN "Software\Microsoft\Windows\CurrentVersion\Uninstall\TheoSecurity"
  WriteRegStr HKCU "${UN}" "DisplayName" "Theo Security"
  WriteRegStr HKCU "${UN}" "Publisher" "Learnfromfail"
  WriteRegStr HKCU "${UN}" "DisplayVersion" "2.0.2"
  WriteRegStr HKCU "${UN}" "UninstallString" '"$INSTDIR\Uninstall.exe"'
SectionEnd
Section "Uninstall"
  Delete "$INSTDIR\TheoSecurity.exe"
  IfFileExists "$INSTDIR\TheoSecurity.exe" 0 +3
    MessageBox MB_OK "Exit Theo Security from the tray icon first, then uninstall again."
    Abort
  Delete "$INSTDIR\PRIVACY_NOTICE.txt"
  Delete "$INSTDIR\Uninstall.exe"
  RMDir "$INSTDIR"
  Delete "$SMPROGRAMS\Theo Security.lnk"
  Delete "$DESKTOP\Theo Security.lnk"
  DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "TheoSecurity"
  DeleteRegKey HKCU "Software\Learnfromfail\TheoSecurity"
  DeleteRegKey HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\TheoSecurity"
SectionEnd
