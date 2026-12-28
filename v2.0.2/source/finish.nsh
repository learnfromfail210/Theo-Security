; Modern pages ending in a finish page with a "Launch" option.
; The button reads "Launch" while the box is ticked and "Close" when it is not.
!include "MUI2.nsh"
!include "nsDialogs.nsh"
!define MUI_ICON   "shield.ico"
!define MUI_UNICON "shield.ico"
!define MUI_FINISHPAGE_TITLE "Theo Security is ready"
!define MUI_FINISHPAGE_RUN "$INSTDIR\TheoSecurity.exe"
!define MUI_FINISHPAGE_RUN_TEXT "Launch Theo Security"
!define MUI_PAGE_CUSTOMFUNCTION_SHOW FinishShow

!macro TheoPages
  !insertmacro MUI_PAGE_LICENSE "PRIVACY_NOTICE.txt"
  !insertmacro MUI_PAGE_INSTFILES
  !insertmacro MUI_PAGE_FINISH
  !insertmacro MUI_UNPAGE_CONFIRM
  !insertmacro MUI_UNPAGE_INSTFILES
  !insertmacro MUI_LANGUAGE "English"

  Function FinishShow
    ${NSD_OnClick} $mui.FinishPage.Run FinishButtonText
    Push 0
    Call FinishButtonText
  FunctionEnd

  Function FinishButtonText
    Pop $0 ; clicked control, unused (empty when called directly)
    ${NSD_GetState} $mui.FinishPage.Run $0
    GetDlgItem $1 $HWNDPARENT 1
    ${If} $0 == ${BST_CHECKED}
      SendMessage $1 ${WM_SETTEXT} 0 "STR:&Launch"
    ${Else}
      SendMessage $1 ${WM_SETTEXT} 0 "STR:&Close"
    ${EndIf}
  FunctionEnd
!macroend
