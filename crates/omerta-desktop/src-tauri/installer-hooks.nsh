; Extra details for the NSIS installer that Tauri generates.

VIAddVersionKey "CompanyName" "FranciscoFdez05"

!macro NSIS_HOOK_POSTINSTALL
  WriteRegStr SHCTX "${UNINSTKEY}" "HelpLink" "https://github.com/FranciscoFdez05/omerta/issues"
!macroend
