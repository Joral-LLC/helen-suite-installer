; Helen Suite - Wave 1 Windows installer (Inno Setup 6.3 or later). Builds Helen-Suite-Setup.exe.
;
; Build (CI release job, windows-latest):
;   ISCC.exe /DAppVersion=<x.y.z> /DStageDir=<staged payload folder> installer\windows\helen-suite.iss
; installer\windows\build_release.py stages that payload, checks it against the [Files] layout
; below and writes the release manifest (module digests filled in) that CI passes as
; /DManifestFile=<release manifest>. Without /DManifestFile the repository manifest.json is used.
;
; Per-user install into {localappdata}\Helen with no administrator rights. The only programs
; it runs are the bundled python.exe (isolated mode, through Run-First-Run-Wizard.cmd) and
; cmd.exe for that .cmd file. No other scripting host is used.
; AI vendor CLIs are never bundled; the First-Run Wizard points users to the official installers.
;
; Staged payload layout expected under StageDir (prepared and pinned by CI from manifest.json):
;   runtime\python\          embedded CPython with pinned wheels (python.exe)
;   launcher\                Helen Launcher and Switchbox host, plus mcp_server.py for "helen"
;   ui\                      pre-built UI assets (compiled in CI; no Node.js on user PCs)
;   operating-layer\         shared skills shelf, rules engine and seat sync utility
;   mnemonic-vault\          MnemonicVault client, session hooks and mcp_server.py
;   gut-layer\               GutLayer sidecar and mcp_server.py
;   modules\<module id>\     one folder per Wave 2 module in manifest.json wave2OptionalModules
;
; User data lives in {app}\State (vaults and settings). Uninstall keeps it unless the user
; confirms deletion in the uninstaller, or passes /PURGEUSERDATA to a silent uninstall.

#ifndef AppVersion
  #define AppVersion "0.1.0"
#endif
#ifndef StageDir
  #define StageDir "..\..\build\stage"
#endif
#ifndef OutputDir
  #define OutputDir "..\..\build\installer"
#endif
#ifndef LauncherExe
  #define LauncherExe "HelenLauncher.exe"
#endif
#ifndef ManifestFile
  #define ManifestFile "..\..\manifest.json"
#endif

[Setup]
AppId=HelenSuiteDesktop
AppName=Helen Suite
AppVersion={#AppVersion}
AppVerName=Helen Suite {#AppVersion}
AppPublisher=Helen Suite contributors
DefaultDirName={localappdata}\Helen
DefaultGroupName=Helen Suite
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=commandline
UsedUserAreasWarning=no
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
OutputDir={#OutputDir}
OutputBaseFilename=Helen-Suite-Setup
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
SetupLogging=yes
CloseApplications=yes
RestartApplications=no
UninstallDisplayName=Helen Suite
UninstallDisplayIcon={app}\launcher\{#LauncherExe}
UninstallFilesDir={app}\uninstall
#ifdef SignToolName
SignTool={#SignToolName}
SignedUninstaller=yes
#endif

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Types]
Name: "core"; Description: "Helen Core only (recommended)"
Name: "custom"; Description: "Helen Core plus the optional modules I choose"; Flags: iscustom

[Components]
; Wave 1 Core: always installed and cannot be unticked.
Name: "core"; Description: "Helen Core (Wave 1, always installed)"; Types: core custom; Flags: fixed
Name: "core\desktop_launcher"; Description: "Helen Launcher and Switchbox with the pre-built UI"; Types: core custom; Flags: fixed
Name: "core\operating_layer"; Description: "Shared skills and rules shelf"; Types: core custom; Flags: fixed
Name: "core\mnemonic_vault"; Description: "MnemonicVault memory, hooks and MCP server"; Types: core custom; Flags: fixed
Name: "core\gut_layer"; Description: "GutLayer MCP sidecar"; Types: core custom; Flags: fixed
Name: "core\first_run_wizard"; Description: "First-Run Setup Wizard"; Types: core custom; Flags: fixed
Name: "core\module_manager"; Description: "Optional module manager (add, upgrade or remove Wave 2 modules later)"; Types: core custom; Flags: fixed
Name: "core\python_runtime"; Description: "Embedded Python runtime (private to Helen)"; Types: core custom; Flags: fixed
; Wave 2 optional modules (manifest.json wave2OptionalModules): unticked by default, each one
; selectable on its own. Inno component names cannot start with a digit or contain "-", so the
; manifest id is kept in the description and in the install folder name.
Name: "modules"; Description: "Optional modules (Wave 2)"
Name: "modules\engine_3d"; Description: "3D Render Client Adapter (3d-engine)"; Flags: checkablealone
Name: "modules\engine_2d"; Description: "2D Asset and Vector Adapter (2d-engine)"; Flags: checkablealone
Name: "modules\cad_bridge"; Description: "Parametric CAD MCP Bridge (cad-bridge)"; Flags: checkablealone
Name: "modules\expense_reporter"; Description: "Expense Reporter Helper (expense-reporter)"; Flags: checkablealone
Name: "modules\task_driver"; Description: "Task and Planning Companion (task-driver)"; Flags: checkablealone

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Shortcuts:"; Flags: unchecked

[Dirs]
Name: "{app}\State"; Flags: uninsneveruninstall
Name: "{app}\logs"
Name: "{app}\cache"

[Files]
; Wave 1 Core
Source: "{#StageDir}\runtime\python\*"; DestDir: "{app}\runtime\python"; Components: core\python_runtime; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#StageDir}\launcher\*"; DestDir: "{app}\launcher"; Components: core\desktop_launcher; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#StageDir}\ui\*"; DestDir: "{app}\ui"; Components: core\desktop_launcher; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#StageDir}\operating-layer\*"; DestDir: "{app}\operating-layer"; Components: core\operating_layer; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#StageDir}\mnemonic-vault\*"; DestDir: "{app}\mnemonic-vault"; Components: core\mnemonic_vault; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#StageDir}\gut-layer\*"; DestDir: "{app}\gut-layer"; Components: core\gut_layer; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "first_run_wizard.py"; DestDir: "{app}\wizard"; Components: core\first_run_wizard; Flags: ignoreversion
Source: "Run-First-Run-Wizard.cmd"; DestDir: "{app}\wizard"; Components: core\first_run_wizard; Flags: ignoreversion
; Wave 2 module manager, run later as: runtime\python\python.exe -I -B wizard\module_manager.py list
; It reads {app}\manifest.json and writes only {app}\modules and {app}\State\installed-modules.json.
Source: "module_manager.py"; DestDir: "{app}\wizard"; Components: core\module_manager; Flags: ignoreversion
Source: "{#ManifestFile}"; DestDir: "{app}"; DestName: "manifest.json"; Components: core; Flags: ignoreversion
; Wave 2 optional modules
Source: "{#StageDir}\modules\3d-engine\*"; DestDir: "{app}\modules\3d-engine"; Components: modules\engine_3d; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#StageDir}\modules\2d-engine\*"; DestDir: "{app}\modules\2d-engine"; Components: modules\engine_2d; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#StageDir}\modules\cad-bridge\*"; DestDir: "{app}\modules\cad-bridge"; Components: modules\cad_bridge; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#StageDir}\modules\expense-reporter\*"; DestDir: "{app}\modules\expense-reporter"; Components: modules\expense_reporter; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#StageDir}\modules\task-driver\*"; DestDir: "{app}\modules\task-driver"; Components: modules\task_driver; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{autoprograms}\Helen Suite\Helen"; Filename: "{app}\launcher\{#LauncherExe}"; WorkingDir: "{app}"; Components: core\desktop_launcher
Name: "{autoprograms}\Helen Suite\Helen First-Run Setup"; Filename: "{app}\wizard\Run-First-Run-Wizard.cmd"; Parameters: "--pause-on-exit"; WorkingDir: "{app}\wizard"; Components: core\first_run_wizard
Name: "{autoprograms}\Helen Suite\Uninstall Helen Suite"; Filename: "{uninstallexe}"
Name: "{autodesktop}\Helen"; Filename: "{app}\launcher\{#LauncherExe}"; WorkingDir: "{app}"; Components: core\desktop_launcher; Tasks: desktopicon

[Run]
; Post-install checkbox (ticked by default; skipped for silent installs).
Filename: "{app}\wizard\Run-First-Run-Wizard.cmd"; Parameters: "--pause-on-exit"; WorkingDir: "{app}\wizard"; Description: "Run the Helen First-Run Setup Wizard now"; Flags: postinstall nowait skipifsilent; Components: core\first_run_wizard

[UninstallRun]
; Remove only this install's helen, mnemonic-vault and gut-layer MCP entries from the AI seat
; configs (each file is backed up first). Other servers and settings are left untouched.
Filename: "{app}\wizard\Run-First-Run-Wizard.cmd"; Parameters: "--unwire --non-interactive --install-root ""{app}"""; WorkingDir: "{app}\wizard"; Flags: runhidden waituntilterminated; RunOnceId: "HelenUnwireSeats"

[UninstallDelete]
; Runtime files and caches created after install. {app}\State is deliberately not listed.
Type: filesandordirs; Name: "{app}\runtime"
Type: filesandordirs; Name: "{app}\launcher"
Type: filesandordirs; Name: "{app}\ui"
Type: filesandordirs; Name: "{app}\operating-layer"
Type: filesandordirs; Name: "{app}\mnemonic-vault"
Type: filesandordirs; Name: "{app}\gut-layer"
Type: filesandordirs; Name: "{app}\wizard"
Type: filesandordirs; Name: "{app}\modules"
Type: filesandordirs; Name: "{app}\logs"
Type: filesandordirs; Name: "{app}\cache"
Type: dirifempty; Name: "{app}"

[Code]
const
  PurgeSwitch = '/PURGEUSERDATA';

var
  PurgeUserData: Boolean;

function CommandLineHas(const Switch: String): Boolean;
var
  I: Integer;
begin
  Result := False;
  for I := 1 to ParamCount do
    if CompareText(ParamStr(I), Switch) = 0 then
    begin
      Result := True;
      Exit;
    end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  StateDir: String;
begin
  StateDir := ExpandConstant('{app}\State');
  if CurUninstallStep = usUninstall then
  begin
    { User data is kept unless deletion is confirmed: Yes in the dialog, or /PURGEUSERDATA. }
    PurgeUserData := CommandLineHas(PurgeSwitch);
    if (not PurgeUserData) and (not UninstallSilent) and DirExists(StateDir) then
      PurgeUserData := MsgBox('Helen keeps your vaults and settings in:' + #13#10 + StateDir + #13#10#13#10 +
        'Delete them as well? This cannot be undone.' + #13#10 +
        'Choose No to keep them for a later reinstall (recommended).',
        mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES;
  end
  else if CurUninstallStep = usPostUninstall then
  begin
    if PurgeUserData and DirExists(StateDir) then
    begin
      if not DelTree(StateDir, True, True, True) then
        Log('Could not delete ' + StateDir);
    end;
    RemoveDir(ExpandConstant('{app}'));
  end;
end;
