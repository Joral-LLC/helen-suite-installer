; Helen Suite - Wave 1 Windows installer (Inno Setup 6.3 or later). Builds Helen-Suite-Setup.exe.
;
; Build (CI release job, windows-latest):
;   ISCC.exe /DAppVersion=<x.y.z> /DStageDir=<staged payload folder> installer\windows\helen-suite.iss
; installer\windows\build_release.py stages that payload, checks it against the [Files] layout
; below and writes the release manifest (module digests filled in) that CI passes as
; /DManifestFile=<release manifest>. Without /DManifestFile the repository manifest.json is used.
;
; Per-user install into {localappdata}\Helen\Suite with no administrator rights (no command-line
; override to an all-users install). Every file under {app} is therefore writable by the user, so
; setup, repair and uninstall share one check (ElevationAllowed below): an administrator token may
; run the .cmd and .py files there only when {app} is strictly inside that token's own
; {localappdata} or {userappdata} folder (never %USERPROFILE%, which runas /env can pass in) and
; no folder from that root down to {app} is a link, junction or other reparse point. Any other
; elevated run is refused before a file is copied or run. The only programs it runs are the bundled
; runtime\python\python.exe in isolated mode (-I -B), started directly for module_manager.py and
; through cmd.exe for Run-First-Run-Wizard.cmd. No other Python or scripting host is used, and
; both scripts get --install-root "{app}" so they never guess the install folder.
; AI vendor CLIs are never bundled; the First-Run Wizard points users to the official installers.
;
; Staged payload layout expected under StageDir (prepared and pinned by CI from manifest.json):
;   runtime\python\          embedded CPython with pinned wheels (python.exe)
;   launcher\                Helen Launcher and Switchbox host, plus mcp_server.py (MCP server key "helen")
;   ui\                      pre-built UI assets (compiled in CI; no Node.js on user PCs)
;   operating-layer\         shared skills shelf, rules engine and seat sync utility
;   mnemonic-vault\          MnemonicVault client, session hooks and mcp_server.py (MCP server key "mnemonic")
;   gut-layer\               GutLayer sidecar and mcp_server.py (MCP server key "gut")
;   suite-payload\           the versioned Helen Suite payload (helen.suite.descriptor/1): descriptor.json,
;                            helen-suite.cat (signed Windows catalog over the descriptor and every file)
;                            and the files the descriptor inventories, built and signed upstream. Setup
;                            never keeps a flat copy of it: see "Versioned layout" below.
; The install folders keep their component names; the First-Run Wizard wires the short MCP server
; keys helen, mnemonic and gut (first_run_wizard.py MCP_ENTRYPOINTS).
;
; The default folder is {localappdata}\Helen\Suite, not {localappdata}\Helen, because a standalone
; Helen Launcher install keeps its own files in {localappdata}\Helen\Launcher. Windows folder names
; ignore case, so if the user picks {localappdata}\Helen by hand, {app}\launcher is that same
; Launcher folder. PrepareToInstall refuses to install over such a folder unless it carries a Helen
; Suite ownership marker ({app}\.helen-suite-owned, written during install and removed on
; uninstall, or the launcher folder's own .helen-owned marker).
;   modules\<module id>\     one folder per Wave 2 module in manifest.json wave2OptionalModules
;
; User data lives in {app}\State (vaults and settings). Uninstall keeps it unless the user
; confirms deletion in the uninstaller, or passes /PURGEUSERDATA to a silent uninstall.
;
; Versioned layout shared with the Monday updater (StagingControl tools/monday_updater.py):
;   versions\<major.minor.patch>\  immutable copy of suite-payload, hash- and catalog-verified
;   .staging\                      same-volume staging, never launched
;   State\updater\current.json     the only active pointer {"version", "catalog_sha256"}
; Setup fails closed in three steps, silent installs included:
;   1. PrepareToInstall, before any file is copied: VerifyCandidatePayload extracts the candidate
;      payload, the bundled runtime and the stable launcher to Setup's private {tmp} folder and runs
;      "helen_suite_launcher.py verify --smoke". A missing payload, a refused descriptor, inventory,
;      catalog or signer check, or a failed smoke run stops Setup there (exit code 7); nothing in
;      {app} has changed, so a prior installation stays exactly as it was.
;   2. The copy: the payload goes only to {app}\.staging\setup-payload, an installer-owned staging
;      folder on the install volume (deleteafterinstall). Helen-Suite.cmd is the last [Files] entry;
;      its AfterInstall runs SeedSuiteVersion: "helen_suite_launcher.py seed --smoke" verifies the
;      staged payload again, smoke-runs the candidate from its .staging copy, promotes it to
;      versions\<version> by a same-volume rename and only then writes current.json atomically. A
;      non-zero exit raises, so Setup aborts and rolls back with a non-zero exit code; seed never
;      writes current.json on failure, so the previously active version is still the one launched.
;   3. ssPostInstall deletes {app}\.staging\setup-payload. No permanent {app}\suite-payload exists.
; With /DPublisherPin=<SPKI SHA-256> (every signed release build; /DReleaseBuild refuses to compile
; without it) both steps pass --release --publisher-pin, so the catalog signer and membership are
; checked as well; only explicit smoke and local builds seed hash-only. A valid current.json that
; points at a newer installed version (the updater moved it on) is kept on repair or reinstall
; after its descriptor, hashes and signer verify again. The Start Menu and desktop shortcuts start
; launcher\helen_suite_launcher.py launch, which follows current.json on every start; with no
; pointer yet it starts launcher\{#LauncherExe}.
; Setup never writes %ProgramData%\Helen\Suite\updater-enrollment.json: updater enrollment is
; owned by an administrator or MDM, and an unenrolled user installs and launches normally.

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
#ifdef ReleaseBuild
  #ifndef PublisherPin
    #error A release build needs /DPublisherPin=<SPKI SHA-256>: public Setup never seeds hash-only.
  #endif
#endif

[Setup]
AppId=HelenSuiteDesktop
AppName=Helen Suite
AppVersion={#AppVersion}
AppVerName=Helen Suite {#AppVersion}
AppPublisher=Helen Suite contributors
DefaultDirName={localappdata}\Helen\Suite
DefaultGroupName=Helen Suite
LicenseFile=..\..\LICENSE
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
UsedUserAreasWarning=no
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
; Windows 10 version 1709 (build 16299) or later: the updater swaps State\updater\current.json
; with SetFileInformationByHandle(FileRenameInfoEx) POSIX semantics, which that build added
; (helen_suite_launcher.py MIN_UPDATER_BUILD). The launcher's platform check also reports a
; non-NTFS install folder as unsupported for updates.
MinVersion=10.0.16299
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
; Versioned payload: staged only in the installer-owned {app}\.staging\setup-payload (same volume as
; versions), promoted to versions\<version> by SeedSuiteVersion and deleted after install.
Source: "{#StageDir}\suite-payload\*"; DestDir: "{app}\.staging\setup-payload"; Components: core\desktop_launcher; Flags: ignoreversion recursesubdirs createallsubdirs deleteafterinstall
; Pre-commit check only: PrepareToInstall extracts these to Setup's private {tmp} folder and runs
; "helen_suite_launcher.py verify --smoke" before any file reaches {app}. Never installed.
Source: "{#StageDir}\runtime\python\*"; DestDir: "{tmp}\helen-verify\runtime\python"; Flags: dontcopy recursesubdirs createallsubdirs
Source: "{#StageDir}\suite-payload\*"; DestDir: "{tmp}\helen-verify\suite-payload"; Flags: dontcopy recursesubdirs createallsubdirs
Source: "helen_suite_launcher.py"; DestDir: "{tmp}\helen-verify\launcher"; Flags: dontcopy
Source: "helen_trust.py"; DestDir: "{tmp}\helen-verify\launcher"; Flags: dontcopy
Source: "first_run_wizard.py"; DestDir: "{app}\wizard"; Components: core\first_run_wizard; Flags: ignoreversion
Source: "Run-First-Run-Wizard.cmd"; DestDir: "{app}\wizard"; Components: core\first_run_wizard; Flags: ignoreversion
; Private-access boundary (helen.entitlements/1), 127.0.0.1-only relay guard and signature acceptance.
; The wizard loads helen_entitlements.py from its own folder before it applies any private Org Pack.
Source: "helen_entitlements.py"; DestDir: "{app}\wizard"; Components: core\first_run_wizard; Flags: ignoreversion
Source: "loopback_relay.py"; DestDir: "{app}\wizard"; Components: core\first_run_wizard; Flags: ignoreversion
Source: "helen_trust.py"; DestDir: "{app}\wizard"; Components: core\first_run_wizard; Flags: ignoreversion
; Stable entry point: shortcuts and the updater's post-switch health check reach the active version
; only through this file, which follows State\updater\current.json on every run.
Source: "helen_suite_launcher.py"; DestDir: "{app}\launcher"; Components: core\desktop_launcher; Flags: ignoreversion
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
; Last entry, always installed: {app}\Helen-Suite.cmd runs launcher\helen_suite_launcher.py on the
; bundled runtime with the caller's arguments (same contract as the W2 reference tools\Helen-Suite.cmd).
; The Monday updater's post-switch health check enters here; helen_trust.py for signed seeding is
; found in {app}\wizard. Its AfterInstall seeds and activates the version only once the runtime, the
; stable launcher and this file are all in place, so a partial copy never activates a version.
Source: "Helen-Suite.cmd"; DestDir: "{app}"; Components: core\desktop_launcher; Flags: ignoreversion; AfterInstall: SeedSuiteVersion

[Icons]
; Both Helen shortcuts start the stable launcher (no console: pythonw.exe), never a version folder.
Name: "{autoprograms}\Helen Suite\Helen"; Filename: "{app}\runtime\python\pythonw.exe"; Parameters: "-I -B ""{app}\launcher\helen_suite_launcher.py"" launch --install-root ""{app}"" --base-entry launcher/{#LauncherExe}"; WorkingDir: "{app}"; IconFilename: "{app}\launcher\{#LauncherExe}"; Components: core\desktop_launcher
Name: "{autoprograms}\Helen Suite\Helen First-Run Setup"; Filename: "{app}\wizard\Run-First-Run-Wizard.cmd"; Parameters: "--pause-on-exit --install-root ""{app}"""; WorkingDir: "{app}\wizard"; Components: core\first_run_wizard
Name: "{autoprograms}\Helen Suite\Uninstall Helen Suite"; Filename: "{uninstallexe}"
Name: "{autodesktop}\Helen"; Filename: "{app}\runtime\python\pythonw.exe"; Parameters: "-I -B ""{app}\launcher\helen_suite_launcher.py"" launch --install-root ""{app}"" --base-entry launcher/{#LauncherExe}"; WorkingDir: "{app}"; IconFilename: "{app}\launcher\{#LauncherExe}"; Components: core\desktop_launcher; Tasks: desktopicon

[Run]
; Record each optional module this setup copied in {app}\State\installed-modules.json, with the
; manifest's SHA-256 and the tree on disk, so module_manager.py can upgrade, check and remove it.
; module_manager.py adopts a folder only when it is tracked already or holds the .helen-owned
; marker CurStepChanged writes into a module folder this setup creates, before any file is copied.
; A module folder that was there before (it may hold the user's own files) stays untracked, so
; uninstall never deletes it.
Filename: "{app}\runtime\python\python.exe"; Parameters: "-I -B ""{app}\wizard\module_manager.py"" register-bundled --install-root ""{app}"" --module 3d-engine"; WorkingDir: "{app}"; StatusMsg: "Registering optional module 3d-engine..."; Flags: runhidden waituntilterminated logoutput; Components: modules\engine_3d
Filename: "{app}\runtime\python\python.exe"; Parameters: "-I -B ""{app}\wizard\module_manager.py"" register-bundled --install-root ""{app}"" --module 2d-engine"; WorkingDir: "{app}"; StatusMsg: "Registering optional module 2d-engine..."; Flags: runhidden waituntilterminated logoutput; Components: modules\engine_2d
Filename: "{app}\runtime\python\python.exe"; Parameters: "-I -B ""{app}\wizard\module_manager.py"" register-bundled --install-root ""{app}"" --module cad-bridge"; WorkingDir: "{app}"; StatusMsg: "Registering optional module cad-bridge..."; Flags: runhidden waituntilterminated logoutput; Components: modules\cad_bridge
Filename: "{app}\runtime\python\python.exe"; Parameters: "-I -B ""{app}\wizard\module_manager.py"" register-bundled --install-root ""{app}"" --module expense-reporter"; WorkingDir: "{app}"; StatusMsg: "Registering optional module expense-reporter..."; Flags: runhidden waituntilterminated logoutput; Components: modules\expense_reporter
Filename: "{app}\runtime\python\python.exe"; Parameters: "-I -B ""{app}\wizard\module_manager.py"" register-bundled --install-root ""{app}"" --module task-driver"; WorkingDir: "{app}"; StatusMsg: "Registering optional module task-driver..."; Flags: runhidden waituntilterminated logoutput; Components: modules\task_driver
; Post-install checkbox (ticked by default; skipped for silent installs).
Filename: "{app}\wizard\Run-First-Run-Wizard.cmd"; Parameters: "--pause-on-exit --install-root ""{app}"""; WorkingDir: "{app}\wizard"; Description: "Run the Helen First-Run Setup Wizard now"; Flags: postinstall nowait skipifsilent; Components: core\first_run_wizard

[UninstallRun]
; Remove only this install's helen, mnemonic and gut MCP entries (and its own entries under the
; alpha keys mnemonic-vault and gut-layer) from the AI seat configs, Claude Code project maps
; included (each file is backed up first). Other servers and settings are left untouched.
; Both run, and finish, before any file is removed.
Filename: "{app}\wizard\Run-First-Run-Wizard.cmd"; Parameters: "--unwire --non-interactive --install-root ""{app}"""; WorkingDir: "{app}\wizard"; Flags: runhidden waituntilterminated skipifdoesntexist; RunOnceId: "HelenUnwireSeats"
; Remove every optional module module_manager.py tracks (bundled or added later) and its own work
; folders. Untracked folders under {app}\modules are left alone.
Filename: "{app}\runtime\python\python.exe"; Parameters: "-I -B ""{app}\wizard\module_manager.py"" remove-all --install-root ""{app}"""; WorkingDir: "{app}"; Flags: runhidden waituntilterminated skipifdoesntexist logoutput; RunOnceId: "HelenRemoveModules"

[UninstallDelete]
; Only empty folders are removed here; nothing is deleted recursively. The files this setup
; copied are removed from its own uninstall log, tracked modules by module_manager.py remove-all
; above, and a folder this setup created (it holds a .helen-owned marker) is deleted by the
; Pascal code below. A folder that existed before Helen was installed, and {app}\State unless
; the user confirms, are never emptied.
Type: dirifempty; Name: "{app}\runtime"
Type: dirifempty; Name: "{app}\launcher"
Type: dirifempty; Name: "{app}\ui"
Type: dirifempty; Name: "{app}\operating-layer"
Type: dirifempty; Name: "{app}\mnemonic-vault"
Type: dirifempty; Name: "{app}\gut-layer"
Type: dirifempty; Name: "{app}\versions"
Type: dirifempty; Name: "{app}\.staging"
Type: dirifempty; Name: "{app}\wizard"
Type: dirifempty; Name: "{app}\modules"
Type: dirifempty; Name: "{app}\logs"
Type: dirifempty; Name: "{app}\cache"
Type: dirifempty; Name: "{app}"

[Code]
const
  PurgeSwitch = '/PURGEUSERDATA';
  OwnerMarker = '.helen-owned';
  SuiteOwnerMarker = '.helen-suite-owned';
  OwnedFolderCount = 11;
  SeedExitOk = 0;
  SeedFailedExitCode = 70; { helen_suite_launcher.py LAUNCHER_FAILURE }
  SetupPayloadDir = '.staging\setup-payload';
  LegacyPayloadDir = 'suite-payload';
  ModuleCount = 5;
  ReparsePointAttribute = $00000400;
  InvalidFileAttributes = -1; { INVALID_FILE_ATTRIBUTES ($FFFFFFFF) read as a signed Integer }
  ErrorFileNotFound = 2;
  ErrorPathNotFound = 3;
  ErrorNoMoreFiles = 18;
  InvalidHandleValue = -1; { INVALID_HANDLE_VALUE read as a signed Integer }
  FindDataChars = 320; { WIN32_FIND_DATAW needs 592 bytes; 320 UTF-16 characters hold 640 }
  FindNameFirstChar = 23; { cFileName starts at byte offset 44, the 23rd UTF-16 character }
  FindNameMaxChars = 260; { cFileName holds MAX_PATH (260) UTF-16 characters }
  FolderEmpty = 0;
  FolderNotEmpty = 1;
  FolderUnlistable = 2;

var
  PurgeUserData: Boolean;
  SeedFailed: Boolean;
  FolderForeign: array of Boolean;

{ Win32 GetFileAttributesW. The DWORD result is read as a signed Integer, so failure is -1. }
function GetFileAttributesW(lpFileName: String): Integer;
  external 'GetFileAttributesW@kernel32.dll stdcall';

{ Win32 FindFirstFileW, FindNextFileW and FindClose, used to list a folder and learn why a listing
  failed: the built-in FindFirst and FindNext return False both for "no more entries" and for an
  error Windows reports, and do not say which. lpFindFileData is a String buffer the caller sizes
  with SetLength first. The handle is read as a signed Integer, so failure is -1; after a failed
  call DLLGetLastError holds the Windows error code. }
function FindFirstFileW(lpFileName: String; lpFindFileData: String): Integer;
  external 'FindFirstFileW@kernel32.dll stdcall';
function FindNextFileW(hFindFile: Integer; lpFindFileData: String): Boolean;
  external 'FindNextFileW@kernel32.dll stdcall';
function FindCloseHandle(hFindFile: Integer): Boolean;
  external 'FindClose@kernel32.dll stdcall';

{ Top-level folders this setup creates and may delete again on uninstall. modules is not listed:
  module_manager.py remove-all owns it. State is not listed: it is deleted only on request. }
function OwnedFolder(I: Integer): String;
begin
  case I of
    0: Result := 'runtime';
    1: Result := 'launcher';
    2: Result := 'ui';
    3: Result := 'operating-layer';
    4: Result := 'mnemonic-vault';
    5: Result := 'gut-layer';
    6: Result := 'wizard';
    7: Result := 'logs';
    8: Result := 'cache';
    9: Result := 'versions';
    10: Result := '.staging';
  else
    Result := '';
  end;
end;

{ Wave 2 module folders under the install folder's modules folder, and the component that copies
  each one ([Files]). }
function ModuleId(I: Integer): String;
begin
  case I of
    0: Result := '3d-engine';
    1: Result := '2d-engine';
    2: Result := 'cad-bridge';
    3: Result := 'expense-reporter';
    4: Result := 'task-driver';
  else
    Result := '';
  end;
end;

function ModuleComponent(I: Integer): String;
begin
  case I of
    0: Result := 'modules\engine_3d';
    1: Result := 'modules\engine_2d';
    2: Result := 'modules\cad_bridge';
    3: Result := 'modules\expense_reporter';
    4: Result := 'modules\task_driver';
  else
    Result := '';
  end;
end;

{ Lower-case absolute folder path with forward slashes turned round and exactly one trailing
  backslash, so a plain prefix test is also a path-boundary test. }
function NormalizedFolder(const Path: String): String;
begin
  Result := Trim(Path);
  if Result = '' then
    Exit;
  StringChangeEx(Result, '/', '\', True);
  Result := AddBackslash(Lowercase(ExpandFileName(Result)));
end;

{ True only when Path is strictly below Root: never Root itself, and never a sibling that merely
  starts with the same letters (a profile folder named Admin2 is not inside one named Admin). }
function IsStrictlyInside(const Path, Root: String): Boolean;
var
  P, R: String;
begin
  Result := False;
  P := NormalizedFolder(Path);
  R := NormalizedFolder(Root);
  if (P = '') or (R = '') then
    Exit;
  Result := (Length(P) > Length(R)) and (Copy(P, 1, Length(R)) = R);
end;

{ The folder of this process's own account that Dir is strictly inside: the localappdata or the
  userappdata constant. Windows resolves both from the process token. %USERPROFILE% is never used:
  it is only an environment variable, and runas /env passes in another account's value. '' when
  Dir is inside neither. }
function OwnProfileRoot(const Dir: String): String;
begin
  Result := '';
  if IsStrictlyInside(Dir, ExpandConstant('{localappdata}')) then
    Result := ExpandConstant('{localappdata}')
  else if IsStrictlyInside(Dir, ExpandConstant('{userappdata}')) then
    Result := ExpandConstant('{userappdata}');
end;

{ True when Path, Root or any folder between them is a symbolic link, junction or other reparse
  point, read with GetFileAttributesW on each one. A folder that does not exist yet (a new install
  folder) is skipped; any other failure to read the attributes counts as a reparse point, so the
  check fails closed. Path must be strictly inside Root (OwnProfileRoot). }
function ReparsePointOnPath(const Root, Path: String): Boolean;
var
  Current, Parent, Stop: String;
  Attrs, LastError: Integer;
begin
  Result := True;
  Stop := NormalizedFolder(Root);
  Current := Trim(Path);
  StringChangeEx(Current, '/', '\', True);
  Current := RemoveBackslashUnlessRoot(ExpandFileName(Current));
  while True do
  begin
    Attrs := GetFileAttributesW(Current);
    if Attrs = InvalidFileAttributes then
    begin
      LastError := DLLGetLastError();
      if (LastError <> ErrorFileNotFound) and (LastError <> ErrorPathNotFound) then
      begin
        Log('Cannot read the attributes of ' + Current + ' (error ' + IntToStr(LastError) + ').');
        Exit;
      end;
    end
    else if (Attrs and ReparsePointAttribute) <> 0 then
    begin
      Log(Current + ' is a symbolic link, junction or other reparse point.');
      Exit;
    end;
    if NormalizedFolder(Current) = Stop then
      Break;
    Parent := ExtractFileDir(Current);
    if (Parent = Current) or (Length(NormalizedFolder(Parent)) < Length(Stop)) then
    begin
      Log(Path + ' is not below ' + Root + '.');
      Exit;
    end;
    Current := Parent;
  end;
  Result := False;
end;

{ Setup, repair and uninstall run the .cmd and .py files under the install folder, which a per-user
  install leaves writable by its user. A process with an administrator token may do that only
  when the folder is strictly inside that token's own localappdata or userappdata folder (an
  always-elevated account such as the built-in Administrator, a PC with UAC off, or Windows
  Sandbox): that account can already change those files, so nothing is gained. The folder, the
  root and every folder between them must also be real folders: a link or junction could point
  the run at another user's files. Any other folder (another user's profile or a shared folder
  users can write) would let a standard user's files run as administrator, so it is refused.
  A process without an administrator token is never refused here. }
function ElevationAllowed(const Dir, Action: String): Boolean;
var
  Root: String;
begin
  Result := True;
  if not (IsAdmin or IsAdminInstallMode) then
    Exit;
  Result := False;
  Root := OwnProfileRoot(Dir);
  if Root = '' then
  begin
    Log('Refused: the ' + Action + ' is running with administrator rights, but ' + Dir +
      ' is outside this account''s own AppData folders, so a standard user could change the files it runs.');
    Exit;
  end;
  if ReparsePointOnPath(Root, Dir) then
  begin
    Log('Refused: the ' + Action + ' is running with administrator rights, and a folder from ' + Root +
      ' down to ' + Dir + ' is a link, junction or other reparse point, or cannot be checked.');
    Exit;
  end;
  Log('Elevated ' + Action + ' allowed: ' + Dir + ' is a real folder inside ' + Root + '.');
  Result := True;
end;

function ElevationRefusal(const Dir, Action: String): String;
begin
  Result := 'Helen Suite installs for one Windows user in that user''s own AppData folder.' + #13#10 +
    'This ' + Action + ' is running with administrator rights for a folder outside this ' +
    'account''s own AppData folders, or one reached through a link or junction:' + #13#10 + Dir + #13#10#13#10 +
    'Run it from that user''s own Windows session, without "Run as administrator".';
end;

{ True for a symbolic link, junction or other reparse point. Helen never deletes or installs through one. }
function IsReparsePoint(const Path: String): Boolean;
var
  Rec: TFindRec;
begin
  Result := False;
  if FindFirst(Path, Rec) then
  begin
    Result := (Rec.Attributes and ReparsePointAttribute) <> 0;
    FindClose(Rec);
  end;
end;

{ The cFileName field of a WIN32_FIND_DATAW buffer filled by FindFirstFileW or FindNextFileW: up
  to FindNameMaxChars UTF-16 characters from character FindNameFirstChar, ending at the first #0
  character. A buffer shorter than the field is read only up to its own length. }
function ExtractFindFileName(const Data: String): String;
var
  I, Last: Integer;
begin
  Result := '';
  Last := FindNameFirstChar + FindNameMaxChars - 1;
  if Last > Length(Data) then
    Last := Length(Data);
  for I := FindNameFirstChar to Last do
  begin
    if Data[I] = #0 then
      Exit;
    Result := Result + Data[I];
  end;
end;

{ FolderNotEmpty when Dir holds at least one file or folder of any kind (hidden and system ones
  included), not counting the . and .. entries; FolderEmpty when it holds none. A listing that
  fails is empty only for ERROR_FILE_NOT_FOUND (2) from FindFirstFileW, or ERROR_NO_MORE_FILES
  (18) from FindFirstFileW or FindNextFileW. Any other error, such as ERROR_ACCESS_DENIED (5), at
  the first entry or after the . and .. entries, is FolderUnlistable: Setup cannot tell what the
  folder holds, so it never treats it as empty. }
function FolderEntryState(const Dir: String): Integer;
var
  Data, Name: String;
  Handle, LastError: Integer;
  More: Boolean;
begin
  Result := FolderEmpty;
  SetLength(Data, FindDataChars);
  Handle := FindFirstFileW(AddBackslash(Dir) + '*', Data);
  if Handle = InvalidHandleValue then
  begin
    LastError := DLLGetLastError();
    if (LastError <> ErrorFileNotFound) and (LastError <> ErrorNoMoreFiles) then
    begin
      Log('Cannot list ' + Dir + ' (error ' + IntToStr(LastError) + ').');
      Result := FolderUnlistable;
    end;
    Exit;
  end;
  try
    More := True;
    while More and (Result = FolderEmpty) do
    begin
      Name := ExtractFindFileName(Data);
      if (Name <> '.') and (Name <> '..') then
        Result := FolderNotEmpty
      else if not FindNextFileW(Handle, Data) then
      begin
        LastError := DLLGetLastError();
        More := False;
        if LastError <> ErrorNoMoreFiles then
        begin
          Log('Cannot list ' + Dir + ' after its first entries (error ' + IntToStr(LastError) + ').');
          Result := FolderUnlistable;
        end;
      end;
    end;
  finally
    FindCloseHandle(Handle);
  end;
end;

{ True for a marker file that is a real file: not a folder, link or junction. }
function MarkerPresent(const Path: String): Boolean;
begin
  Result := FileExists(Path) and (not IsReparsePoint(Path));
end;

{ " --release --publisher-pin <hex>" when CI built a signed release (/DPublisherPin=<SPKI SHA-256>):
  the catalog signature, publisher pin, membership and leaf certificate dates (helen_trust.py) and
  the release descriptor rules are then required, and a missing pin, catalog or signer fails closed.
  Only explicit smoke and local builds (no /DPublisherPin, and so no /DReleaseBuild) seed hash-only. }
function PublisherPinArgs(): String;
begin
#ifdef PublisherPin
  Result := ' --release --publisher-pin {#PublisherPin}';
#else
  Result := '';
#endif
end;

{ Extracts the dontcopy files whose destination matches Pattern into Setup's private temporary
  folder; False when none matched or the extraction failed. }
function ExtractVerifyFiles(const Pattern: String): Boolean;
begin
  Result := False;
  try
    Result := ExtractTemporaryFiles(Pattern) > 0;
  except
    Log('Could not extract ' + Pattern + ': ' + GetExceptionMessage());
  end;
  if not Result then
    Log('Nothing extracted for ' + Pattern + '.');
end;

{ Pre-commit check, before any file is copied into the install folder: the candidate payload, the
  bundled runtime and the stable launcher are extracted to the helen-verify folder in Setup's
  private temporary folder, and "helen_suite_launcher.py verify --smoke" checks the descriptor (smoke_args ["--smoke"],
  health_args ["--health"] for a release), the exact inventory, the catalog SHA-256 and, for a
  signed release, the catalog signer, then smoke-runs the candidate. Returns '' to go ahead, or the
  refusal: PrepareToInstall then stops Setup with exit code 7, silent installs included, and a
  prior installation is left exactly as it was. }
function VerifyCandidatePayload(): String;
var
  Verify, Python, Params: String;
  ResultCode: Integer;
begin
  Result := '';
  Verify := ExpandConstant('{tmp}\helen-verify');
  if not (ExtractVerifyFiles('{tmp}\helen-verify\runtime\python\*') and
          ExtractVerifyFiles('{tmp}\helen-verify\suite-payload\*') and
          ExtractVerifyFiles('{tmp}\helen-verify\launcher\*')) then
  begin
    Result := 'Helen Suite Setup cannot find its versioned payload (suite-payload) or the runtime needed to ' +
      'check it. Setup stopped before copying any file; nothing was changed.';
    Exit;
  end;
  Python := Verify + '\runtime\python\python.exe';
  Params := '-I -B "' + Verify + '\launcher\helen_suite_launcher.py" verify --payload "' + Verify +
    '\suite-payload" --smoke --python "' + Python + '"' + PublisherPinArgs();
  if not Exec(Python, Params, Verify, SW_HIDE, ewWaitUntilTerminated, ResultCode) then
  begin
    Log('Could not start the payload check: ' + SysErrorMessage(ResultCode));
    ResultCode := -1;
  end;
  if ResultCode <> SeedExitOk then
  begin
    Log('helen_suite_launcher.py verify exited with ' + IntToStr(ResultCode));
    Result := 'Helen Suite Setup could not verify its versioned payload (code ' + IntToStr(ResultCode) + '): ' +
      'the descriptor, file hashes, catalog signature or smoke check failed. Setup stopped before copying ' +
      'any file; an existing Helen Suite installation was not changed. Details are in the setup log.';
  end
  else
    Log('Candidate payload verified and smoke-tested before install.');
end;

{ The launcher folder under the install folder is the same folder as a Launcher folder another
  install left there, because Windows folder names ignore case. Setup copies into it only when it
  is missing or empty, or when a Helen Suite marker shows this suite owns it: the install folder's
  SuiteOwnerMarker (a repair or upgrade) or the launcher folder's own OwnerMarker. A link or
  junction there is always refused, and so is a folder Setup cannot list (FolderUnlistable), which
  never counts as empty. Returns '' to go ahead, or the refusal shown to the user. }
function LauncherCollisionRefusal(): String;
var
  App, Launcher: String;
  Listing: Integer;
begin
  Result := '';
  App := ExpandConstant('{app}');
  Launcher := App + '\launcher';
  if IsReparsePoint(Launcher) then
  begin
    Log('Refused: ' + Launcher + ' is a symbolic link, junction or other reparse point.');
    Result := 'Helen Suite cannot be installed into this folder:' + #13#10 + App + #13#10#13#10 +
      'Its launcher folder is a symbolic link, junction or other reparse point:' + #13#10 + Launcher + #13#10#13#10 +
      'Helen Suite never installs through a link. Choose another folder, or replace the link with a real ' +
      'folder, then run Setup again.';
    Exit;
  end;
  if FileExists(Launcher) then
  begin
    Log('Refused: ' + Launcher + ' is a file, not a folder.');
    Result := 'Helen Suite cannot be installed into this folder:' + #13#10 + App + #13#10#13#10 +
      'It holds a file named launcher where Helen Suite needs its launcher folder:' + #13#10 + Launcher + #13#10#13#10 +
      'Choose another folder, or move that file away, then run Setup again.';
    Exit;
  end;
  if not DirExists(Launcher) then
    Exit;
  if MarkerPresent(App + '\' + SuiteOwnerMarker) or MarkerPresent(Launcher + '\' + OwnerMarker) then
  begin
    Log('Repair or upgrade: ' + Launcher + ' belongs to Helen Suite.');
    Exit;
  end;
  Listing := FolderEntryState(Launcher);
  if Listing = FolderUnlistable then
  begin
    Log('Refused: ' + Launcher + ' cannot be listed, so Setup cannot tell whether it is empty.');
    Result := 'Helen Suite cannot be installed into this folder:' + #13#10 + App + #13#10#13#10 +
      'Setup cannot read the contents of its launcher folder, so it cannot tell whether another install ' +
      'left files there:' + #13#10 + Launcher + #13#10#13#10 +
      'Make sure your Windows account can open that folder, or choose another install folder, then run ' +
      'Setup again.';
    Exit;
  end;
  if Listing = FolderNotEmpty then
  begin
    Log('Refused: ' + Launcher + ' holds files that Helen Suite did not install.');
    Result := 'Helen Suite cannot be installed into this folder:' + #13#10 + App + #13#10#13#10 +
      'It already holds a launcher folder that Helen Suite did not create, for example from a standalone ' +
      'Helen Launcher install:' + #13#10 + Launcher + #13#10#13#10 +
      'Windows folder names ignore case, so Setup would overwrite that launcher. Helen Suite never overwrites ' +
      'an existing non-Suite launcher folder.' + #13#10#13#10 +
      'Choose another install folder, or migrate or uninstall the standalone launcher first, then run Setup again.';
  end;
end;

{ Install and repair: the install folder is known here, after the folder page, also when silent.
  The elevation check runs first, then the launcher folder check, then the candidate payload check. }
function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  Result := '';
  if not ElevationAllowed(ExpandConstant('{app}'), 'setup') then
    Result := ElevationRefusal(ExpandConstant('{app}'), 'setup')
  else
    Result := LauncherCollisionRefusal();
  if Result = '' then
    Result := VerifyCandidatePayload();
end;

function InitializeUninstall(): Boolean;
begin
  Result := True;
  if not ElevationAllowed(ExpandConstant('{app}'), 'uninstall') then
  begin
    if not UninstallSilent then
      MsgBox(ElevationRefusal(ExpandConstant('{app}'), 'uninstall'), mbError, MB_OK);
    Result := False;
  end;
end;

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

{ Before any file is copied: a ticked module whose folder does not exist yet is created here with
  the ownership marker, so module_manager.py register-bundled knows every file in it came from this
  setup. An existing module folder is never marked (it is either tracked already, or it may hold
  the user's own files and must stay untracked). }
procedure MarkNewModuleFolders();
var
  I: Integer;
  Modules, Dir: String;
begin
  Modules := ExpandConstant('{app}\modules');
  if DirExists(Modules) and IsReparsePoint(Modules) then
  begin
    Log('Left ' + Modules + ' unmarked: it is a link or junction');
    Exit;
  end;
  for I := 0 to ModuleCount - 1 do
    if WizardIsComponentSelected(ModuleComponent(I)) then
    begin
      Dir := Modules + '\' + ModuleId(I);
      if not DirExists(Dir) and not FileExists(Dir) then
      begin
        if not ForceDirectories(Dir) then
          Log('Could not create ' + Dir)
        else if not SaveStringToFile(Dir + '\' + OwnerMarker,
          'Created by Helen Suite Setup for this module. Uninstalling Helen Suite deletes this folder.' + #13#10, False) then
          Log('Could not mark ' + Dir);
      end;
    end;
end;

{ AfterInstall of the last [Files] entry (Helen-Suite.cmd), so the runtime, the stable launcher and
  Helen-Suite.cmd are all in place first: "helen_suite_launcher.py seed --smoke" verifies the staged
  .staging\setup-payload copy in the install folder again, smoke-runs the candidate from its .staging copy, promotes it to
  versions\<version> by a same-volume rename and only then writes State\updater\current.json
  atomically (a valid pointer to a newer installed version is kept after it verifies again). Any
  non-zero exit raises an exception: Setup aborts and rolls back with a non-zero exit code, silent
  installs included. seed never writes current.json on failure, so the previously active version
  is still the one the stable launcher starts. }
procedure SeedSuiteVersion();
var
  App, Python, Params: String;
  ResultCode: Integer;
begin
  App := ExpandConstant('{app}');
  Python := App + '\runtime\python\python.exe';
  Params := '-I -B "' + App + '\launcher\helen_suite_launcher.py" seed --install-root "' + App +
    '" --payload "' + App + '\' + SetupPayloadDir + '" --smoke' + PublisherPinArgs();
  if not Exec(Python, Params, App, SW_HIDE, ewWaitUntilTerminated, ResultCode) then
  begin
    Log('Could not start the versioned-payload seed: ' + SysErrorMessage(ResultCode));
    ResultCode := -1;
  end;
  if ResultCode <> SeedExitOk then
  begin
    SeedFailed := True;
    Log('helen_suite_launcher.py seed exited with ' + IntToStr(ResultCode) + '; Setup aborts.');
    RaiseException('Helen Suite could not verify, smoke-test or activate its versioned payload (code ' +
      IntToStr(ResultCode) + '). Setup stops and rolls back; the previously active Helen Suite version ' +
      '(State\updater\current.json) was not changed. Details are in the setup log.');
  end;
end;

{ A failed seed never ends in a successful exit code, even if the abort above were swallowed. }
function GetCustomSetupExitCode(): Integer;
begin
  Result := 0;
  if SeedFailed then
    Result := SeedFailedExitCode;
end;

{ Deletes Path only when it is a real folder (never a link or junction) inside the install folder. }
procedure DeleteInstallerFolder(const Path: String);
begin
  if not DirExists(Path) then
    Exit;
  if IsReparsePoint(Path) or IsReparsePoint(ExpandConstant('{app}\.staging')) then
    Log('Left ' + Path + ': it is a link or junction')
  else if not DelTree(Path, True, True, True) then
    Log('Could not delete ' + Path);
end;

{ Before the copy: the leftover of an interrupted Setup (.staging\setup-payload in the install
  folder) and the flat suite-payload copy that earlier W1 builds kept there (only when it carries
  this setup's ownership marker) are removed, so the staged payload holds exactly this build's files. }
procedure RemoveStalePayloadCopies();
var
  Legacy: String;
begin
  DeleteInstallerFolder(ExpandConstant('{app}\') + SetupPayloadDir);
  Legacy := ExpandConstant('{app}\') + LegacyPayloadDir;
  if DirExists(Legacy) and (not IsReparsePoint(Legacy)) and FileExists(Legacy + '\' + OwnerMarker) then
    DeleteInstallerFolder(Legacy);
end;

{ Marks the install folder as a Helen Suite install once PrepareToInstall has passed, so a later
  repair or upgrade passes the launcher folder check. Never written through a link or junction,
  and an existing marker is left as it is. }
procedure WriteSuiteMarker();
var
  App, Marker: String;
begin
  App := ExpandConstant('{app}');
  Marker := App + '\' + SuiteOwnerMarker;
  if (not DirExists(App)) and (not ForceDirectories(App)) then
  begin
    Log('Could not create ' + App);
    Exit;
  end;
  if IsReparsePoint(App) then
    Log('Left ' + App + ' unmarked: it is a link or junction')
  else if IsReparsePoint(Marker) or DirExists(Marker) then
    Log('Left ' + Marker + ': it is a link, junction or folder')
  else if not FileExists(Marker) then
  begin
    if not SaveStringToFile(Marker,
      'Installed by Helen Suite Setup. Uninstalling Helen Suite deletes this file.' + #13#10, False) then
      Log('Could not mark ' + App);
  end;
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  I: Integer;
  Dir: String;
begin
  if CurStep = ssInstall then
  begin
    WriteSuiteMarker();
    RemoveStalePayloadCopies();
    { A folder that is already there without the marker belongs to someone else: never mark it. }
    SetArrayLength(FolderForeign, OwnedFolderCount);
    for I := 0 to OwnedFolderCount - 1 do
    begin
      Dir := ExpandConstant('{app}\') + OwnedFolder(I);
      FolderForeign[I] := DirExists(Dir) and (IsReparsePoint(Dir) or not FileExists(Dir + '\' + OwnerMarker));
    end;
    MarkNewModuleFolders();
  end
  else if (CurStep = ssPostInstall) and (GetArrayLength(FolderForeign) = OwnedFolderCount) then
  begin
    { SeedSuiteVersion already ran (AfterInstall of Helen-Suite.cmd), so versions and .staging exist
      when the ownership markers are written below. Only the installer-owned staging copy is deleted. }
    DeleteInstallerFolder(ExpandConstant('{app}\') + SetupPayloadDir);
    for I := 0 to OwnedFolderCount - 1 do
    begin
      Dir := ExpandConstant('{app}\') + OwnedFolder(I);
      if (not FolderForeign[I]) and DirExists(Dir) and (not IsReparsePoint(Dir)) and
         (not FileExists(Dir + '\' + OwnerMarker)) then
        if not SaveStringToFile(Dir + '\' + OwnerMarker,
          'Created by Helen Suite Setup. Uninstalling Helen Suite deletes this folder.' + #13#10, False) then
          Log('Could not mark ' + Dir);
    end;
  end;
end;

{ After uninstall, a module folder that is still there holds files that are not Helen's (or files
  remove-all could not delete). Its ownership marker is deleted, so a later setup never adopts
  those files as Helen's; the folder itself goes only when that leaves it empty. }
procedure UnmarkModuleFolders();
var
  I: Integer;
  Modules, Dir: String;
begin
  Modules := ExpandConstant('{app}\modules');
  if (not DirExists(Modules)) or IsReparsePoint(Modules) then
    Exit;
  for I := 0 to ModuleCount - 1 do
  begin
    Dir := Modules + '\' + ModuleId(I);
    if DirExists(Dir) and (not IsReparsePoint(Dir)) and FileExists(Dir + '\' + OwnerMarker) then
    begin
      if DeleteFile(Dir + '\' + OwnerMarker) then
        RemoveDir(Dir)
      else
        Log('Could not remove the ownership marker from ' + Dir);
    end;
  end;
end;

procedure DeleteOwnedFolder(const Dir: String);
begin
  if not DirExists(Dir) then
    Exit;
  if IsReparsePoint(Dir) then
    Log('Left ' + Dir + ': it is a link or junction')
  else if FileExists(Dir + '\' + OwnerMarker) then
  begin
    if not DelTree(Dir, True, True, True) then
      Log('Could not delete ' + Dir);
  end
  else if not RemoveDir(Dir) then
    Log('Left ' + Dir + ': it was not created by this setup and is not empty');
end;

{ Deletes the install folder's SuiteOwnerMarker after uninstall, so a later setup into this folder
  is checked like a new one. The launcher folder's own OwnerMarker is handled by DeleteOwnedFolder. }
procedure RemoveSuiteMarker();
var
  App, Marker: String;
begin
  App := ExpandConstant('{app}');
  Marker := App + '\' + SuiteOwnerMarker;
  if IsReparsePoint(App) then
    Log('Left ' + Marker + ': ' + App + ' is a link or junction')
  else if MarkerPresent(Marker) then
  begin
    if not DeleteFile(Marker) then
      Log('Could not remove ' + Marker);
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  I: Integer;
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
    for I := 0 to OwnedFolderCount - 1 do
      DeleteOwnedFolder(ExpandConstant('{app}\') + OwnedFolder(I));
    UnmarkModuleFolders();
    RemoveDir(ExpandConstant('{app}\modules'));
    if PurgeUserData and DirExists(StateDir) then
    begin
      if IsReparsePoint(StateDir) then
        Log('Left ' + StateDir + ': it is a link or junction')
      else if not DelTree(StateDir, True, True, True) then
        Log('Could not delete ' + StateDir);
    end;
    RemoveSuiteMarker();
    RemoveDir(ExpandConstant('{app}'));
  end;
end;
