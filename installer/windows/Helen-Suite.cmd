@echo off
rem Helen-Suite: the stable pointer-following launcher. It starts no other shell host.
rem Installed at %LOCALAPPDATA%\Helen\Suite\Helen-Suite.cmd. The Monday updater (StagingControl
rem tools\monday_updater.py) runs its post-switch health check through this file, and it matches the
rem W2 reference tools\Helen-Suite.cmd: launcher\helen_suite_launcher.py re-reads
rem State\updater\current.json on every launch and runs the active version with the caller's arguments.
rem Uses only the Suite's bundled runtime\python\python.exe; there is no PATH or developer Python fallback.
rem Exit code: the active version's own, or 70 when the launcher cannot start it.
setlocal EnableExtensions DisableDelayedExpansion
set "SUITE_DIR=%~dp0"
set "PYTHON_EXE=%SUITE_DIR%runtime\python\python.exe"
if not exist "%PYTHON_EXE%" (
  echo {"launcher":"helen-suite","error":"bundled runtime missing"} 1>&2
  exit /b 70
)
"%PYTHON_EXE%" -I -B "%SUITE_DIR%launcher\helen_suite_launcher.py" %*
exit /b %ERRORLEVEL%
