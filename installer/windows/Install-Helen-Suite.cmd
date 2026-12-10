@echo off
rem Helen Suite portable installer (no custom .exe required; runs on PSF-signed embedded Python).
rem Double-click from an extracted portable bundle or office LAN share.
setlocal EnableExtensions DisableDelayedExpansion
set "HELEN_SRC=%~dp0"
if "%HELEN_SRC:~-1%"=="\" set "HELEN_SRC=%HELEN_SRC:~0,-1%"
set "HELEN_PY=%HELEN_SRC%\runtime\python\python.exe"
set "HELEN_INST=%HELEN_SRC%\portable_installer.py"
if not exist "%HELEN_PY%" goto :no_python
if not exist "%HELEN_INST%" goto :no_script
"%HELEN_PY%" -I -B "%HELEN_INST%" install --source "%HELEN_SRC%" --desktop-shortcut %*
set "RC=%ERRORLEVEL%"
if not "%RC%"=="0" (
  echo [Helen] Install finished with exit code %RC%. 1>&2
)
endlocal & exit /b %RC%

:no_python
echo [Helen] Bundled Python runtime not found: "%HELEN_PY%" 1>&2
echo [Helen] Extract the entire zip archive before running Install-Helen-Suite.cmd. 1>&2
endlocal & exit /b 1

:no_script
echo [Helen] portable_installer.py not found next to Install-Helen-Suite.cmd. 1>&2
endlocal & exit /b 1
