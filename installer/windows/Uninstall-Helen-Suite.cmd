@echo off
rem Helen Suite portable uninstaller. Keeps State\ unless --purge-user-data is passed.
setlocal EnableExtensions DisableDelayedExpansion
set "HELEN_ROOT=%~dp0"
if "%HELEN_ROOT:~-1%"=="\" set "HELEN_ROOT=%HELEN_ROOT:~0,-1%"
set "HELEN_PY=%HELEN_ROOT%\runtime\python\python.exe"
set "HELEN_INST=%HELEN_ROOT%\portable_installer.py"
if not exist "%HELEN_PY%" goto :no_python
if not exist "%HELEN_INST%" goto :no_script
"%HELEN_PY%" -I -B "%HELEN_INST%" uninstall --install-root "%HELEN_ROOT%" --defer-runtime-cleanup %*
set "RC=%ERRORLEVEL%"
if not "%RC%"=="0" (
  echo [Helen] Uninstall stopped with exit code %RC%. 1>&2
  endlocal & exit /b %RC%
)
rem Clean up the embedded runtime and this script after python.exe has exited.
rem rmdir without /s only removes HELEN_ROOT if State\ was also purged.
start "" /b cmd.exe /c "timeout /t 1 /nobreak >nul & rmdir /s /q \"%HELEN_ROOT%\runtime\" 2>nul & del /q \"%HELEN_ROOT%\portable_installer.py\" 2>nul & del /q \"%HELEN_ROOT%\Uninstall-Helen-Suite.cmd\" 2>nul & rmdir \"%HELEN_ROOT%\" 2>nul"
endlocal & exit /b 0

:no_python
echo [Helen] Bundled Python runtime not found: "%HELEN_PY%" 1>&2
endlocal & exit /b 1

:no_script
echo [Helen] portable_installer.py not found next to Uninstall-Helen-Suite.cmd. 1>&2
endlocal & exit /b 1
