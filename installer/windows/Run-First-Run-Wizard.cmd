@echo off
rem Helen Suite First-Run Setup Wizard launcher.
rem Runs first_run_wizard.py (next to this file) on the private Python runtime that ships with
rem Helen at ..\runtime\python\python.exe, in isolated mode (-I -B). No other Python is ever
rem used: if the bundled runtime is missing the launcher stops and asks for a reinstall.
rem The install root is the folder above this one. It is passed as --install-root before the
rem caller's arguments, so an explicit --install-root from the caller still wins.
rem Exit code: the wizard's own (0 success, 2 refused, 1 usage or I/O error), or 1 if the
rem wizard or the bundled runtime is missing.
setlocal EnableExtensions DisableDelayedExpansion
set "HELEN_WIZARD=%~dp0first_run_wizard.py"
set "HELEN_PYTHON=%~dp0..\runtime\python\python.exe"
for %%I in ("%~dp0..") do set "HELEN_ROOT=%%~fI"
rem A drive root ends in a backslash, which would escape the closing quote below.
if "%HELEN_ROOT:~-1%"=="\" set "HELEN_ROOT=%HELEN_ROOT%."
if not exist "%HELEN_WIZARD%" goto :no_wizard
if not exist "%HELEN_PYTHON%" goto :no_python
"%HELEN_PYTHON%" -I -B "%HELEN_WIZARD%" --install-root "%HELEN_ROOT%" %*
goto :done

:no_wizard
echo [Helen] first_run_wizard.py is missing next to this launcher. Reinstall Helen Suite. 1>&2
endlocal & exit /b 1

:no_python
echo [Helen] The bundled Python runtime is missing: "%HELEN_PYTHON%" 1>&2
echo [Helen] Reinstall Helen Suite to restore it. No other Python is used. 1>&2
endlocal & exit /b 1

:done
endlocal & exit /b %ERRORLEVEL%
