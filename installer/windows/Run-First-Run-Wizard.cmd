@echo off
rem Helen Suite First-Run Setup Wizard launcher.
rem Runs first_run_wizard.py (next to this file) on the private Python runtime that ships with
rem Helen at ..\runtime\python\python.exe. If that runtime is missing it falls back to the
rem Python on PATH. Both run in isolated mode (-I -B) and every argument is passed through.
rem Exit code: the wizard's own (0 success, 2 refused, 1 usage or I/O error), or 1 if no
rem runtime was found.
setlocal EnableExtensions DisableDelayedExpansion
set "HELEN_WIZARD=%~dp0first_run_wizard.py"
set "HELEN_PYTHON=%~dp0..\runtime\python\python.exe"
if not exist "%HELEN_WIZARD%" goto :no_wizard
if not exist "%HELEN_PYTHON%" goto :fallback
"%HELEN_PYTHON%" -I -B "%HELEN_WIZARD%" %*
goto :done

:fallback
where python >nul 2>nul
if errorlevel 1 goto :no_python
echo [Helen] Bundled runtime not found; using the Python on PATH. 1>&2
python -I -B "%HELEN_WIZARD%" %*
goto :done

:no_wizard
echo [Helen] first_run_wizard.py is missing next to this launcher. Reinstall Helen Suite. 1>&2
endlocal & exit /b 1

:no_python
echo [Helen] No Python runtime found. Reinstall Helen Suite to restore the bundled runtime. 1>&2
endlocal & exit /b 1

:done
endlocal & exit /b %ERRORLEVEL%
