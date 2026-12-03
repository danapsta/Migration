@echo off
REM Migration toolkit launcher. Elevates, then opens the menu (Migration.ps1).
REM Works from any folder, including paths with spaces. Server 2012 R2 through 2025.
setlocal
net session >nul 2>&1
if errorlevel 1 (
    echo Requesting elevation...
    set "KIT_BAT=%~f0"
    set "KIT_ARGS=%*"
    powershell -NoProfile -ExecutionPolicy Bypass -Command "if ($env:KIT_ARGS) { Start-Process -FilePath $env:KIT_BAT -ArgumentList $env:KIT_ARGS -Verb RunAs } else { Start-Process -FilePath $env:KIT_BAT -Verb RunAs }"
    exit /b
)
cd /d "%~dp0"
if "%~1"=="" (
    powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0Migration.ps1"
) else (
    powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0Migration.ps1" -Choice %1
)
pause
endlocal
