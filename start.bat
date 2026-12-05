@echo off
chcp 65001 >nul 2>&1
setlocal enabledelayedexpansion

REM Change to the directory where this script lives
cd /d "%~dp0"

echo ============================================
echo   RustyTrace - Starting...
echo ============================================
echo.

REM Locate executable (prefer release build)
set "EXE="
if exist "%~dp0target\release\rustytrace.exe" (
    set "EXE=%~dp0target\release\rustytrace.exe"
) else if exist "%~dp0target\debug\rustytrace.exe" (
    set "EXE=%~dp0target\debug\rustytrace.exe"
) else (
    echo [ERROR] No build found. Run 'cargo build --release' first.
    pause
    exit /b 1
)

REM Check if running as admin
net session >nul 2>&1
if %errorLevel% equ 0 (
    echo [OK] Launching RustyTrace detached...
    start "" "%EXE%"
    exit /b 0
) else (
    echo [!] Launching with UAC elevation...
    powershell -NoProfile -WindowStyle Hidden -Command "Start-Process '%EXE%' -ArgumentList '--elevated' -Verb RunAs"
    exit /b 0
)
