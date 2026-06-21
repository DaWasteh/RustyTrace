@echo off
chcp 65001 >nul 2>&1
setlocal enabledelayedexpansion

REM Change to the directory where this script lives
cd /d "%~dp0"

echo ============================================
echo   RustyTrace - Starting...
echo ============================================
echo.

REM Check if running as admin
net session >nul 2>&1
if %errorLevel% equ 0 (
    echo [OK] Running as Administrator
) else (
    echo [!] Not running as Administrator — launching with UAC elevation...
    echo.
    powershell -Command "Start-Process '%~dp0target\debug\rustytrace.exe' -Verb RunAs"
    exit /b
)

REM Run the debug build (use release for production)
if exist "target\debug\rustytrace.exe" (
    echo [OK] Launching debug build...
    target\debug\rustytrace.exe
) else if exist "target\release\rustytrace.exe" (
    echo [OK] Launching release build...
    target\release\rustytrace.exe
) else (
    echo [ERROR] No build found. Run 'cargo build' first.
    pause
    exit /b 1
)
