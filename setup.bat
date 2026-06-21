@echo off
chcp 65001 >nul 2>&1
setlocal enabledelayedexpansion

REM Change to the directory where this script lives
cd /d "%~dp0"

echo ============================================
echo   RustyTrace - Setup & Installation
echo ============================================
echo.

REM Check if running as admin
net session >nul 2>&1
if %errorLevel% equ 0 (
    echo [OK] Running as Administrator
) else (
    echo [!] Not running as Administrator. Re-launching with elevation...
    echo.
    powershell -Command "Start-Process '%~f0' -Verb RunAs"
    exit /b
)
echo.

REM Check if cargo is installed
where cargo >nul 2>&1
if %errorLevel% neq 0 (
    echo [ERROR] Rust/Cargo not found. Please install from https://rustup.rs/
    echo.
    pause
    exit /b 1
)
echo [OK] Rust/Cargo found

REM Build the project
echo.
echo [1/3] Building RustyTrace...
cargo build --release
if %errorLevel% neq 0 (
    echo [ERROR] Build failed!
    pause
    exit /b 1
)
echo [OK] Build successful

REM Find the executable
for /f "delims=" %%i in ('dir /b /s "target\release\rustytrace.exe"') do set EXE=%%i
if not defined EXE (
    echo [ERROR] Could not find rustytrace.exe
    pause
    exit /b 1
)
echo [OK] Executable: !EXE!

REM Install file association
echo.
echo [2/3] Registering .rtrace file association...
"!EXE!" --install-assoc
echo [OK] File association registered

REM Create Start Menu shortcut
echo.
echo [3/3] Creating Start Menu shortcut...
set STARTMENU=%APPDATA%\Microsoft\Windows\Start Menu\Programs\RustyTrace.lnk
set SHORTCUT_DIR=%APPDATA%\Microsoft\Windows\Start Menu\Programs\

powershell -Command "^
    $shell = New-Object -ComObject WScript.Shell;^
    $shortcut = $shell.CreateShortcut('%SHORTCUT_DIR%RustyTrace.lnk');^
    $shortcut.TargetPath = '!EXE!';^
    $shortcut.WorkingDirectory = '%~dp0';^
    $shortcut.Description = 'RustyTrace Network Monitor';^
    $shortcut.IconLocation = '!EXE!, 0';^
    $shortcut.Save();^
    Write-Host '[OK] Start Menu shortcut created'
"

echo.
echo ============================================
echo   Setup Complete!
echo ============================================
echo.
echo RustyTrace is now installed and configured:
echo   - Double-click any .rtrace file to open it
echo   - Admin rights will be requested via UAC
echo   - A Start Menu shortcut has been created
echo.
echo To start monitoring, run rustytrace.exe
echo To uninstall, run: rustytrace --uninstall-assoc
echo.
pause
