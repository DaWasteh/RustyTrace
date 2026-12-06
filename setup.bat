@echo off
chcp 65001 >nul 2>&1
setlocal enabledelayedexpansion

REM Change to the directory where this script lives
cd /d "%~dp0"

echo ============================================
echo   RustyTrace - Setup ^& Installation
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
echo [1/4] Building RustyTrace...
cargo build --release
if %errorLevel% neq 0 (
    echo [ERROR] Build failed.
    pause
    exit /b 1
)
echo [OK] Build successful

REM Find the executable
set "EXE="
if exist "%~dp0target\release\rustytrace.exe" (
    set "EXE=%~dp0target\release\rustytrace.exe"
)
if not defined EXE (
    echo [ERROR] Could not find target\release\rustytrace.exe
    pause
    exit /b 1
)
echo [OK] Executable: !EXE!

REM Copy lightweight no-console GUI launcher into repository root
set "LAUNCHER=!EXE!"
if exist "%~dp0target\release\rustytrace-launcher.exe" (
    copy /Y "%~dp0target\release\rustytrace-launcher.exe" "%~dp0RustyTrace.exe" >nul
    if !errorLevel! equ 0 (
        set "LAUNCHER=%~dp0RustyTrace.exe"
        echo [OK] GUI launcher updated: %~dp0RustyTrace.exe
    )
)

REM Install file association
echo.
echo [2/4] Registering .rtrace file association...
"!EXE!" --install-assoc
echo [OK] File association registered

REM Create Start Menu shortcut
echo.
echo [3/4] Creating Start Menu shortcut...
set SHORTCUT_DIR=%APPDATA%\Microsoft\Windows\Start Menu\Programs\

powershell -Command "$shell = New-Object -ComObject WScript.Shell; $shortcut = $shell.CreateShortcut('%SHORTCUT_DIR%RustyTrace.lnk'); $shortcut.TargetPath = '!LAUNCHER!'; $shortcut.WorkingDirectory = '%~dp0'; $shortcut.Description = 'RustyTrace Network Monitor'; $shortcut.IconLocation = '!LAUNCHER!, 0'; $shortcut.Save(); Write-Host '[OK] Start Menu shortcut created'"

REM Optional elevated login autostart via Windows Task Scheduler (no UAC prompt at login)
echo.
echo [4/4] Elevated login autostart ^(optional^)...
echo   Uses Windows Task Scheduler ^(\RustyTrace, HighestAvailable^) so RustyTrace
echo   starts automatically with Administrator privileges when you sign in.
choice /C YN /M "Enable automatic Admin startup at Windows login"
if !errorLevel! equ 1 (
    set "AUTO_ARGS="
    choice /C YN /M "Start minimized at login (recommended with System Tray)"
    if !errorLevel! equ 1 set "AUTO_ARGS=--start-minimized"
    "!EXE!" --install-autostart-admin !AUTO_ARGS!
    if !errorLevel! equ 0 (
        echo [OK] Elevated login autostart registered ^(Task Scheduler: \RustyTrace^)
    ) else (
        echo [WARN] Could not register elevated login autostart. You can enable it later in Settings.
    )
) else (
    echo [SKIP] Login autostart unchanged ^(configure anytime in Settings^).
)

echo.
echo ============================================
echo   Setup Complete
echo ============================================
echo.
echo RustyTrace is now installed and configured:
echo   - Double-click RustyTrace.exe or any .rtrace file to launch
echo   - Admin rights will be requested automatically via UAC
echo   - A Start Menu shortcut has been created
echo.
echo To start monitoring, run RustyTrace.exe ^(or start.bat^)
echo To uninstall file association: RustyTrace.exe --uninstall-assoc
echo To remove login autostart:     RustyTrace.exe --uninstall-autostart
echo.
pause
