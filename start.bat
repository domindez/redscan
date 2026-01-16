@echo off
REM 🚀 RedScan - Launcher Batch Script
REM Este script lanza el PowerShell con privilegios de administrador

echo.
echo ========================================
echo   RedScan Network Monitor
echo ========================================
echo.
echo Iniciando aplicacion...
echo.

REM Verificar si PowerShell existe
where powershell.exe >nul 2>&1
if %ERRORLEVEL% NEQ 0 (
    echo ERROR: PowerShell no esta instalado
    pause
    exit /b 1
)

REM Lanzar el script de PowerShell con privilegios de administrador
powershell.exe -ExecutionPolicy Bypass -NoProfile -File "%~dp0start.ps1"

if %ERRORLEVEL% NEQ 0 (
    echo.
    echo ERROR: Ocurrio un problema al iniciar.
    pause
)
