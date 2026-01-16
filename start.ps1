# RedScan - Launcher Script
# Este script lanza automaticamente el backend y frontend

Write-Host "Starting RedScan Network Monitor..." -ForegroundColor Cyan
Write-Host ""

# Obtener el directorio del script
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $ScriptDir

# Verificar si se esta ejecutando como administrador
$isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

if (-not $isAdmin) {
    Write-Host "ATENCION: Este script necesita privilegios de administrador para capturar paquetes." -ForegroundColor Yellow
    Write-Host "Relanzando como administrador..." -ForegroundColor Yellow
    Write-Host ""
    
    try {
        # Relanzar el script como administrador
        $arguments = "-ExecutionPolicy Bypass -NoProfile -NoExit -File `"$PSCommandPath`""
        Start-Process powershell.exe -Verb RunAs -ArgumentList $arguments
        exit
    }
    catch {
        Write-Host "ERROR: No se pudo solicitar privilegios de administrador" -ForegroundColor Red
        Write-Host "Detalles: $_" -ForegroundColor Red
        Read-Host "Presiona Enter para salir"
        exit 1
    }
}

Write-Host "OK: Ejecutando con privilegios de administrador" -ForegroundColor Green
Write-Host ""

# Verificar que existe el entorno virtual
if (-not (Test-Path ".\venv\Scripts\Activate.ps1")) {
    Write-Host "ERROR: No se encontro el entorno virtual." -ForegroundColor Red
    Write-Host "Ubicacion esperada: $ScriptDir\venv" -ForegroundColor Yellow
    Write-Host "Ejecuta primero: python -m venv venv" -ForegroundColor Yellow
    Write-Host ""
    Read-Host "Presiona Enter para salir"
    exit 1
}

# Verificar que existe el directorio frontend
if (-not (Test-Path ".\frontend")) {
    Write-Host "ERROR: No se encontro el directorio frontend." -ForegroundColor Red
    Write-Host ""
    Read-Host "Presiona Enter para salir"
    exit 1
}

# Lanzar el BACKEND primero en una nueva ventana
Write-Host "Lanzando Backend..." -ForegroundColor Cyan
try {
    $backendCmd = "Set-Location '$ScriptDir'; Write-Host 'Backend - RedScan' -ForegroundColor Green; Write-Host ''; & '.\venv\Scripts\Activate.ps1'; python -m uvicorn backend.main:app --reload --host 127.0.0.1 --port 8000"
    Start-Process powershell.exe -ArgumentList "-NoExit", "-ExecutionPolicy", "Bypass", "-Command", $backendCmd -Verb RunAs
    Write-Host "OK: Backend lanzado en nueva ventana con privilegios de administrador" -ForegroundColor Green
}
catch {
    Write-Host "ERROR: No se pudo lanzar el backend" -ForegroundColor Red
    Write-Host "Detalles: $_" -ForegroundColor Red
    Read-Host "Presiona Enter para salir"
    exit 1
}

# Esperar a que el backend este completamente iniciado
Write-Host ""
Write-Host "Esperando a que el backend inicie completamente..." -ForegroundColor Yellow
Start-Sleep -Seconds 8

# Ahora lanzar el frontend
Write-Host "Lanzando Frontend..." -ForegroundColor Cyan
try {
    $frontendPath = Join-Path $ScriptDir "frontend"
    $frontendCmd = "Set-Location '$frontendPath'; Write-Host 'Frontend - RedScan' -ForegroundColor Cyan; Write-Host ''; npm run dev"
    Start-Process powershell.exe -ArgumentList "-NoExit", "-ExecutionPolicy", "Bypass", "-Command", $frontendCmd
    Write-Host "OK: Frontend lanzado en nueva ventana" -ForegroundColor Green
}
catch {
    Write-Host "ATENCION: No se pudo lanzar el frontend" -ForegroundColor Yellow
    Write-Host "Detalles: $_" -ForegroundColor Yellow
    Write-Host "Puedes lanzarlo manualmente con: .\start-frontend.ps1" -ForegroundColor Yellow
    Read-Host "Presiona Enter para salir"
    exit 1
}

# Esperar un poco mas para que el frontend este listo
Start-Sleep -Seconds 3

# Abrir el navegador automaticamente
Write-Host ""
Write-Host "Abriendo navegador en http://localhost:5173 ..." -ForegroundColor Green
Start-Process "http://localhost:5173"

Write-Host ""
Write-Host "================================================" -ForegroundColor Green
Write-Host "RedScan iniciado correctamente!" -ForegroundColor Green
Write-Host "================================================" -ForegroundColor Green
Write-Host ""
Write-Host "Para detener: Cierra las ventanas del backend y frontend" -ForegroundColor Yellow
Write-Host ""
