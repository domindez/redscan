# ⚙️ RedScan - Backend Only
# Script para lanzar solo el backend

Write-Host "⚙️  Starting RedScan Backend..." -ForegroundColor Cyan
Write-Host ""

# Verificar si se está ejecutando como administrador
$isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

if (-not $isAdmin) {
    Write-Host "❌ Error: El backend necesita privilegios de administrador." -ForegroundColor Red
    Write-Host "   Click derecho en este script → 'Ejecutar como administrador'" -ForegroundColor Yellow
    Write-Host ""
    Read-Host "Presiona Enter para salir"
    exit 1
}

Write-Host "✅ Ejecutando con privilegios de administrador" -ForegroundColor Green
Write-Host ""

# Verificar entorno virtual
if (-not (Test-Path ".\venv\Scripts\Activate.ps1")) {
    Write-Host "❌ Error: No se encontró el entorno virtual." -ForegroundColor Red
    Write-Host "   Ejecuta: python -m venv venv" -ForegroundColor Yellow
    Write-Host ""
    Read-Host "Presiona Enter para salir"
    exit 1
}

# Activar entorno virtual y lanzar backend
& ".\venv\Scripts\Activate.ps1"
Write-Host "🚀 Iniciando servidor backend en http://127.0.0.1:8000" -ForegroundColor Green
Write-Host ""
python -m uvicorn backend.main:app --reload --host 127.0.0.1 --port 8000
