# 🌐 RedScan - Frontend Only
# Script para lanzar solo el frontend

Write-Host "🌐 Starting RedScan Frontend..." -ForegroundColor Cyan
Write-Host ""

# Verificar que existe el directorio frontend
if (-not (Test-Path ".\frontend")) {
    Write-Host "❌ Error: No se encontró el directorio frontend." -ForegroundColor Red
    Write-Host ""
    Read-Host "Presiona Enter para salir"
    exit 1
}

# Cambiar al directorio frontend y lanzar
Set-Location -Path ".\frontend"
Write-Host "🚀 Iniciando servidor frontend..." -ForegroundColor Green
Write-Host ""
npm run dev
