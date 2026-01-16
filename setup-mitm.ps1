# setup-mitm.ps1
# Script para configurar Windows para MITM
# DEBE ejecutarse como Administrador

Write-Host "==========================================" -ForegroundColor Cyan
Write-Host "  RedScan MITM Setup Script" -ForegroundColor Cyan
Write-Host "==========================================" -ForegroundColor Cyan
Write-Host ""

# Check if running as administrator
$isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole] "Administrator")

if (-not $isAdmin) {
    Write-Host "ERROR: Este script debe ejecutarse como Administrador!" -ForegroundColor Red
    Write-Host ""
    Write-Host "Pasos:" -ForegroundColor Yellow
    Write-Host "1. Click derecho en PowerShell" -ForegroundColor Yellow
    Write-Host "2. Selecciona 'Ejecutar como administrador'" -ForegroundColor Yellow
    Write-Host "3. Navega a este directorio y ejecuta el script de nuevo" -ForegroundColor Yellow
    Write-Host ""
    Read-Host "Presiona Enter para salir"
    exit 1
}

Write-Host "[1/4] Habilitando IP Forwarding en el registro..." -ForegroundColor Yellow
try {
    Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters" -Name "IPEnableRouter" -Value 1 -Type DWord
    Write-Host "      OK - IP Forwarding habilitado en registro" -ForegroundColor Green
} catch {
    Write-Host "      WARN - No se pudo modificar el registro: $_" -ForegroundColor Yellow
}

Write-Host ""
Write-Host "[2/4] Habilitando IP Forwarding en interfaces..." -ForegroundColor Yellow
try {
    Set-NetIPInterface -Forwarding Enabled -ErrorAction SilentlyContinue
    Write-Host "      OK - Forwarding habilitado en todas las interfaces" -ForegroundColor Green
} catch {
    Write-Host "      WARN - Error al habilitar forwarding: $_" -ForegroundColor Yellow
}

Write-Host ""
Write-Host "[3/4] Deshabilitando ICMP Redirects..." -ForegroundColor Yellow
try {
    netsh interface ipv4 set global icmpredirects=disabled | Out-Null
    Write-Host "      OK - ICMP Redirects deshabilitados" -ForegroundColor Green
} catch {
    Write-Host "      WARN - No se pudo deshabilitar ICMP redirects: $_" -ForegroundColor Yellow
}

Write-Host ""
Write-Host "[4/4] Configurando el Firewall..." -ForegroundColor Yellow
try {
    # Allow IP forwarding through firewall
    netsh advfirewall firewall add rule name="Allow IP Forwarding" dir=in action=allow enable=yes 2>$null | Out-Null
    Write-Host "      OK - Regla de firewall creada" -ForegroundColor Green
} catch {
    Write-Host "      INFO - Firewall ya configurado o no se necesita regla" -ForegroundColor Gray
}

Write-Host ""
Write-Host "==========================================" -ForegroundColor Cyan
Write-Host "  Configuracion completada!" -ForegroundColor Green
Write-Host "==========================================" -ForegroundColor Cyan
Write-Host ""
Write-Host "Ahora puedes:" -ForegroundColor White
Write-Host "  1. Iniciar el backend de RedScan" -ForegroundColor White
Write-Host "  2. Usar la funcion MITM desde el frontend" -ForegroundColor White
Write-Host ""
Write-Host "NOTA: Es posible que necesites reiniciar Windows" -ForegroundColor Yellow
Write-Host "      para que todos los cambios surtan efecto." -ForegroundColor Yellow
Write-Host ""

# Show current status
Write-Host "Estado actual:" -ForegroundColor Cyan
Write-Host "  IP Forwarding (registro): " -NoNewline
$regValue = Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters" -Name "IPEnableRouter" -ErrorAction SilentlyContinue
if ($regValue.IPEnableRouter -eq 1) {
    Write-Host "HABILITADO" -ForegroundColor Green
} else {
    Write-Host "DESHABILITADO" -ForegroundColor Red
}

Write-Host ""
Read-Host "Presiona Enter para salir"
