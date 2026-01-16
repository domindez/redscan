# 🚀 Cómo Ejecutar RedScan

Instrucciones paso a paso para ejecutar correctamente la aplicación de monitoreo de red.

## ⚠️ Requisitos Previos

Antes de ejecutar la aplicación, asegúrate de tener:

1. ✅ **Npcap instalado** (https://npcap.com/#download)
   - Opción "WinPcap API-compatible Mode" activada
2. ✅ **Python 3.10+** instalado

3. ✅ **Node.js 18+** instalado

4. ✅ **Dependencias instaladas** (solo la primera vez):

   ```powershell
   # Backend
   cd c:\Dani\code\redscan
   python -m venv venv
   .\venv\Scripts\Activate
   pip install -r requirements.txt

   # Frontend
   cd c:\Dani\code\redscan\frontend
   npm install
   ```

---

## 🚀 Método Rápido (Recomendado)

### Opción 1: Usando el Script de Inicio

1. **Doble click en `start.bat`** o ejecuta `.\start.ps1` en PowerShell
2. Acepta el UAC (elevación de privilegios)
3. ¡Listo! El backend y frontend se lanzarán automáticamente

El script:

- ✅ Verifica privilegios de administrador automáticamente
- ✅ Lanza el backend en una ventana
- ✅ Lanza el frontend en otra ventana
- ✅ Todo configurado correctamente

### Opción 2: Scripts Individuales

Si prefieres lanzarlos por separado:

**Backend:**

```powershell
.\start-backend.ps1
```

(Click derecho → "Ejecutar como administrador")

**Frontend:**

```powershell
.\start-frontend.ps1
```

---

## 🎯 Ejecución Manual (2 Terminales)

Si prefieres el método tradicional:

### Terminal 1: Backend (EJECUTAR COMO ADMINISTRADOR)

1. **Abre PowerShell como Administrador**:

   - Busca "PowerShell" en el menú inicio
   - Click derecho → **"Ejecutar como administrador"**
   - Acepta el UAC (control de cuentas de usuario)

2. **Ejecuta el backend**:

   ```powershell
   cd c:\Dani\code\redscan
   .\venv\Scripts\Activate
   python -m uvicorn backend.main:app --reload --host 127.0.0.1 --port 8000
   ```

3. **Verifica** que veas este mensaje:
   ```
   🚀 Starting RedScan Network Monitor...
   INFO:     Application startup complete.
   ```

### Terminal 2: Frontend (PowerShell Normal)

1. **Abre PowerShell normal** (sin privilegios de administrador)

2. **Ejecuta el frontend**:

   ```powershell
   cd c:\Dani\code\redscan\frontend
   npm run dev
   ```

3. **Verifica** que veas:
   ```
   VITE v5.x.x  ready in XXX ms
   ➜  Local:   http://localhost:5173/
   ```

---

## 🌐 Acceder a la Aplicación

Abre tu navegador en: **http://localhost:5173/**

---

## 📋 Uso de la Aplicación

### 1. Escanear Red

- Click en **"🔍 Escanear Red"**
- Descubre dispositivos conectados a tu red local
- Los dispositivos aparecerán en el panel izquierdo con IP, MAC y fabricante

### 2. Capturar Paquetes

**Inicio básico:**

- Click en **"▶ Iniciar Captura"**
- Los paquetes aparecerán en tiempo real en la tabla principal
- Click en cualquier paquete para ver sus detalles

**Con filtros BPF (antes de iniciar):**

- Escribe un filtro en el campo "BPF"
- Ejemplos:
  - `tcp port 80` → Solo tráfico HTTP
  - `tcp port 443` → Solo tráfico HTTPS
  - `udp port 53` → Solo DNS
  - `host 192.168.1.1` → Solo tráfico hacia/desde esa IP
  - `not port 22` → Todo excepto SSH
- Click en **"▶ Iniciar Captura"**

**Controles durante la captura:**

- **⏸ Pausar**: Detiene temporalmente sin perder datos
- **▶ Reanudar**: Continúa la captura pausada
- **⏹ Detener**: Finaliza la captura
- **🗑 Limpiar**: Borra todos los paquetes de la tabla

### 3. Filtrar Resultados

- Usa el campo **"Filtro"** (derecha) para buscar en los paquetes capturados
- Busca por: IP, protocolo, dominio DNS, host HTTP, etc.
- El filtro se aplica en tiempo real sin afectar la captura

---

## 🛑 Detener la Aplicación

1. **Frontend**: Presiona `Ctrl+C` en la terminal del frontend
2. **Backend**: Presiona `Ctrl+C` en la terminal del backend (admin)

---

## ⚙️ Ejecución Desde VS Code

Si usas VS Code, puedes ejecutar ambos desde las terminales integradas:

### Backend:

1. En VS Code: Terminal → New Terminal
2. Click en el **▼** junto al **+** → Select Default Profile → PowerShell
3. Cierra y reabre VS Code **como Administrador**:
   - Click derecho en el icono de VS Code
   - "Ejecutar como administrador"
4. En la terminal integrada:
   ```powershell
   .\venv\Scripts\Activate
   python -m uvicorn backend.main:app --reload --host 127.0.0.1 --port 8000
   ```

### Frontend:

1. Abre otra terminal integrada (Ctrl+Shift+`)
2. Ejecuta:
   ```powershell
   cd frontend
   npm run dev
   ```

---

## 🐛 Solución de Problemas

### "No se pueden capturar paquetes" / La captura no muestra tráfico

- ✅ Verifica que el backend esté ejecutándose **como Administrador**
- ✅ Asegúrate de que Npcap esté instalado correctamente
- ✅ Comprueba que el firewall no bloquee el acceso

### "Error: connect ECONNREFUSED 127.0.0.1:8000"

- El frontend se inició antes que el backend
- Asegúrate de que el backend esté corriendo (Terminal 1)
- Recarga la página del navegador (F5)

### "No se detectan interfaces de red"

- Reinstala Npcap con opción "WinPcap API-compatible Mode"
- Reinicia el sistema después de instalar Npcap
- Ejecuta el backend como Administrador

### "WebSocket desconectado"

- El backend no está corriendo o se cerró
- Verifica la terminal del backend
- Reinicia el backend si es necesario

### El frontend no se conecta al backend

- Verifica que ambos servidores estén corriendo:
  - Backend: http://127.0.0.1:8000
  - Frontend: http://localhost:5173
- Comprueba que no haya otros servicios usando esos puertos

---

## 📝 Notas Importantes

- 🔒 **Privilegios de Administrador**: Son OBLIGATORIOS para el backend debido a que la captura de paquetes raw requiere acceso al adaptador de red en modo promiscuo.

- 🏠 **Solo uso local**: Esta aplicación está diseñada para ejecutarse localmente. NO expongas los puertos 8000 o 5173 a internet.

- ⚖️ **Uso responsable**: Solo captura tráfico en tu propia red. No interceptes tráfico sin autorización.

- 💾 **Persistencia**: Los paquetes capturados solo se almacenan en memoria mientras la aplicación está corriendo. Al cerrarla, se pierden los datos.

---

## 🎓 Aprender Más

### Filtros BPF Útiles

```
# Protocolos específicos
tcp                          # Solo TCP
udp                          # Solo UDP
icmp                         # Solo ICMP

# Puertos
tcp port 80                  # HTTP
tcp port 443                 # HTTPS
udp port 53                  # DNS
tcp port 22                  # SSH

# Hosts
host 192.168.1.1            # Específico
net 192.168.1.0/24          # Toda la subred
src host 192.168.1.100      # Solo origen
dst host 8.8.8.8            # Solo destino

# Combinaciones (AND, OR, NOT)
tcp and port 80             # TCP Y puerto 80
port 80 or port 443         # Puerto 80 O 443
not port 22                 # Todo excepto SSH
tcp and not port 22         # TCP excepto SSH
```

### Recursos

- [Documentación de Scapy](https://scapy.readthedocs.io/)
- [Sintaxis BPF](https://biot.com/capstats/bpf.html)
- [Wireshark Filters](https://wiki.wireshark.org/DisplayFilters) (similar a BPF)
