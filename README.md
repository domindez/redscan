# 🔴 RedScan - Network Monitor & MITM Tool

<div align="center">

**Herramienta de análisis de tráfico de red y pentesting con interfaz web moderna**

![Python](https://img.shields.io/badge/Python-3.10+-blue.svg)
![React](https://img.shields.io/badge/React-18-blue.svg)
![TypeScript](https://img.shields.io/badge/TypeScript-5-blue.svg)

</div>

Una aplicación web local para monitorear tráfico de red, realizar Man-in-the-Middle (MITM), y analizar paquetes en tiempo real. Ideal para aprender ciberseguridad y pentesting.

## ✨ Características

### 🔍 Captura de Paquetes

- **Captura en tiempo real** con Scapy y visualización WebSocket
- **Parseo avanzado**: HTTP, HTTPS, DNS, TCP, UDP, ARP, ICMP, QUIC, SSDP
- **Extracción SNI**: Dominio de conexiones TLS/HTTPS automáticamente
- **Decodificación DNS**: Queries y respuestas con resolución de nombres
- **Filtros BPF**: Berkeley Packet Filter para captura selectiva
- **Buffer inteligente**: Hasta 500 paquetes en memoria

### 🎯 MITM (Man-in-the-Middle)

- **ARP Spoofing**: Intercepta tráfico sin configurar el dispositivo target
- **Packet Forwarding**: Reenvío manual de paquetes (solución Windows)
- **Multi-target**: Intercepta varios dispositivos simultáneamente
- **Auto-discovery**: Escaneo de red con detección de gateway
- **Vendor detection**: Base de datos de 100+ fabricantes MAC
- **Restauración automática**: ARP tables se restauran al detener

### 🌐 Interfaz Web Moderna

- **Dashboard en tiempo real** con actualizaciones por WebSocket
- **Filtros rápidos**: Dominios, DNS, HTTPS, Sin ARP/ICMP
- **Vista detallada** de cada paquete con toda su info
- **Panel MITM**: Control completo del ARP spoofing
- **Panel dispositivos**: Hosts descubiertos con vendor
- **Auto-scroll configurable**
- **Estadísticas live**: Paquetes, uptime, dispositivos

## ⚠️ Requisitos Previos

### 1. Instalar Npcap (Windows - Obligatorio)

Scapy necesita Npcap para capturar paquetes en Windows.

1. Descarga Npcap: https://npcap.com/#download
2. Ejecuta el instalador **como Administrador**
3. **Importante**: Marca "Install Npcap in WinPcap API-compatible Mode"
4. Completa la instalación y **reinicia**

**Linux/macOS:**

```bash
# Linux
sudo apt install libpcap-dev

# macOS
# libpcap viene preinstalado
```

### 2. Python 3.10+

Verifica tu versión:

```bash
python --version
```

### 3. Node.js 18+

Para desarrollo del frontend:

```bash
node --version
npm --version
```

### 4. Privilegios de Administrador

La captura de paquetes y MITM requieren:

- **Windows**: Ejecutar como Administrador
- **Linux/macOS**: `sudo` o capabilities: `sudo setcap cap_net_raw,cap_net_admin=eip $(which python3)`

## 🚀 Instalación

```powershell
# 1. Clonar o descargar el proyecto
cd C:\path\to\redscan

# 2. Crear entorno virtual Python
python -m venv venv

# 3. Activar entorno virtual
.\venv\Scripts\Activate.ps1  # Windows PowerShell
# .\venv\Scripts\activate.bat # Windows CMD
# source venv/bin/activate    # Linux/macOS

# 4. Instalar dependencias Python
pip install -r requirements.txt

# 5. Instalar dependencias frontend
cd frontend
npm install
cd ..
```

### Configuración MITM (Windows - Opcional)

Para usar MITM, ejecuta **como Administrador**:

```powershell
.\setup-mitm.ps1
```

Este script configura:

- ✅ IP forwarding en registro y interfaces
- ✅ Deshabilita ICMP redirects
- ✅ Configura firewall

**Se recomienda reiniciar Windows** después del setup.

## ▶️ Ejecutar la Aplicación

### Método 1: Script Automático (Recomendado)

```powershell
.\start.ps1
```

Esto inicia automáticamente backend y frontend.

### Método 2: Manual

**Terminal 1 - Backend (como Administrador):**

```powershell
.\venv\Scripts\Activate.ps1
python -m backend.main
```

**Terminal 2 - Frontend:**

```powershell
cd frontend
npm run dev
```

Abre **http://localhost:5173** en tu navegador.

---

## 📖 Guía de Uso

### 1. Captura Básica de Paquetes

1. **Selecciona una interfaz** de red (dropdown)
2. _Opcional_: Añade filtro BPF (`tcp port 443`)
3. **Click ▶️ Start Capture**
4. Los paquetes aparecen en tiempo real
5. **Click en un paquete** para ver detalles completos

### 2. Filtros Rápidos

Usa los botones para filtrar rápidamente:

| Filtro              | Descripción                                    |
| ------------------- | ---------------------------------------------- |
| 📋 **Todo**         | Muestra todos los paquetes capturados          |
| 🌐 **Dominios**     | Solo DNS queries, HTTPS con SNI, HTTP con Host |
| 🔍 **DNS**          | Solo consultas y respuestas DNS                |
| 🔒 **HTTPS**        | Solo tráfico TLS/SSL                           |
| 🚫 **Sin ARP/ICMP** | Oculta el "ruido" de protocolos de capa 2      |

### 3. Man-in-the-Middle (MITM)

⚠️ **ADVERTENCIA: Solo usar en redes propias o con permiso explícito escrito**

#### Configuración Previa (Una vez):

1. Ejecuta `.\setup-mitm.ps1` como Administrador
2. Reinicia Windows

#### Uso:

1. **Ve al panel "MITM - ARP Spoofing"**
2. **Click "🔍 Escanear Red"**
   - Aparecerán dispositivos descubiertos
   - Muestra IP, MAC, vendor, gateway
3. **Selecciona targets:**
   - Click "+ Target" para añadir uno
   - O "➕ Añadir Todos" para todos
4. **Click "▶️ Iniciar MITM"**
   - Verás: `🎯 MITM started!`
   - Y: `📦 Packet forwarding: ACTIVO`
5. **Inicia captura** (botón ▶️ superior)
6. **Usa filtro "🌐 Dominios"** para ver páginas

#### Qué verás:

```
DNS:   Query: www.google.com (A)
HTTPS: TLS → facebook.com
HTTP:  GET /api/data Host: api.example.com
```

#### Detener MITM:

1. Click "🛑 Detener MITM"
2. Las tablas ARP se restauran automáticamente
3. Los dispositivos vuelven a la normalidad

### 4. Filtros BPF Avanzados

Antes de capturar, especifica un filtro BPF:

| Filtro                         | Descripción                       |
| ------------------------------ | --------------------------------- |
| `tcp port 80`                  | Solo tráfico HTTP                 |
| `tcp port 443`                 | Solo tráfico HTTPS                |
| `udp port 53`                  | Solo consultas DNS                |
| `host 192.168.1.100`           | Tráfico hacia/desde IP específica |
| `net 192.168.1.0/24`           | Tráfico de la subred              |
| `not arp and not icmp`         | Excluir ARP e ICMP                |
| `tcp[tcpflags] & tcp-syn != 0` | Solo SYN packets (conexiones)     |

Más info: https://biot.com/capstats/bpf.html

---

## 🏗️ Arquitectura

```
redscan/
├── backend/
│   ├── main.py              # Entry point FastAPI
│   ├── config.py            # Configuración
│   ├── api/
│   │   ├── routes.py        # REST API endpoints
│   │   ├── models.py        # Pydantic models
│   │   └── websocket.py     # WebSocket streaming
│   ├── core/
│   │   ├── scanner.py       # Network scanner (ARP)
│   │   ├── sniffer.py       # Packet sniffer (Scapy)
│   │   └── mitm.py          # MITM controller (ARP spoofing + forwarding)
│   └── parsers/
│       └── packet_parser.py # Protocol parsers (HTTP, DNS, TLS, etc.)
├── frontend/
│   ├── src/
│   │   ├── App.tsx          # Componente principal
│   │   ├── services/
│   │   │   ├── api.ts       # Cliente REST API
│   │   │   └── websocket.ts # Cliente WebSocket
│   │   ├── components/
│   │   │   └── MITMPanel.tsx # Panel de control MITM
│   │   └── types/
│   │       └── index.ts     # TypeScript interfaces
│   ├── package.json
│   └── vite.config.ts
├── setup-mitm.ps1           # Configuración Windows MITM
├── start.ps1                # Script de inicio rápido
├── requirements.txt         # Dependencias Python
└── README.md
```

### Stack Tecnológico

**Backend:**

- Python 3.10+
- FastAPI (web framework async)
- Scapy (captura y manipulación de paquetes)
- Uvicorn (ASGI server)
- WebSockets (streaming en tiempo real)

**Frontend:**

- React 18 con TypeScript
- Vite (build tool)
- CSS custom (sin frameworks)

---

## ⚠️ ADVERTENCIAS LEGALES

### Uso Ético y Legal

**RedScan es una herramienta educativa para aprender sobre seguridad de redes.**

⚠️ **IMPORTANTE:**

1. **Solo usar en redes propias** o con autorización explícita por escrito
2. **Realizar MITM sin autorización es ILEGAL** en la mayoría de países
3. **Puede violar leyes de:**
   - Computer Fraud and Abuse Act (USA)
   - Computer Misuse Act (UK)
   - Código Penal español (Art. 197 y 264)
4. **Consecuencias legales:**
   - Procesos penales
   - Multas cuantiosas
   - Penas de prisión

### Descargo de Responsabilidad

```
LOS AUTORES NO SE HACEN RESPONSABLES DEL USO INDEBIDO DE ESTA HERRAMIENTA.
EL USUARIO ASUME TODA LA RESPONSABILIDAD LEGAL POR SUS ACCIONES.
SOLO PARA FINES EDUCATIVOS Y PENTESTING AUTORIZADO.
```

### Uso Legítimo

✅ **Casos apropiados:**

- Tu red doméstica (aprendizaje)
- Laboratorio de pruebas
- Red corporativa con autorización IT firmada
- Pentesting contratado con contrato legal
- Certificaciones (CEH, OSCP, etc.)

---

## 🔒 Consideraciones de Seguridad

- **Privilegios elevados requeridos**: Admin/sudo para captura de paquetes
- **Solo uso local**: Diseñado para pruebas en tu red
- **Datos sensibles**: Ten cuidado con credenciales en texto plano (HTTP)
- **No logs persistentes**: Los paquetes solo están en memoria
- **TLS/SSL**: HTTPS está cifrado, solo ves SNI (dominio)

---

## 📝 Protocolos Soportados

| Capa       | Protocolos                         |
| ---------- | ---------------------------------- |
| **Capa 2** | Ethernet, ARP                      |
| **Capa 3** | IPv4, IPv6, ICMP                   |
| **Capa 4** | TCP, UDP                           |
| **Capa 7** | HTTP, HTTPS (SNI), DNS, QUIC, SSDP |

**Información extraída:**

- **TCP**: Flags (SYN, ACK, FIN, RST, PSH), seq, ack, puertos
- **DNS**: Queries (A, AAAA, MX, etc.), respuestas con IPs/TTL
- **HTTP**: Método, path, host, user-agent, status code
- **HTTPS**: SNI (Server Name Indication) - dominio
- **ICMP**: Tipo de mensaje (Echo, Redirect, etc.)
- **ARP**: Operación (Request/Reply), IPs, MACs

## 🐛 Solución de Problemas

### "No se pueden capturar paquetes"

✅ **Soluciones:**

- Verifica que Npcap esté instalado con "WinPcap API-compatible Mode"
- **Ejecuta como Administrador** (click derecho → "Ejecutar como administrador")
- Comprueba firewall/antivirus no esté bloqueando
- Reinicia después de instalar Npcap

### "MITM no funciona / Dispositivo pierde conexión"

✅ **Soluciones:**

1. Ejecuta `.\setup-mitm.ps1` como Administrador
2. **Reinicia Windows** después del setup
3. Verifica en logs del backend: `📦 Packet forwarding: ACTIVO`
4. Comprueba IP forwarding:
   ```powershell
   Get-NetIPInterface | Select-Object InterfaceAlias, Forwarding
   ```
5. Deshabilita antivirus temporalmente (puede bloquear packet forwarding)

### "No aparecen paquetes en la interfaz"

✅ **Soluciones:**

- Verifica que el sniffer esté "Capturando" (no "Detenido")
- Selecciona la **interfaz correcta** (Ethernet/Wi-Fi activa)
- Si usas MITM, **inicia captura DESPUÉS** de iniciar MITM
- Revisa el filtro BPF - puede ser muy restrictivo
- Comprueba que el WebSocket esté conectado (punto verde)

### "Error al conectar WebSocket"

✅ **Soluciones:**

- Asegúrate de que el backend esté corriendo (http://localhost:8000/docs)
- Verifica puerto 8000 disponible: `netstat -ano | findstr :8000`
- Revisa consola del navegador (F12) para errores
- Comprueba CORS en `backend/main.py`

### "No se detectan interfaces"

✅ **Soluciones:**

- Reinstala Npcap con modo WinPcap compatibilidad
- Reinicia el sistema
- Verifica que Npcap service esté corriendo:
  ```powershell
  Get-Service npcap
  ```

### "Permission denied" (Linux/macOS)

✅ **Soluciones:**

**Opción 1** - Ejecutar con sudo:

```bash
sudo python -m backend.main
```

**Opción 2** - Dar capabilities (recomendado):

```bash
sudo setcap cap_net_raw,cap_net_admin=eip $(which python3)
```

---

## 📚 Recursos para Aprender

### Documentación Oficial

- [Scapy](https://scapy.readthedocs.io/) - Manipulación de paquetes
- [FastAPI](https://fastapi.tiangolo.com/) - Framework web
- [BPF Filters](https://biot.com/capstats/bpf.html) - Sintaxis de filtros

### Ciberseguridad

- [ARP Spoofing](https://en.wikipedia.org/wiki/ARP_spoofing)
- [TCP/IP Guide](http://www.tcpipguide.com/)
- [Wireshark](https://www.wireshark.org/docs/) - Análisis de protocolos

### Herramientas Similares

- **Wireshark** - Análisis de protocolos profundo
- **bettercap** - Framework MITM completo
- **mitmproxy** - Proxy HTTPS interactivo
- **ettercap** - Suite MITM con GUI
- **tcpdump** - Captura en línea de comandos

---

## 🤝 Contribuir

Contribuciones son bienvenidas:

1. Fork el repositorio
2. Crea una rama: `git checkout -b feature/nueva-caracteristica`
3. Commit: `git commit -am 'Añadir característica X'`
4. Push: `git push origin feature/nueva-caracteristica`
5. Abre un Pull Request

---

## 📝 Licencia

```
Educational Use Only - No warranty provided
Solo para fines educativos - Sin garantía
Usar bajo tu propio riesgo y responsabilidad legal
```

---

## 🙏 Agradecimientos

- **Scapy Team** - Por la increíble librería de manipulación de paquetes
- **FastAPI** - Por el framework web moderno y rápido
- **React** - Por la UI reactiva

---

<div align="center">

**⚠️ Úsalo responsablemente. Solo en redes propias. ⚠️**

**Desarrollado con fines educativos en ciberseguridad y pentesting**

</div>
