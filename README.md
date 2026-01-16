# RedScan - Network Traffic Monitor

Una aplicación web local para monitorear el tráfico de red, visualizar dispositivos conectados y analizar paquetes en tiempo real. Ideal para aprender ciberseguridad.

## ⚠️ Requisitos Previos

### 1. Instalar Npcap (Obligatorio)

Scapy necesita Npcap para capturar paquetes en Windows.

1. Descarga Npcap desde: https://npcap.com/#download
2. Ejecuta el instalador **como Administrador**
3. **Importante**: Marca la opción "Install Npcap in WinPcap API-compatible Mode"
4. Completa la instalación

### 2. Python 3.10+

Asegúrate de tener Python 3.10 o superior instalado.

### 3. Node.js 18+ (para el frontend)

Necesario solo si quieres modificar el frontend.

## 🚀 Instalación

### Backend (Python)

```powershell
# Crear entorno virtual
python -m venv venv

# Activar entorno virtual
.\venv\Scripts\Activate

# Instalar dependencias
pip install -r requirements.txt
```

### Frontend (TypeScript/React)

```powershell
cd frontend
npm install
```

## ▶️ Ejecutar la Aplicación

### Opción 1: Desarrollo (backend y frontend separados)

**Terminal 1 - Backend (ejecutar como Administrador):**

```powershell
# Activar entorno virtual
.\venv\Scripts\Activate

# Ejecutar servidor
python -m uvicorn backend.main:app --reload --host 127.0.0.1 --port 8000
```

**Terminal 2 - Frontend:**

```powershell
cd frontend
npm run dev
```

Abre http://localhost:5173 en tu navegador.

### Opción 2: Producción (frontend compilado)

```powershell
# Compilar frontend
cd frontend
npm run build
cd ..

# Ejecutar backend (como Administrador)
python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

Abre http://localhost:8000 en tu navegador.

## 🔧 Uso

### Captura de Paquetes

1. Haz clic en **▶ Iniciar Captura** para comenzar a capturar tráfico
2. Los paquetes aparecerán en tiempo real en la tabla
3. Haz clic en un paquete para ver sus detalles
4. Usa **⏸ Pausar** para detener temporalmente sin perder el estado
5. Usa **⏹ Detener** para finalizar la captura

### Filtros BPF (Berkeley Packet Filter)

Antes de iniciar la captura, puedes especificar un filtro BPF:

| Filtro                        | Descripción                       |
| ----------------------------- | --------------------------------- |
| `tcp port 80`                 | Solo tráfico HTTP                 |
| `tcp port 443`                | Solo tráfico HTTPS                |
| `udp port 53`                 | Solo consultas DNS                |
| `host 192.168.1.1`            | Tráfico hacia/desde IP específica |
| `net 192.168.1.0/24`          | Tráfico de la subred              |
| `not port 22`                 | Todo excepto SSH                  |
| `tcp and port 80 or port 443` | HTTP y HTTPS                      |

### Escaneo de Red

1. Haz clic en **🔍 Escanear Red** para descubrir dispositivos
2. El escaneo usa ARP para encontrar hosts activos
3. Muestra IP, MAC, fabricante y hostname (si disponible)

### Filtro de Visualización

Usa el campo "Filtro" para buscar en los paquetes capturados:

- Busca por IP, protocolo, dominio DNS, host HTTP, etc.
- No afecta la captura, solo filtra lo que se muestra

## 📁 Estructura del Proyecto

```
redscan/
├── backend/
│   ├── main.py           # Aplicación FastAPI
│   ├── config.py         # Configuración
│   ├── api/
│   │   ├── routes.py     # Endpoints REST
│   │   ├── websocket.py  # WebSocket para streaming
│   │   └── models.py     # Modelos Pydantic
│   ├── core/
│   │   ├── sniffer.py    # Captura de paquetes con Scapy
│   │   └── scanner.py    # Escaneo de red
│   └── parsers/
│       └── packet_parser.py  # Análisis de protocolos
├── frontend/
│   ├── src/
│   │   ├── App.tsx       # Componente principal
│   │   ├── types/        # Tipos TypeScript
│   │   └── services/     # Clientes API y WebSocket
│   └── ...
├── requirements.txt
└── README.md
```

## 🔒 Consideraciones de Seguridad

- **Ejecutar como Administrador**: La captura de paquetes requiere privilegios elevados
- **Solo uso local**: Esta herramienta está diseñada para pruebas en tu propia red
- **No interceptar tráfico ajeno**: Usa solo en redes donde tengas autorización
- **Propósito educativo**: Diseñado para aprender sobre redes y ciberseguridad

## 📝 Protocolos Soportados

El analizador de paquetes detecta y parsea:

- **Capa 2**: Ethernet, ARP
- **Capa 3**: IPv4, IPv6, ICMP
- **Capa 4**: TCP, UDP
- **Capa 7**: HTTP, DNS

Para cada protocolo, extrae información relevante como:

- Flags TCP (SYN, ACK, FIN, RST)
- Consultas y respuestas DNS
- Métodos HTTP, hosts y paths
- Tipos de mensajes ICMP
- Operaciones ARP

## 🐛 Solución de Problemas

### "No se pueden capturar paquetes"

- Verifica que Npcap esté instalado correctamente
- Ejecuta la aplicación como Administrador
- Comprueba que el firewall no esté bloqueando

### "Error al conectar WebSocket"

- Asegúrate de que el backend esté corriendo
- Verifica que el puerto 8000 esté disponible
- Comprueba la consola del navegador para errores

### "No se detectan interfaces"

- Reinstala Npcap con modo compatibilidad WinPcap
- Reinicia el sistema después de instalar Npcap

## 📚 Recursos para Aprender

- [Scapy Documentation](https://scapy.readthedocs.io/)
- [Wireshark Display Filters](https://wiki.wireshark.org/DisplayFilters)
- [BPF Filter Syntax](https://biot.com/capstats/bpf.html)
- [TCP/IP Guide](http://www.tcpipguide.com/)
