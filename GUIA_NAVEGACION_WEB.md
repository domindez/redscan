# 🌐 Guía para Capturar Navegación Web

Esta guía te explica cómo ver las páginas web que visitas desde tu móvil u otros dispositivos usando RedScan.

## 📊 ¿Qué Puedo Ver?

### ✅ Sí Puedes Ver:

1. **Consultas DNS** - Todos los dominios que tu dispositivo intenta resolver
   - Ejemplo: `google.com`, `facebook.com`, `youtube.com`
2. **Conexiones HTTPS (parcial)** - El nombre del servidor (SNI) al que te conectas
   - Ejemplo: `www.amazon.com`, `api.twitter.com`
   - ⚠️ NO puedes ver el contenido cifrado (es seguro)
3. **Peticiones HTTP** - URLs completas y contenido de sitios sin cifrar
   - Ejemplo: `GET /index.html` en `http://example.com`
   - ⚠️ Muy pocos sitios usan HTTP hoy en día

### ❌ No Puedes Ver:

- **Contenido cifrado HTTPS** - Las páginas, contraseñas, mensajes están cifrados
- **Datos dentro de VPNs** - Si el dispositivo usa VPN, todo está encriptado
- **Aplicaciones con certificado pinning** - Apps bancarias, etc.

---

## 🎯 Cómo Capturar Navegación Web

### Opción 1: Captura Todo (Recomendado)

1. **Escanea la red** para encontrar tu móvil
2. **Inicia captura** sin filtros BPF
3. **Usa el filtro de búsqueda** (derecha) con la IP de tu móvil: `192.168.1.160`
4. **Navega desde tu móvil** - abre Chrome, Safari, etc.

Verás:

- `DNS Query: google.com` → Cuando busques en Google
- `TLS Client Hello → www.youtube.com` → Cuando abras YouTube
- Las IPs de los servidores a los que te conectas

### Opción 2: Solo DNS y Web

Usa este filtro BPF antes de iniciar:

```
(port 53) or (port 80) or (port 443)
```

Esto captura:

- Puerto 53: DNS (resolución de nombres)
- Puerto 80: HTTP (raro hoy en día)
- Puerto 443: HTTPS (solo el handshake TLS con SNI)

### Opción 3: Solo de/hacia Tu Móvil

```
host 192.168.1.160
```

Cambia `192.168.1.160` por la IP de tu dispositivo.

### Opción 4: DNS + HTTP/HTTPS de un dispositivo específico

```
(host 192.168.1.160) and ((port 53) or (port 80) or (port 443))
```

---

## 📖 Interpretando los Resultados

### Ejemplo 1: Consulta DNS

```
Protocolo: DNS
Info: Query: www.google.com (A)
```

**Significa:** Tu móvil está preguntando "¿cuál es la IP de www.google.com?"

### Ejemplo 2: Conexión HTTPS

```
Protocolo: HTTPS (www.youtube.com)
Info: TLS Client Hello → www.youtube.com
```

**Significa:** Tu móvil está iniciando una conexión cifrada a YouTube.

- ✅ Puedes ver el dominio (www.youtube.com)
- ❌ NO puedes ver qué vídeo estás viendo

### Ejemplo 3: Petición HTTP (raro)

```
Protocolo: HTTP
Info: GET /index.html Host: example.com
```

**Significa:** Petición HTTP sin cifrar (muy poco común hoy).

---

## 💡 Tips Útiles

### Ver Solo Páginas Web de Tu Móvil

1. Filtra por la IP de tu móvil: `192.168.1.160`
2. Observa la columna "Protocolo":
   - `DNS` → Dominios que está consultando
   - `HTTPS (dominio.com)` → Sitios web que está visitando
   - `HTTP` → Sitios sin cifrar (raros)

### Detectar Qué Apps Usan

- `TLS → api.spotify.com` → Está usando Spotify
- `DNS Query: api.whatsapp.net` → Está usando WhatsApp
- `TLS → graph.facebook.com` → Está usando Facebook/Instagram

### Ver Actividad en Tiempo Real

1. Activa "Auto-scroll"
2. Filtra por tu IP
3. Abre apps o navega desde tu móvil
4. ¡Observa los paquetes en tiempo real!

---

## 🔍 Filtros BPF Útiles

### Solo tráfico web de un dispositivo

```
host 192.168.1.160 and (port 80 or port 443)
```

### Solo DNS de toda la red

```
port 53
```

### HTTP + HTTPS + DNS

```
port 53 or port 80 or port 443
```

### Excluir tráfico local

```
not net 192.168.1.0/24
```

### Solo tráfico hacia internet (no local)

```
not (dst net 192.168.0.0/16 or dst net 10.0.0.0/8)
```

---

## ⚠️ Limitaciones Importantes

### HTTPS es Seguro

- Solo ves el **nombre del servidor** (SNI)
- NO ves URLs completas, formularios, contraseñas, contenido
- Esto es **por diseño** - HTTPS protege tu privacidad

### Aplicaciones Modernas

- Muchas apps usan **certificado pinning**
- Algunas usan **DNS sobre HTTPS (DoH)** que oculta las consultas DNS
- Apps bancarias y de seguridad son especialmente protegidas

### Cifrado Adicional

- Si usas **VPN**, todo el tráfico está cifrado y no verás nada útil
- **Tor** y proxies similares ocultan completamente el destino

---

## 🎓 Ejemplo Práctico

### Paso a Paso: Ver Sitios que Visitas

1. **Escanea la red**:

   - Click en "🔍 Escanear Red"
   - Encuentra tu móvil (ej: 192.168.1.160)

2. **Configura el filtro BPF**:

   - Escribe: `host 192.168.1.160 and (port 53 or port 443)`
   - Esto captura DNS y HTTPS de tu móvil

3. **Inicia la captura**:

   - Click en "▶ Iniciar Captura"

4. **Navega desde tu móvil**:

   - Abre Chrome/Safari
   - Visita: www.google.com

5. **Observa los paquetes**:

   ```
   DNS Query: google.com (A)
   DNS Response: google.com → 142.250.185.46
   TLS Client Hello → www.google.com
   ```

6. **Interpreta**:
   - Primera línea: Tu móvil pregunta por la IP de Google
   - Segunda línea: El servidor DNS responde con la IP
   - Tercera línea: Tu móvil se conecta a Google por HTTPS

---

## 🛡️ Privacidad y Ética

- ✅ **Úsalo en tu propia red**
- ✅ **Con tus propios dispositivos**
- ✅ **Para aprender sobre redes**
- ❌ **NO espíes a otros sin permiso**
- ❌ **NO interceptes tráfico ajeno**
- ❌ **NO uses en redes públicas sin autorización**

---

## 📚 Recursos Adicionales

- [Documentación BPF](https://biot.com/capstats/bpf.html)
- [Cómo funciona TLS/SSL](https://howhttps.works/)
- [DNS Explained](https://howdns.works/)
- [Wireshark Display Filters](https://wiki.wireshark.org/DisplayFilters)
