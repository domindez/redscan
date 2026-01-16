import { useState, useEffect, useCallback, useRef } from 'react';
import type { Packet, Device, SnifferStatus, NetworkInterface } from './types';
import { api } from './services/api';
import { wsClient } from './services/websocket';
import { MITMPanel } from './components/MITMPanel';

const MAX_PACKETS = 500;

function App() {
  // State
  const [packets, setPackets] = useState<Packet[]>([]);
  const [devices, setDevices] = useState<Device[]>([]);
  const [interfaces, setInterfaces] = useState<NetworkInterface[]>([]);
  const [status, setStatus] = useState<SnifferStatus | null>(null);
  const [selectedPacket, setSelectedPacket] = useState<Packet | null>(null);
  const [wsConnected, setWsConnected] = useState(false);
  const [filter, setFilter] = useState('');
  const [selectedInterface, setSelectedInterface] = useState<string>('');
  const [displayFilter, setDisplayFilter] = useState('');
  const [isScanning, setIsScanning] = useState(false);
  const [autoScroll, setAutoScroll] = useState(true);
  const [quickFilter, setQuickFilter] = useState<string>('all');
  
  const tableContainerRef = useRef<HTMLDivElement>(null);
  const autoScrollRef = useRef(autoScroll);

  // Load interfaces on mount
  useEffect(() => {
    api.getInterfaces()
      .then(setInterfaces)
      .catch(console.error);
    
    api.getDevices()
      .then(setDevices)
      .catch(console.error);
      
    api.getSnifferStatus()
      .then(setStatus)
      .catch(console.error);
  }, []);

  // WebSocket connection
  useEffect(() => {
    const unsubMessage = wsClient.onMessage((message) => {
      if (message.type === 'packet' && message.data) {
        setPackets(prev => {
          const newPackets = [...prev, message.data as Packet];
          return newPackets.slice(-MAX_PACKETS);
        });
      } else if (message.type === 'status' && message.data) {
        setStatus(message.data as SnifferStatus);
      }
    });

    const unsubStatus = wsClient.onStatusChange((connected) => {
      setWsConnected(connected);
      if (connected) {
        wsClient.requestStatus();
      }
    });

    wsClient.connect();

    return () => {
      unsubMessage();
      unsubStatus();
      wsClient.disconnect();
    };
  }, []);

  // Keep ref in sync with state
  useEffect(() => {
    autoScrollRef.current = autoScroll;
  }, [autoScroll]);

  // Auto-scroll when new packets arrive
  useEffect(() => {
    if (autoScrollRef.current && tableContainerRef.current) {
      requestAnimationFrame(() => {
        if (tableContainerRef.current) {
          tableContainerRef.current.scrollTop = tableContainerRef.current.scrollHeight;
        }
      });
    }
  }, [packets]);

  // Handlers
  const handleStart = useCallback(async () => {
    try {
      await api.startSniffer(selectedInterface || undefined, filter);
      const newStatus = await api.getSnifferStatus();
      setStatus(newStatus);
    } catch (e) {
      console.error('Failed to start:', e);
    }
  }, [selectedInterface, filter]);

  const handleStop = useCallback(async () => {
    try {
      await api.stopSniffer();
      const newStatus = await api.getSnifferStatus();
      setStatus(newStatus);
    } catch (e) {
      console.error('Failed to stop:', e);
    }
  }, []);

  const handlePause = useCallback(async () => {
    try {
      if (status?.is_paused) {
        await api.resumeSniffer();
      } else {
        await api.pauseSniffer();
      }
      const newStatus = await api.getSnifferStatus();
      setStatus(newStatus);
    } catch (e) {
      console.error('Failed to pause/resume:', e);
    }
  }, [status?.is_paused]);

  const handleClear = useCallback(() => {
    setPackets([]);
    setSelectedPacket(null);
  }, []);

  const handleScan = useCallback(async () => {
    setIsScanning(true);
    try {
      const result = await api.scanNetwork('auto', 3, selectedInterface || undefined);
      setDevices(result.devices);
    } catch (e) {
      console.error('Scan failed:', e);
    } finally {
      setIsScanning(false);
    }
  }, [selectedInterface]);

  // Filter packets for display
  const filteredPackets = packets.filter(p => {
    // Quick filter (protocol-based)
    if (quickFilter !== 'all') {
      switch (quickFilter) {
        case 'dns':
          if (!p.dns_queries?.length && !p.dns_answers?.length) return false;
          break;
        case 'domains':
          // Show only packets with domain info (DNS, TLS SNI, HTTP Host)
          if (!p.dns_queries?.length && !p.tls_sni && !p.http_host && !p.quic_sni) return false;
          break;
        case 'https':
          if (!p.protocol?.toLowerCase().includes('https') && !p.protocol?.toLowerCase().includes('tls')) return false;
          break;
        case 'http':
          if (!p.http_method && !p.http_status_code) return false;
          break;
        case 'noarp':
          if (p.protocol === 'ARP' || p.protocol === 'ICMP') return false;
          break;
      }
    }
    
    // Text search filter
    if (!displayFilter) return true;
    const search = displayFilter.toLowerCase();
    return (
      p.src_ip?.toLowerCase().includes(search) ||
      p.dst_ip?.toLowerCase().includes(search) ||
      p.protocol?.toLowerCase().includes(search) ||
      p.protocol_hint?.toLowerCase().includes(search) ||
      p.summary?.toLowerCase().includes(search) ||
      p.http_host?.toLowerCase().includes(search) ||
      p.tls_sni?.toLowerCase().includes(search) ||
      p.quic_sni?.toLowerCase().includes(search) ||
      p.info?.toLowerCase().includes(search) ||
      p.dns_queries?.some(q => q.name.toLowerCase().includes(search))
    );
  });

  const getProtocolClass = (protocol: string | null | undefined): string => {
    if (!protocol) return '';
    const p = protocol.toLowerCase();
    if (p === 'http' || p === 'https') return 'protocol-http';
    if (p === 'dns') return 'protocol-dns';
    if (p === 'tcp') return 'protocol-tcp';
    if (p === 'udp') return 'protocol-udp';
    if (p === 'arp') return 'protocol-arp';
    if (p === 'icmp') return 'protocol-icmp';
    return '';
  };

  const formatTime = (timestamp: string): string => {
    const date = new Date(timestamp);
    const time = date.toLocaleTimeString('es-ES', { 
      hour: '2-digit', 
      minute: '2-digit', 
      second: '2-digit'
    });
    const ms = date.getMilliseconds().toString().padStart(3, '0');
    return `${time}.${ms}`;
  };

  return (
    <div className="app">
      <header className="header">
        <h1>
          🔴 <span>Red</span>Scan
        </h1>
        <div className="connection-status">
          <div className={`connection-dot ${wsConnected ? 'connected' : 'disconnected'}`} />
          {wsConnected ? 'Conectado' : 'Desconectado'}
        </div>
      </header>

      <main className="main">
        {/* Controls */}
        <div className="card controls">
          <div className="card-body">
            <div className="controls-row">
              {/* Sniffer controls */}
              <button 
                className={`btn ${status?.is_running ? 'btn-danger' : 'btn-primary'}`}
                onClick={status?.is_running ? handleStop : handleStart}
              >
                {status?.is_running ? '⏹ Detener' : '▶ Iniciar'} Captura
              </button>
              
              {status?.is_running && (
                <button 
                  className="btn btn-warning"
                  onClick={handlePause}
                >
                  {status?.is_paused ? '▶ Reanudar' : '⏸ Pausar'}
                </button>
              )}
              
              <button className="btn" onClick={handleClear}>
                🗑 Limpiar
              </button>

              <button 
                className="btn" 
                onClick={handleScan}
                disabled={isScanning}
              >
                {isScanning ? '🔄 Escaneando...' : '🔍 Escanear Red'}
              </button>

              <div style={{ flex: 1 }} />

              {/* Interface selector */}
              <select 
                className="select"
                value={selectedInterface}
                onChange={(e) => setSelectedInterface(e.target.value)}
                disabled={status?.is_running}
              >
                <option value="">Interfaz (auto)</option>
                {interfaces.map(iface => (
                  <option key={iface.name} value={iface.name}>
                    {iface.name}
                  </option>
                ))}
              </select>

              {/* BPF Filter */}
              <div className="filter-group">
                <label>BPF:</label>
                <input 
                  type="text"
                  className="input"
                  placeholder="ej: tcp port 80"
                  value={filter}
                  onChange={(e) => setFilter(e.target.value)}
                  disabled={status?.is_running}
                />
              </div>

              {/* Display filter */}
              <div className="filter-group">
                <label>Filtro:</label>
                <input 
                  type="text"
                  className="input"
                  placeholder="Filtrar resultados..."
                  value={displayFilter}
                  onChange={(e) => setDisplayFilter(e.target.value)}
                />
              </div>

              {/* Status */}
              <div className={`status-badge ${status?.is_running ? (status?.is_paused ? 'paused' : 'running') : 'stopped'}`}>
                <div className="status-dot" />
                {status?.is_running 
                  ? (status?.is_paused ? 'Pausado' : 'Capturando')
                  : 'Detenido'
                }
              </div>
            </div>

            {/* Quick Filters Row */}
            <div className="quick-filters" style={{ marginTop: '0.75rem', display: 'flex', gap: '0.5rem', flexWrap: 'wrap', alignItems: 'center' }}>
              <span style={{ fontSize: '0.8rem', color: 'var(--text-secondary)' }}>Filtros rápidos:</span>
              {[
                { id: 'all', label: '📋 Todo', title: 'Mostrar todos los paquetes' },
                { id: 'domains', label: '🌐 Dominios', title: 'Solo DNS, HTTPS con SNI, HTTP con Host' },
                { id: 'dns', label: '🔍 DNS', title: 'Solo consultas DNS' },
                { id: 'https', label: '🔒 HTTPS', title: 'Solo tráfico HTTPS/TLS' },
                { id: 'noarp', label: '🚫 Sin ARP/ICMP', title: 'Ocultar ARP e ICMP' },
              ].map(f => (
                <button
                  key={f.id}
                  className={`btn btn-small ${quickFilter === f.id ? 'btn-active' : ''}`}
                  onClick={() => setQuickFilter(f.id)}
                  title={f.title}
                  style={{
                    padding: '0.25rem 0.5rem',
                    fontSize: '0.75rem',
                    backgroundColor: quickFilter === f.id ? 'var(--accent)' : undefined,
                    color: quickFilter === f.id ? 'white' : undefined,
                  }}
                >
                  {f.label}
                </button>
              ))}
            </div>

            {/* Stats */}
            <div className="stats-grid" style={{ marginTop: '1rem' }}>
              <div className="stat-item">
                <div className="stat-value">{status?.packet_count ?? 0}</div>
                <div className="stat-label">Paquetes Capturados</div>
              </div>
              <div className="stat-item">
                <div className="stat-value">{filteredPackets.length}</div>
                <div className="stat-label">Mostrando</div>
              </div>
              <div className="stat-item">
                <div className="stat-value">{devices.length}</div>
                <div className="stat-label">Dispositivos</div>
              </div>
              <div className="stat-item">
                <div className="stat-value">
                  {status?.uptime_seconds 
                    ? `${Math.floor(status.uptime_seconds)}s`
                    : '-'
                  }
                </div>
                <div className="stat-label">Tiempo Activo</div>
              </div>
            </div>
          </div>
        </div>

        {/* Devices Panel */}
        <div className="card devices-panel">
          <div className="card-header">
            <h2>📱 Dispositivos ({devices.length})</h2>
            <button 
              className="btn" 
              onClick={handleScan}
              disabled={isScanning}
              style={{ padding: '0.25rem 0.5rem', fontSize: '0.75rem' }}
            >
              🔄
            </button>
          </div>
          <div className="card-body">
            <div className="device-list">
              {devices.length === 0 ? (
                <div className="empty-state">
                  <div className="empty-state-icon">📡</div>
                  <p>Escanea la red para descubrir dispositivos</p>
                </div>
              ) : (
                devices.map((device) => (
                  <div key={device.mac} className="device-item">
                    <div className="device-ip">{device.ip}</div>
                    <div className="device-mac">{device.mac}</div>
                    <div className="device-vendor">{device.vendor}</div>
                    {device.hostname && (
                      <div className="device-hostname">{device.hostname}</div>
                    )}
                  </div>
                ))
              )}
            </div>
          </div>
          
          {/* MITM Panel */}
          <MITMPanel selectedInterface={selectedInterface} />
        </div>

        {/* Packets Panel */}
        <div className="card packets-panel">
          <div className="card-header">
            <h2>📦 Paquetes</h2>
            <label style={{ fontSize: '0.75rem', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
              <input 
                type="checkbox" 
                checked={autoScroll}
                onChange={(e) => setAutoScroll(e.target.checked)}
              />
              Auto-scroll
            </label>
          </div>
          <div className="card-body">
            <div className="packets-table-container" ref={tableContainerRef}>
              {filteredPackets.length === 0 ? (
                <div className="empty-state">
                  <div className="empty-state-icon">📭</div>
                  <p>
                    {status?.is_running 
                      ? 'Esperando paquetes...'
                      : 'Inicia la captura para ver paquetes'
                    }
                  </p>
                </div>
              ) : (
                <table className="packets-table">
                  <thead>
                    <tr>
                      <th>#</th>
                      <th>Hora</th>
                      <th>Origen</th>
                      <th>Destino</th>
                      <th>Protocolo</th>
                      <th>Tamaño</th>
                      <th>Info</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredPackets.map((packet) => (
                      <tr 
                        key={packet.id}
                        onClick={() => setSelectedPacket(packet)}
                        style={{ 
                          cursor: 'pointer',
                          backgroundColor: selectedPacket?.id === packet.id 
                            ? 'var(--bg-tertiary)' 
                            : undefined
                        }}
                      >
                        <td>{packet.id}</td>
                        <td>{formatTime(packet.timestamp)}</td>
                        <td>
                          {packet.src_ip ?? packet.src_mac ?? '-'}
                          {packet.src_port && `:${packet.src_port}`}
                        </td>
                        <td>
                          {packet.dst_ip ?? packet.dst_mac ?? '-'}
                          {packet.dst_port && `:${packet.dst_port}`}
                        </td>
                        <td>
                          <span className={`protocol-badge ${getProtocolClass(packet.protocol_hint || packet.protocol)}`}>
                            {packet.protocol_hint || packet.protocol || '-'}
                          </span>
                        </td>
                        <td>{packet.length}</td>
                        <td style={{ maxWidth: '300px', overflow: 'hidden', textOverflow: 'ellipsis' }}>
                          {getPacketInfo(packet)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>
            
            {/* Packet Detail */}
            {selectedPacket && (
              <div className="packet-detail">
                <div className="packet-detail-grid">
                  <div className="detail-item">
                    <span className="detail-label">ID</span>
                    <span className="detail-value">{selectedPacket.id}</span>
                  </div>
                  <div className="detail-item">
                    <span className="detail-label">Timestamp</span>
                    <span className="detail-value">{selectedPacket.timestamp}</span>
                  </div>
                  <div className="detail-item">
                    <span className="detail-label">Capas</span>
                    <span className="detail-value">{selectedPacket.layers.join(' → ')}</span>
                  </div>
                  {selectedPacket.src_mac && (
                    <div className="detail-item">
                      <span className="detail-label">MAC Origen</span>
                      <span className="detail-value">{selectedPacket.src_mac}</span>
                    </div>
                  )}
                  {selectedPacket.dst_mac && (
                    <div className="detail-item">
                      <span className="detail-label">MAC Destino</span>
                      <span className="detail-value">{selectedPacket.dst_mac}</span>
                    </div>
                  )}
                  {selectedPacket.ttl && (
                    <div className="detail-item">
                      <span className="detail-label">TTL</span>
                      <span className="detail-value">{selectedPacket.ttl}</span>
                    </div>
                  )}
                  {selectedPacket.tcp_flags && (
                    <div className="detail-item">
                      <span className="detail-label">TCP Flags</span>
                      <span className="detail-value">{selectedPacket.tcp_flags.join(', ')}</span>
                    </div>
                  )}
                  {selectedPacket.dns_queries && selectedPacket.dns_queries.length > 0 && (
                    <div className="detail-item">
                      <span className="detail-label">DNS Query</span>
                      <span className="detail-value">
                        {selectedPacket.dns_queries.map(q => `${q.name} (${q.type})`).join(', ')}
                      </span>
                    </div>
                  )}
                  {selectedPacket.http_host && (
                    <div className="detail-item">
                      <span className="detail-label">HTTP Host</span>
                      <span className="detail-value">{selectedPacket.http_host}</span>
                    </div>
                  )}
                  {selectedPacket.http_path && (
                    <div className="detail-item">
                      <span className="detail-label">HTTP Path</span>
                      <span className="detail-value">{selectedPacket.http_path}</span>
                    </div>
                  )}
                  {selectedPacket.tls_sni && (
                    <div className="detail-item">
                      <span className="detail-label">TLS Server Name (SNI)</span>
                      <span className="detail-value" style={{ fontWeight: 'bold', color: 'var(--accent)' }}>
                        {selectedPacket.tls_sni}
                      </span>
                    </div>
                  )}
                  {selectedPacket.quic_sni && (
                    <div className="detail-item">
                      <span className="detail-label">QUIC Server Name</span>
                      <span className="detail-value" style={{ fontWeight: 'bold', color: 'var(--accent)' }}>
                        {selectedPacket.quic_sni}
                      </span>
                    </div>
                  )}
                  {selectedPacket.dns_answers && selectedPacket.dns_answers.length > 0 && (
                    <div className="detail-item" style={{ gridColumn: '1 / -1' }}>
                      <span className="detail-label">DNS Answers</span>
                      <span className="detail-value">
                        {selectedPacket.dns_answers.map((a, i) => (
                          <div key={i} style={{ marginBottom: '0.25rem' }}>
                            {a.name} → <strong>{a.data}</strong> (TTL: {a.ttl}s)
                          </div>
                        ))}
                      </span>
                    </div>
                  )}
                  {selectedPacket.payload_preview && (
                    <div className="detail-item" style={{ gridColumn: '1 / -1' }}>
                      <span className="detail-label">Payload Preview</span>
                      <span className="detail-value" style={{ 
                        fontFamily: 'monospace', 
                        whiteSpace: 'pre-wrap',
                        wordBreak: 'break-all',
                        fontSize: '0.75rem'
                      }}>
                        {selectedPacket.payload_preview}
                      </span>
                    </div>
                  )}
                </div>
              </div>
            )}
          </div>
        </div>
      </main>
    </div>
  );
}

function getPacketInfo(packet: Packet): string {
  // Use info field if available (set by backend parser)
  if (packet.info) {
    return packet.info;
  }
  
  // DNS
  if (packet.dns_queries && packet.dns_queries.length > 0) {
    const query = packet.dns_queries[0];
    return `${packet.dns_qr}: ${query.name} (${query.type})`;
  }
  if (packet.dns_answers && packet.dns_answers.length > 0) {
    const answer = packet.dns_answers[0];
    return `Response: ${answer.name} → ${answer.data}`;
  }
  
  // TLS/HTTPS with SNI
  if (packet.tls_sni) {
    return `TLS → ${packet.tls_sni}`;
  }
  
  // QUIC/HTTP3 with SNI
  if (packet.quic_sni) {
    return `QUIC → ${packet.quic_sni}`;
  }
  
  // HTTP
  if (packet.http_method) {
    return `${packet.http_method} ${packet.http_path || '/'} ${packet.http_host ? `Host: ${packet.http_host}` : ''}`.trim();
  }
  if (packet.http_status_code) {
    return `HTTP ${packet.http_status_code} ${packet.http_reason || ''}`;
  }
  
  // ARP
  if (packet.arp_op) {
    return `ARP ${packet.arp_op}: ${packet.src_ip} → ${packet.dst_ip}`;
  }
  
  // ICMP
  if (packet.icmp_type_name) {
    return packet.icmp_type_name;
  }
  
  // TCP flags
  if (packet.tcp_flags && packet.tcp_flags.length > 0) {
    return `[${packet.tcp_flags.join(', ')}]`;
  }
  
  return packet.summary?.substring(0, 80) || '';
}

export default App;
