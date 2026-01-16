import { useState, useEffect, useCallback } from 'react';
import type { MITMHost, MITMStatus } from '../types';
import { api } from '../services/api';

interface MITMPanelProps {
  selectedInterface: string;
}

export function MITMPanel({ selectedInterface }: MITMPanelProps) {
  const [status, setStatus] = useState<MITMStatus | null>(null);
  const [hosts, setHosts] = useState<MITMHost[]>([]);
  const [isScanning, setIsScanning] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Load status on mount
  useEffect(() => {
    refreshStatus();
  }, []);

  const refreshStatus = async () => {
    try {
      const s = await api.getMITMStatus();
      setStatus(s);
      const h = await api.getMITMHosts();
      setHosts(h);
    } catch (e) {
      console.error('Failed to get MITM status:', e);
    }
  };

  const handleScan = useCallback(async () => {
    setIsScanning(true);
    setError(null);
    try {
      // Use timeout 5 and let the backend retry for better device detection
      const h = await api.scanForTargets(undefined, 5);
      setHosts(h);
      await refreshStatus();
    } catch (e: any) {
      setError(e.message || 'Error al escanear');
      console.error('Scan failed:', e);
    } finally {
      setIsScanning(false);
    }
  }, []);

  const handleAddTarget = async (ip: string) => {
    console.log('Adding target:', ip);
    setError(null);
    try {
      const result = await api.addMITMTarget(ip);
      console.log('Add target result:', result);
      await refreshStatus();
    } catch (e: any) {
      console.error('Add target error:', e);
      setError(e.message || 'Error al añadir target');
    }
  };

  const handleRemoveTarget = async (ip: string) => {
    try {
      await api.removeMITMTarget(ip);
      await refreshStatus();
    } catch (e: any) {
      setError(e.message || 'Error al eliminar target');
    }
  };

  const handleAddAll = async () => {
    try {
      await api.addAllMITMTargets();
      await refreshStatus();
    } catch (e: any) {
      setError(e.message || 'Error al añadir targets');
    }
  };

  const handleClearTargets = async () => {
    try {
      await api.clearMITMTargets();
      await refreshStatus();
    } catch (e: any) {
      setError(e.message || 'Error al limpiar targets');
    }
  };

  const handleStart = async () => {
    setError(null);
    try {
      await api.startMITM(selectedInterface || undefined);
      await refreshStatus();
    } catch (e: any) {
      setError(e.message || 'Error al iniciar MITM');
    }
  };

  const handleStop = async () => {
    setError(null);
    try {
      await api.stopMITM();
      await refreshStatus();
    } catch (e: any) {
      setError(e.message || 'Error al detener MITM');
    }
  };

  const isTarget = (ip: string) => status?.targets.includes(ip) ?? false;

  return (
    <div className="card mitm-panel">
      <div className="card-header">
        <h2>🎯 MITM - ARP Spoofing</h2>
        <div className={`status-badge ${status?.is_active ? 'running' : 'stopped'}`}>
          <div className="status-dot" />
          {status?.is_active ? 'Activo' : 'Inactivo'}
        </div>
      </div>
      
      <div className="card-body">
        {error && (
          <div className="error-banner">
            ⚠️ {error}
            <button onClick={() => setError(null)}>✕</button>
          </div>
        )}

        {/* Info banner */}
        <div className="info-banner" style={{ backgroundColor: '#2a1a1a', border: '1px solid #ff6b6b' }}>
          <strong>⚠️ Advertencia - Windows:</strong>
          <p style={{ margin: '0.5rem 0', fontSize: '0.85rem' }}>
            El MITM con ARP Spoofing en Windows puede romper la conexión del dispositivo atacado.
            Windows no reenvía paquetes correctamente incluso con IP forwarding habilitado.
          </p>
          <details style={{ marginTop: '0.5rem' }}>
            <summary style={{ cursor: 'pointer', fontWeight: 'bold' }}>
              🔧 Alternativa recomendada: Gateway Manual
            </summary>
            <div style={{ marginTop: '0.5rem', padding: '0.5rem', backgroundColor: '#1a2a1a', borderRadius: '4px' }}>
              <p>Configura el móvil para usar tu PC como gateway:</p>
              <ol style={{ margin: '0.5rem 0', paddingLeft: '1.5rem', fontSize: '0.8rem' }}>
                <li>En el móvil: Ajustes → Wi-Fi → Tu red → IP Estática</li>
                <li>Gateway: <strong>{status?.our_ip || '192.168.1.74'}</strong> (tu PC)</li>
                <li>DNS: <strong>8.8.8.8</strong></li>
                <li>Inicia la captura en RedScan (sin MITM)</li>
              </ol>
              <p style={{ fontSize: '0.8rem', color: '#4ade80' }}>
                ✅ Esto funciona perfectamente sin romper la conexión
              </p>
            </div>
          </details>
        </div>

        {/* Legacy info banner */}
        <div className="info-banner">
          <strong>ℹ️ Cómo funciona el MITM:</strong>
          <ol style={{ margin: '0.5rem 0', paddingLeft: '1.5rem' }}>
            <li>Escanea la red para descubrir dispositivos</li>
            <li>Selecciona los dispositivos objetivo (targets)</li>
            <li>Inicia el ataque MITM - todo su tráfico pasará por tu PC</li>
            <li>Los paquetes capturados aparecerán en el panel principal</li>
          </ol>
          <small>⚠️ Solo usar en redes propias o con permiso explícito</small>
        </div>

        {/* Status info */}
        {status && (
          <div className="mitm-status-grid">
            <div className="status-item">
              <span className="label">Nuestra IP:</span>
              <span className="value">{status.our_ip || '-'}</span>
            </div>
            <div className="status-item">
              <span className="label">Gateway:</span>
              <span className="value">{status.gateway_ip || '-'}</span>
            </div>
            <div className="status-item">
              <span className="label">Targets:</span>
              <span className="value">{status.targets.length}</span>
            </div>
            <div className="status-item">
              <span className="label">ARP enviados:</span>
              <span className="value">{status.packets_intercepted}</span>
            </div>
          </div>
        )}

        {/* Controls */}
        <div className="mitm-controls">
          <button 
            className="btn btn-primary"
            onClick={handleScan}
            disabled={isScanning || status?.is_active}
          >
            {isScanning ? '🔄 Escaneando...' : '🔍 Escanear Red'}
          </button>
          
          {hosts.length > 0 && !status?.is_active && (
            <>
              <button className="btn" onClick={handleAddAll}>
                ➕ Añadir Todos
              </button>
              <button className="btn" onClick={handleClearTargets}>
                🗑 Limpiar Targets
              </button>
            </>
          )}
          
          <div style={{ flex: 1 }} />
          
          {status?.is_active ? (
            <button className="btn btn-danger" onClick={handleStop}>
              🛑 Detener MITM
            </button>
          ) : (
            <button 
              className="btn btn-success"
              onClick={handleStart}
              disabled={(status?.targets.length ?? 0) === 0}
            >
              ▶️ Iniciar MITM
            </button>
          )}
        </div>

        {/* Current targets */}
        {status && status.targets.length > 0 && (
          <div className="targets-section">
            <h3>🎯 Targets activos ({status.targets.length})</h3>
            <div className="targets-list">
              {status.targets.map(ip => {
                const host = hosts.find(h => h.ip === ip);
                return (
                  <div key={ip} className="target-item active">
                    <span className="target-ip">{ip}</span>
                    {host && <span className="target-vendor">{host.vendor}</span>}
                    {!status.is_active && (
                      <button 
                        className="btn-icon"
                        onClick={() => handleRemoveTarget(ip)}
                        title="Eliminar target"
                      >
                        ✕
                      </button>
                    )}
                  </div>
                );
              })}
            </div>
          </div>
        )}

        {/* Discovered hosts */}
        {hosts.length > 0 && (
          <div className="hosts-section">
            <h3>📡 Dispositivos descubiertos ({hosts.length})</h3>
            <div className="hosts-list">
              {hosts.map(host => (
                <div 
                  key={host.ip} 
                  className={`host-item ${host.is_gateway ? 'gateway' : ''} ${isTarget(host.ip) ? 'targeted' : ''}`}
                >
                  <div className="host-info">
                    <span className="host-ip">
                      {host.ip}
                      {host.is_gateway && <span className="gateway-badge">Gateway</span>}
                    </span>
                    <span className="host-mac">{host.mac}</span>
                    <span className="host-vendor">{host.vendor}</span>
                  </div>
                  <div className="host-actions">
                    {!host.is_gateway && !status?.is_active && (
                      isTarget(host.ip) ? (
                        <button 
                          className="btn btn-small btn-danger"
                          onClick={(e) => {
                            e.preventDefault();
                            e.stopPropagation();
                            handleRemoveTarget(host.ip);
                          }}
                        >
                          ✕ Quitar
                        </button>
                      ) : (
                        <button 
                          className="btn btn-small"
                          onClick={(e) => {
                            e.preventDefault();
                            e.stopPropagation();
                            handleAddTarget(host.ip);
                          }}
                        >
                          + Target
                        </button>
                      )
                    )}
                    {isTarget(host.ip) && (
                      <span className="target-badge">🎯</span>
                    )}
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}

        {hosts.length === 0 && (
          <div className="empty-state">
            <div className="empty-state-icon">🔍</div>
            <p>Escanea la red para descubrir dispositivos</p>
          </div>
        )}
      </div>
    </div>
  );
}
