/** API client for RedScan backend */

import type { 
  SnifferStatus, 
  NetworkInterface, 
  Device, 
  ScanResponse,
  Stats,
  MITMStatus,
  MITMHost
} from '../types';

const API_BASE = '/api';

class ApiClient {
  private async request<T>(
    endpoint: string, 
    options?: RequestInit
  ): Promise<T> {
    const response = await fetch(`${API_BASE}${endpoint}`, {
      headers: {
        'Content-Type': 'application/json',
      },
      ...options,
    });

    if (!response.ok) {
      const error = await response.json().catch(() => ({ detail: 'Unknown error' }));
      throw new Error(error.detail || `HTTP ${response.status}`);
    }

    return response.json();
  }

  // Sniffer endpoints
  async getSnifferStatus(): Promise<SnifferStatus> {
    return this.request('/sniffer/status');
  }

  async startSniffer(
    iface?: string, 
    bpfFilter: string = ''
  ): Promise<{ status: string; message: string }> {
    return this.request('/sniffer/start', {
      method: 'POST',
      body: JSON.stringify({ interface: iface, bpf_filter: bpfFilter }),
    });
  }

  async stopSniffer(): Promise<{ status: string; message: string }> {
    return this.request('/sniffer/stop', { method: 'POST' });
  }

  async pauseSniffer(): Promise<{ status: string; message: string }> {
    return this.request('/sniffer/pause', { method: 'POST' });
  }

  async resumeSniffer(): Promise<{ status: string; message: string }> {
    return this.request('/sniffer/resume', { method: 'POST' });
  }

  async setFilter(bpfFilter: string): Promise<{ status: string; message: string }> {
    return this.request('/sniffer/filter', {
      method: 'POST',
      body: JSON.stringify({ bpf_filter: bpfFilter }),
    });
  }

  // Network endpoints
  async getInterfaces(): Promise<NetworkInterface[]> {
    return this.request('/interfaces');
  }

  async getDevices(): Promise<Device[]> {
    return this.request('/devices');
  }

  async scanNetwork(
    network: string = 'auto',
    timeout: number = 3,
    iface?: string
  ): Promise<ScanResponse> {
    return this.request('/scan', {
      method: 'POST',
      body: JSON.stringify({ network, timeout, interface: iface }),
    });
  }

  async scanNetworkAsync(
    network: string = 'auto',
    timeout: number = 3,
    iface?: string
  ): Promise<{ status: string; message: string }> {
    return this.request('/scan/async', {
      method: 'POST',
      body: JSON.stringify({ network, timeout, interface: iface }),
    });
  }

  // Stats
  async getStats(): Promise<Stats> {
    return this.request('/stats');
  }

  // ============== MITM Endpoints ==============
  
  async getMITMStatus(): Promise<MITMStatus> {
    return this.request('/mitm/status');
  }

  async setMITMInterface(iface: string): Promise<{ status: string }> {
    return this.request('/mitm/interface', {
      method: 'POST',
      body: JSON.stringify({ interface: iface }),
    });
  }

  async scanForTargets(ipRange?: string, timeout: number = 3): Promise<MITMHost[]> {
    return this.request('/mitm/scan', {
      method: 'POST',
      body: JSON.stringify({ ip_range: ipRange, timeout }),
    });
  }

  async getMITMHosts(): Promise<MITMHost[]> {
    return this.request('/mitm/hosts');
  }

  async addMITMTarget(ip: string): Promise<{ status: string; targets: string[] }> {
    return this.request('/mitm/target/add', {
      method: 'POST',
      body: JSON.stringify({ ip }),
    });
  }

  async removeMITMTarget(ip: string): Promise<{ status: string; targets: string[] }> {
    return this.request('/mitm/target/remove', {
      method: 'POST',
      body: JSON.stringify({ ip }),
    });
  }

  async addAllMITMTargets(): Promise<{ status: string; count: number; targets: string[] }> {
    return this.request('/mitm/target/all', { method: 'POST' });
  }

  async clearMITMTargets(): Promise<{ status: string }> {
    return this.request('/mitm/target/clear', { method: 'POST' });
  }

  async getMITMTargets(): Promise<{ targets: string[] }> {
    return this.request('/mitm/targets');
  }

  async startMITM(iface?: string): Promise<{ status: string; message: string; targets?: string[] }> {
    return this.request('/mitm/start', {
      method: 'POST',
      body: JSON.stringify({ interface: iface }),
    });
  }

  async stopMITM(): Promise<{ status: string; message: string }> {
    return this.request('/mitm/stop', { method: 'POST' });
  }

  async detectGateway(): Promise<{ ip: string; mac: string }> {
    return this.request('/mitm/gateway');
  }
}

export const api = new ApiClient();
