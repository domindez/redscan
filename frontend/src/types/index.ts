/** API response types */

export interface SnifferStatus {
  is_running: boolean;
  is_paused: boolean;
  interface: string | null;
  filter: string;
  packet_count: number;
  queue_size: number;
  uptime_seconds: number | null;
  start_time: string | null;
}

export interface NetworkInterface {
  name: string;
  description: string;
}

export interface Device {
  ip: string;
  mac: string;
  vendor: string;
  hostname: string | null;
  last_seen: string;
}

export interface Packet {
  id: number;
  timestamp: string;
  length: number;
  layers: string[];
  summary: string;
  src_ip: string | null;
  dst_ip: string | null;
  src_mac: string | null;
  dst_mac: string | null;
  src_port: number | null;
  dst_port: number | null;
  protocol: string | null;
  protocol_hint: string | null;
  ttl?: number;
  tcp_flags?: string[];
  tcp_seq?: number;
  tcp_ack?: number;
  // DNS fields
  dns_id?: number;
  dns_qr?: string;
  dns_queries?: Array<{ name: string; type: string }>;
  dns_answers?: Array<{ name: string; type: string; ttl: number; data: string }>;
  // HTTP fields
  http_method?: string;
  http_path?: string;
  http_host?: string;
  http_user_agent?: string;
  http_status_code?: string;
  http_reason?: string;
  // TLS/SSL fields
  tls_sni?: string;
  tls_type?: string;
  // QUIC fields
  quic_sni?: string;
  // SSDP fields
  ssdp_type?: string;
  ssdp_target?: string;
  ssdp_location?: string;
  // General info field for quick display
  info?: string;
  // ARP fields
  arp_op?: string;
  // ICMP fields
  icmp_type?: number;
  icmp_code?: number;
  icmp_type_name?: string;
  // Payload
  payload_size?: number;
  payload_preview?: string;
}

export interface WebSocketMessage {
  type: 'packet' | 'status' | 'stats' | 'heartbeat' | 'pong';
  data?: Packet | SnifferStatus;
}

export interface ScanRequest {
  network: string;
  timeout: number;
  interface?: string;
}

export interface ScanResponse {
  devices: Device[];
  network: string;
  scan_time: string;
}

export interface Stats {
  sniffer: SnifferStatus;
  scanner: {
    is_scanning: boolean;
    device_count: number;
    last_scan: string | null;
  };
}

// MITM types
export interface MITMHost {
  ip: string;
  mac: string;
  vendor: string;
  hostname: string;
  is_gateway: boolean;
  first_seen: string;
  last_seen: string;
}

export interface MITMStatus {
  is_active: boolean;
  interface: string | null;
  our_ip: string | null;
  our_mac: string | null;
  gateway_ip: string | null;
  gateway_mac: string | null;
  targets: string[];
  hosts_discovered: number;
  packets_intercepted: number;
  uptime_seconds: number;
}
