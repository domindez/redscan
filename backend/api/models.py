"""Pydantic models for API requests and responses."""
from pydantic import BaseModel, Field
from typing import Optional, List
from datetime import datetime


class SnifferStartRequest(BaseModel):
    """Request to start packet capture."""
    interface: Optional[str] = Field(None, description="Network interface name")
    bpf_filter: str = Field("", description="Berkeley Packet Filter string")


class SnifferStatusResponse(BaseModel):
    """Sniffer status response."""
    is_running: bool
    is_paused: bool
    interface: Optional[str]
    filter: str
    packet_count: int
    queue_size: int
    uptime_seconds: Optional[float]
    start_time: Optional[str]


class NetworkInterface(BaseModel):
    """Network interface information."""
    name: str
    description: str


class Device(BaseModel):
    """Discovered network device."""
    ip: str
    mac: str
    vendor: str
    hostname: Optional[str]
    last_seen: str


class ScanRequest(BaseModel):
    """Request to scan network."""
    network: str = Field("auto", description="Network range in CIDR notation or 'auto'")
    timeout: int = Field(5, ge=1, le=15, description="Scan timeout in seconds (increased for better mobile device detection)")
    interface: Optional[str] = Field(None, description="Network interface to use")


class ScanResponse(BaseModel):
    """Network scan response."""
    devices: List[Device]
    network: str
    scan_time: str


class FilterRequest(BaseModel):
    """Request to update capture filter."""
    bpf_filter: str = Field(..., description="BPF filter string")


class StatsResponse(BaseModel):
    """Overall statistics response."""
    sniffer: dict
    scanner: dict


class PacketData(BaseModel):
    """Parsed packet data."""
    id: int
    timestamp: str
    length: int
    layers: List[str]
    summary: str
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    src_mac: Optional[str] = None
    dst_mac: Optional[str] = None
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    protocol: Optional[str] = None
    protocol_hint: Optional[str] = None
    # Additional fields depending on protocol
    class Config:
        extra = "allow"


# ============== MITM Models ==============

class MITMHost(BaseModel):
    """Discovered host for MITM."""
    ip: str
    mac: str
    vendor: str = "Unknown"
    hostname: str = ""
    is_gateway: bool = False
    first_seen: str
    last_seen: str


class MITMStatusResponse(BaseModel):
    """MITM status response."""
    is_active: bool
    interface: Optional[str]
    our_ip: Optional[str]
    our_mac: Optional[str]
    gateway_ip: Optional[str]
    gateway_mac: Optional[str]
    targets: List[str]
    hosts_discovered: int
    packets_intercepted: int
    uptime_seconds: float


class MITMScanRequest(BaseModel):
    """Request to scan network for MITM targets."""
    ip_range: Optional[str] = Field(None, description="IP range to scan (e.g., '192.168.1.0/24'). Auto-detect if null.")
    timeout: int = Field(5, ge=1, le=15, description="Scan timeout in seconds")


class MITMTargetRequest(BaseModel):
    """Request to add/remove MITM target."""
    ip: str = Field(..., description="Target IP address")


class MITMStartRequest(BaseModel):
    """Request to start MITM."""
    interface: Optional[str] = Field(None, description="Network interface to use")
