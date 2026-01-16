"""REST API routes for RedScan."""
from fastapi import APIRouter, HTTPException
from typing import List

from backend.api.models import (
    SnifferStartRequest,
    SnifferStatusResponse,
    NetworkInterface,
    Device,
    ScanRequest,
    ScanResponse,
    FilterRequest,
    StatsResponse,
    MITMHost,
    MITMStatusResponse,
    MITMScanRequest,
    MITMTargetRequest,
    MITMStartRequest,
)
from backend.core.sniffer import PacketSniffer
from backend.core.scanner import NetworkScanner
from backend.core.mitm import mitm_controller
from datetime import datetime


router = APIRouter(tags=["api"])

# These will be set from main.py
_sniffer: PacketSniffer = None
_scanner: NetworkScanner = None


def set_instances(sniffer: PacketSniffer, scanner: NetworkScanner):
    """Set sniffer and scanner instances."""
    global _sniffer, _scanner
    _sniffer = sniffer
    _scanner = scanner


# ============== Sniffer Endpoints ==============

@router.get("/sniffer/status", response_model=SnifferStatusResponse)
async def get_sniffer_status():
    """Get current sniffer status."""
    if not _sniffer:
        raise HTTPException(status_code=500, detail="Sniffer not initialized")
    return _sniffer.get_stats()


@router.post("/sniffer/start")
async def start_sniffer(request: SnifferStartRequest):
    """Start packet capture."""
    if not _sniffer:
        raise HTTPException(status_code=500, detail="Sniffer not initialized")
    
    if _sniffer.is_running:
        return {"status": "already_running", "message": "Sniffer is already running"}
    
    success = _sniffer.start(
        interface=request.interface,
        bpf_filter=request.bpf_filter
    )
    
    if success:
        return {"status": "started", "message": "Sniffer started successfully"}
    else:
        raise HTTPException(status_code=500, detail="Failed to start sniffer")


@router.post("/sniffer/stop")
async def stop_sniffer():
    """Stop packet capture."""
    if not _sniffer:
        raise HTTPException(status_code=500, detail="Sniffer not initialized")
    
    if not _sniffer.is_running:
        return {"status": "not_running", "message": "Sniffer is not running"}
    
    success = _sniffer.stop()
    
    if success:
        return {"status": "stopped", "message": "Sniffer stopped successfully"}
    else:
        raise HTTPException(status_code=500, detail="Failed to stop sniffer")


@router.post("/sniffer/pause")
async def pause_sniffer():
    """Pause packet capture."""
    if not _sniffer:
        raise HTTPException(status_code=500, detail="Sniffer not initialized")
    
    if not _sniffer.is_running:
        raise HTTPException(status_code=400, detail="Sniffer is not running")
    
    if _sniffer.is_paused:
        return {"status": "already_paused", "message": "Sniffer is already paused"}
    
    _sniffer.pause()
    return {"status": "paused", "message": "Sniffer paused"}


@router.post("/sniffer/resume")
async def resume_sniffer():
    """Resume packet capture."""
    if not _sniffer:
        raise HTTPException(status_code=500, detail="Sniffer not initialized")
    
    if not _sniffer.is_running:
        raise HTTPException(status_code=400, detail="Sniffer is not running")
    
    if not _sniffer.is_paused:
        return {"status": "not_paused", "message": "Sniffer is not paused"}
    
    _sniffer.resume()
    return {"status": "resumed", "message": "Sniffer resumed"}


@router.post("/sniffer/filter")
async def set_filter(request: FilterRequest):
    """Update BPF filter (requires restart to take effect)."""
    if not _sniffer:
        raise HTTPException(status_code=500, detail="Sniffer not initialized")
    
    _sniffer.set_filter(request.bpf_filter)
    
    return {
        "status": "filter_set",
        "message": "Filter updated. Restart sniffer to apply.",
        "filter": request.bpf_filter
    }


@router.get("/interfaces", response_model=List[NetworkInterface])
async def get_interfaces():
    """Get list of available network interfaces."""
    interfaces = PacketSniffer.get_interfaces()
    return interfaces


# ============== Scanner Endpoints ==============

@router.get("/scanner/status")
async def get_scanner_status():
    """Get current scanner status."""
    if not _scanner:
        raise HTTPException(status_code=500, detail="Scanner not initialized")
    return _scanner.get_stats()


@router.get("/devices", response_model=List[Device])
async def get_devices():
    """Get list of discovered devices."""
    if not _scanner:
        raise HTTPException(status_code=500, detail="Scanner not initialized")
    return _scanner.devices


@router.post("/scan", response_model=ScanResponse)
async def scan_network(request: ScanRequest):
    """Scan network for devices."""
    if not _scanner:
        raise HTTPException(status_code=500, detail="Scanner not initialized")
    
    if _scanner.is_scanning:
        raise HTTPException(status_code=400, detail="Scan already in progress")
    
    # Auto-detect network if requested
    network = request.network
    if network == "auto":
        network = _scanner.get_network_range(request.interface)
    
    # Perform scan
    devices = _scanner.scan(
        network=network,
        timeout=request.timeout,
        interface=request.interface
    )
    
    return ScanResponse(
        devices=devices,
        network=network,
        scan_time=datetime.now().isoformat()
    )


@router.post("/scan/async")
async def scan_network_async(request: ScanRequest):
    """Start network scan in background."""
    if not _scanner:
        raise HTTPException(status_code=500, detail="Scanner not initialized")
    
    if _scanner.is_scanning:
        return {"status": "scanning", "message": "Scan already in progress"}
    
    # Auto-detect network if requested
    network = request.network
    if network == "auto":
        network = _scanner.get_network_range(request.interface)
    
    # Start async scan
    started = _scanner.scan_async(
        network=network,
        timeout=request.timeout,
        interface=request.interface
    )
    
    if started:
        return {"status": "started", "message": f"Scanning {network}..."}
    else:
        raise HTTPException(status_code=500, detail="Failed to start scan")


# ============== Stats Endpoints ==============

@router.get("/stats", response_model=StatsResponse)
async def get_stats():
    """Get overall statistics."""
    return StatsResponse(
        sniffer=_sniffer.get_stats() if _sniffer else {},
        scanner=_scanner.get_stats() if _scanner else {}
    )


# ============== MITM Endpoints ==============

@router.get("/mitm/status", response_model=MITMStatusResponse)
async def get_mitm_status():
    """Get current MITM status."""
    return mitm_controller.get_status()


@router.post("/mitm/interface")
async def set_mitm_interface(request: MITMStartRequest):
    """Set network interface for MITM."""
    if request.interface:
        success = mitm_controller.set_interface(request.interface)
        if not success:
            raise HTTPException(status_code=400, detail="Failed to set interface")
    return {"status": "ok", "interface": request.interface}


@router.post("/mitm/scan", response_model=List[MITMHost])
async def scan_for_targets(request: MITMScanRequest):
    """Scan network to discover potential MITM targets."""
    # First detect gateway if not done
    if not mitm_controller._gateway_ip:
        mitm_controller.detect_gateway()
    
    hosts = mitm_controller.scan_network(
        ip_range=request.ip_range,
        timeout=request.timeout
    )
    return hosts


@router.get("/mitm/hosts", response_model=List[MITMHost])
async def get_discovered_hosts():
    """Get list of discovered hosts."""
    return mitm_controller.hosts


@router.post("/mitm/target/add")
async def add_mitm_target(request: MITMTargetRequest):
    """Add a target IP for MITM."""
    success = mitm_controller.add_target(request.ip)
    if not success:
        raise HTTPException(status_code=400, detail=f"Failed to add target {request.ip}")
    return {"status": "added", "target": request.ip, "targets": mitm_controller.targets}


@router.post("/mitm/target/remove")
async def remove_mitm_target(request: MITMTargetRequest):
    """Remove a target from MITM."""
    success = mitm_controller.remove_target(request.ip)
    if not success:
        raise HTTPException(status_code=404, detail=f"Target {request.ip} not found")
    return {"status": "removed", "target": request.ip, "targets": mitm_controller.targets}


@router.post("/mitm/target/all")
async def add_all_targets():
    """Add all discovered hosts as targets."""
    count = mitm_controller.add_all_targets()
    return {"status": "ok", "count": count, "targets": mitm_controller.targets}


@router.post("/mitm/target/clear")
async def clear_all_targets():
    """Remove all targets."""
    mitm_controller.clear_targets()
    return {"status": "cleared", "targets": []}


@router.get("/mitm/targets")
async def get_targets():
    """Get list of current targets."""
    return {"targets": mitm_controller.targets}


@router.post("/mitm/start")
async def start_mitm(request: MITMStartRequest):
    """Start MITM attack (ARP spoofing)."""
    if mitm_controller.is_active:
        return {"status": "already_running", "message": "MITM already active"}
    
    if request.interface:
        mitm_controller.set_interface(request.interface)
    
    # Detect gateway if not set
    if not mitm_controller._gateway_ip:
        mitm_controller.detect_gateway()
    
    success = mitm_controller.start()
    if not success:
        raise HTTPException(status_code=400, detail="Failed to start MITM. Make sure targets are selected.")
    
    return {
        "status": "started",
        "message": "MITM started - ARP spoofing active",
        "targets": mitm_controller.targets
    }


@router.post("/mitm/stop")
async def stop_mitm():
    """Stop MITM and restore ARP tables."""
    if not mitm_controller.is_active:
        return {"status": "not_running", "message": "MITM is not active"}
    
    success = mitm_controller.stop()
    if success:
        return {"status": "stopped", "message": "MITM stopped, ARP tables restored"}
    else:
        raise HTTPException(status_code=500, detail="Failed to stop MITM")


@router.get("/mitm/gateway")
async def detect_gateway():
    """Detect and return gateway information."""
    gateway = mitm_controller.detect_gateway()
    if gateway:
        return {
            "ip": mitm_controller._gateway_ip,
            "mac": mitm_controller._gateway_mac
        }
    raise HTTPException(status_code=404, detail="Could not detect gateway")
