"""WebSocket endpoints for real-time packet streaming."""
from fastapi import APIRouter, WebSocket, WebSocketDisconnect
from typing import List, Set
import asyncio
import json

from backend.core.sniffer import PacketSniffer


router = APIRouter()

# Active WebSocket connections
active_connections: Set[WebSocket] = set()

# Sniffer reference
_sniffer: PacketSniffer = None


def set_sniffer(sniffer: PacketSniffer):
    """Set sniffer instance for WebSocket access."""
    global _sniffer
    _sniffer = sniffer


class ConnectionManager:
    """Manages WebSocket connections."""
    
    def __init__(self):
        self.active_connections: Set[WebSocket] = set()
        self._lock = asyncio.Lock()
    
    async def connect(self, websocket: WebSocket):
        """Accept and track new connection."""
        await websocket.accept()
        async with self._lock:
            self.active_connections.add(websocket)
        print(f"📡 WebSocket connected. Total: {len(self.active_connections)}")
    
    async def disconnect(self, websocket: WebSocket):
        """Remove connection from tracking."""
        async with self._lock:
            self.active_connections.discard(websocket)
        print(f"📡 WebSocket disconnected. Total: {len(self.active_connections)}")
    
    async def broadcast(self, message: dict):
        """Broadcast message to all connected clients."""
        if not self.active_connections:
            return
            
        # Create JSON once
        data = json.dumps(message)
        
        # Send to all connections
        disconnected = set()
        async with self._lock:
            for connection in self.active_connections:
                try:
                    await connection.send_text(data)
                except Exception:
                    disconnected.add(connection)
        
        # Clean up disconnected
        if disconnected:
            async with self._lock:
                self.active_connections -= disconnected


# Global connection manager
manager = ConnectionManager()


async def broadcast_packet(packet: dict):
    """Broadcast packet to all connected WebSocket clients."""
    await manager.broadcast({
        "type": "packet",
        "data": packet
    })


@router.websocket("/ws/packets")
async def websocket_packets(websocket: WebSocket):
    """
    WebSocket endpoint for real-time packet streaming.
    
    Clients receive packets as JSON messages with format:
    {
        "type": "packet",
        "data": { ... packet data ... }
    }
    
    Clients can send control messages:
    {
        "action": "start" | "stop" | "pause" | "resume",
        "filter": "optional BPF filter"
    }
    """
    await manager.connect(websocket)
    
    try:
        # Send initial status
        if _sniffer:
            await websocket.send_json({
                "type": "status",
                "data": _sniffer.get_stats()
            })
        
        # Listen for client messages
        while True:
            try:
                data = await asyncio.wait_for(
                    websocket.receive_json(),
                    timeout=30.0  # Heartbeat timeout
                )
                
                # Handle control messages
                action = data.get("action")
                
                if action == "start" and _sniffer:
                    bpf_filter = data.get("filter", "")
                    interface = data.get("interface")
                    _sniffer.start(interface=interface, bpf_filter=bpf_filter)
                    await websocket.send_json({
                        "type": "status",
                        "data": _sniffer.get_stats()
                    })
                    
                elif action == "stop" and _sniffer:
                    _sniffer.stop()
                    await websocket.send_json({
                        "type": "status",
                        "data": _sniffer.get_stats()
                    })
                    
                elif action == "pause" and _sniffer:
                    _sniffer.pause()
                    await websocket.send_json({
                        "type": "status",
                        "data": _sniffer.get_stats()
                    })
                    
                elif action == "resume" and _sniffer:
                    _sniffer.resume()
                    await websocket.send_json({
                        "type": "status",
                        "data": _sniffer.get_stats()
                    })
                    
                elif action == "status" and _sniffer:
                    await websocket.send_json({
                        "type": "status",
                        "data": _sniffer.get_stats()
                    })
                    
                elif action == "ping":
                    await websocket.send_json({"type": "pong"})
                    
            except asyncio.TimeoutError:
                # Send heartbeat
                try:
                    await websocket.send_json({"type": "heartbeat"})
                except:
                    break
                    
    except WebSocketDisconnect:
        pass
    except Exception as e:
        print(f"WebSocket error: {e}")
    finally:
        await manager.disconnect(websocket)


@router.websocket("/ws/stats")
async def websocket_stats(websocket: WebSocket):
    """
    WebSocket endpoint for real-time statistics updates.
    Sends stats every second.
    """
    await websocket.accept()
    
    try:
        while True:
            if _sniffer:
                await websocket.send_json({
                    "type": "stats",
                    "data": _sniffer.get_stats()
                })
            await asyncio.sleep(1.0)
            
    except WebSocketDisconnect:
        pass
    except Exception as e:
        print(f"Stats WebSocket error: {e}")
