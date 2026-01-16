"""RedScan Network Monitor - Main FastAPI Application."""
import asyncio
from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from pathlib import Path

from backend.config import settings
from backend.core.sniffer import PacketSniffer
from backend.core.scanner import NetworkScanner
from backend.api.routes import router as api_router, set_instances as set_api_instances
from backend.api.websocket import router as ws_router, set_sniffer


# Global sniffer and scanner instances
sniffer = PacketSniffer()
scanner = NetworkScanner()


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Manage application lifecycle - start/stop sniffer."""
    # Startup
    print("🚀 Starting RedScan Network Monitor...")
    set_sniffer(sniffer)
    set_api_instances(sniffer, scanner)
    
    # Start packet broadcaster task
    app.state.broadcaster_task = asyncio.create_task(packet_broadcaster())
    
    yield
    
    # Shutdown
    print("🛑 Stopping RedScan Network Monitor...")
    sniffer.stop()
    app.state.broadcaster_task.cancel()
    try:
        await app.state.broadcaster_task
    except asyncio.CancelledError:
        pass


async def packet_broadcaster():
    """Background task to broadcast packets from sniffer to WebSocket clients."""
    from backend.api.websocket import broadcast_packet
    
    while True:
        try:
            # Get packet from queue (with timeout to allow cancellation)
            packet = await asyncio.to_thread(
                sniffer.packet_queue.get, 
                timeout=0.5
            )
            if packet:
                await broadcast_packet(packet)
        except Exception:
            # Queue timeout or empty - continue loop
            await asyncio.sleep(0.01)


# Create FastAPI app
app = FastAPI(
    title="RedScan Network Monitor",
    description="Local network traffic monitoring and analysis tool",
    version="1.0.0",
    lifespan=lifespan
)

# CORS middleware for frontend development
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Include routers
app.include_router(api_router, prefix="/api")
app.include_router(ws_router)

# Serve frontend static files if built
frontend_dist = Path(__file__).parent.parent / "frontend" / "dist"
if frontend_dist.exists():
    app.mount("/", StaticFiles(directory=str(frontend_dist), html=True), name="frontend")


@app.get("/health")
async def health_check():
    """Health check endpoint."""
    return {
        "status": "healthy",
        "sniffer_running": sniffer.is_running,
        "packets_captured": sniffer.packet_count
    }


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        "backend.main:app",
        host=settings.host,
        port=settings.port,
        reload=settings.debug
    )
