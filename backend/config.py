"""Configuration settings for RedScan."""
from pydantic_settings import BaseSettings
from typing import Optional


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""
    
    # Server settings
    host: str = "127.0.0.1"
    port: int = 8000
    debug: bool = True
    
    # Network interface (None = auto-detect)
    network_interface: Optional[str] = None
    
    # Packet capture settings
    packet_queue_size: int = 1000
    max_packets_per_second: int = 100  # Rate limit for WebSocket
    
    # Default BPF filter (empty = capture all)
    default_bpf_filter: str = ""
    
    # CORS settings for frontend development
    cors_origins: list[str] = ["http://localhost:5173", "http://127.0.0.1:5173"]
    
    class Config:
        env_file = ".env"
        env_prefix = "REDSCAN_"


settings = Settings()
