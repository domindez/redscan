"""Packet sniffer module using Scapy."""
import threading
import queue
from typing import Optional, Callable
from datetime import datetime

from scapy.all import sniff, conf, get_if_list, IP, TCP, UDP, ICMP, ARP, DNS, Raw
from scapy.layers.http import HTTPRequest, HTTPResponse

from backend.parsers.packet_parser import parse_packet


class PacketSniffer:
    """
    Network packet sniffer using Scapy.
    Runs in a separate thread and puts parsed packets into a queue.
    """
    
    def __init__(self, queue_size: int = 1000):
        self.packet_queue: queue.Queue = queue.Queue(maxsize=queue_size)
        self._stop_event = threading.Event()
        self._pause_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._interface: Optional[str] = None
        self._bpf_filter: str = ""
        self._packet_count: int = 0
        self._start_time: Optional[datetime] = None
        
    @property
    def is_running(self) -> bool:
        """Check if sniffer is currently running."""
        return self._thread is not None and self._thread.is_alive()
    
    @property
    def is_paused(self) -> bool:
        """Check if sniffer is paused."""
        return self._pause_event.is_set()
    
    @property
    def packet_count(self) -> int:
        """Get total number of packets captured."""
        return self._packet_count
    
    @property
    def interface(self) -> Optional[str]:
        """Get current interface being sniffed."""
        return self._interface
    
    @staticmethod
    def get_interfaces() -> list[dict]:
        """Get list of available network interfaces."""
        interfaces = []
        try:
            for iface in get_if_list():
                interfaces.append({
                    "name": iface,
                    "description": iface
                })
        except Exception as e:
            print(f"Error getting interfaces: {e}")
        return interfaces
    
    def start(
        self, 
        interface: Optional[str] = None, 
        bpf_filter: str = ""
    ) -> bool:
        """
        Start packet capture on specified interface.
        
        Args:
            interface: Network interface name (None for default)
            bpf_filter: Berkeley Packet Filter string (e.g., "tcp port 80")
            
        Returns:
            True if started successfully, False otherwise
        """
        if self.is_running:
            return False
            
        self._interface = interface
        self._bpf_filter = bpf_filter
        self._stop_event.clear()
        self._pause_event.clear()
        self._packet_count = 0
        self._start_time = datetime.now()
        
        # Clear the queue
        while not self.packet_queue.empty():
            try:
                self.packet_queue.get_nowait()
            except queue.Empty:
                break
        
        self._thread = threading.Thread(
            target=self._sniff_loop,
            daemon=True,
            name="PacketSniffer"
        )
        self._thread.start()
        
        print(f"✅ Sniffer started on interface: {interface or 'default'}")
        if bpf_filter:
            print(f"📋 Filter: {bpf_filter}")
            
        return True
    
    def stop(self) -> bool:
        """Stop packet capture."""
        if not self.is_running:
            return False
            
        self._stop_event.set()
        
        if self._thread:
            self._thread.join(timeout=2.0)
            self._thread = None
            
        print(f"🛑 Sniffer stopped. Total packets: {self._packet_count}")
        return True
    
    def pause(self) -> bool:
        """Pause packet capture (packets still captured but not queued)."""
        if not self.is_running:
            return False
        self._pause_event.set()
        print("⏸️ Sniffer paused")
        return True
    
    def resume(self) -> bool:
        """Resume packet capture."""
        if not self.is_running:
            return False
        self._pause_event.clear()
        print("▶️ Sniffer resumed")
        return True
    
    def set_filter(self, bpf_filter: str) -> bool:
        """
        Update BPF filter. Requires restart to take effect.
        
        Args:
            bpf_filter: New BPF filter string
        """
        self._bpf_filter = bpf_filter
        return True
    
    def _sniff_loop(self):
        """Main sniffing loop running in separate thread."""
        try:
            sniff(
                iface=self._interface,
                filter=self._bpf_filter if self._bpf_filter else None,
                prn=self._packet_callback,
                stop_filter=lambda x: self._stop_event.is_set(),
                store=False  # Don't store packets in memory
            )
        except Exception as e:
            print(f"❌ Sniffer error: {e}")
    
    def _packet_callback(self, packet):
        """
        Callback for each captured packet.
        Parses packet and adds to queue if not paused.
        """
        if self._pause_event.is_set():
            return
            
        self._packet_count += 1
        
        try:
            # Parse packet to dictionary
            parsed = parse_packet(packet, self._packet_count)
            
            if parsed:
                # Try to add to queue (drop if full)
                try:
                    self.packet_queue.put_nowait(parsed)
                except queue.Full:
                    pass  # Drop packet if queue is full
                    
        except Exception as e:
            print(f"Error parsing packet: {e}")
    
    def get_stats(self) -> dict:
        """Get sniffer statistics."""
        uptime = None
        if self._start_time and self.is_running:
            uptime = (datetime.now() - self._start_time).total_seconds()
            
        return {
            "is_running": self.is_running,
            "is_paused": self.is_paused,
            "interface": self._interface,
            "filter": self._bpf_filter,
            "packet_count": self._packet_count,
            "queue_size": self.packet_queue.qsize(),
            "uptime_seconds": uptime,
            "start_time": self._start_time.isoformat() if self._start_time else None
        }
