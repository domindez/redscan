"""Network scanner module for device discovery."""
import threading
from typing import Optional
from datetime import datetime

from scapy.all import ARP, Ether, srp, conf


class NetworkScanner:
    """
    Network scanner for discovering devices on local network.
    Uses ARP scanning to find active hosts.
    """
    
    def __init__(self):
        self._devices: list[dict] = []
        self._last_scan: Optional[datetime] = None
        self._scanning: bool = False
        self._lock = threading.Lock()
    
    @property
    def is_scanning(self) -> bool:
        """Check if scan is in progress."""
        return self._scanning
    
    @property
    def devices(self) -> list[dict]:
        """Get list of discovered devices."""
        with self._lock:
            return self._devices.copy()
    
    @property
    def last_scan(self) -> Optional[datetime]:
        """Get timestamp of last scan."""
        return self._last_scan
    
    def scan(
        self, 
        network: str = "192.168.1.0/24",
        timeout: int = 5,
        interface: Optional[str] = None
    ) -> list[dict]:
        """
        Scan network for active devices using ARP.
        
        Args:
            network: Network range in CIDR notation (e.g., "192.168.1.0/24")
            timeout: Timeout in seconds for ARP responses (increased to 5 for better detection)
            interface: Network interface to use (None for default)
            
        Returns:
            List of discovered devices with IP, MAC, and vendor info
        """
        if self._scanning:
            return self._devices
            
        self._scanning = True
        devices = []
        
        try:
            print(f"🔍 Scanning network: {network}")
            
            # Create ARP request packet
            arp_request = ARP(pdst=network)
            broadcast = Ether(dst="ff:ff:ff:ff:ff:ff")
            packet = broadcast / arp_request
            
            # Send packet and receive responses with increased timeout and retries
            kwargs = {"timeout": timeout, "verbose": False, "retry": 2}
            if interface:
                kwargs["iface"] = interface
                
            answered, _ = srp(packet, **kwargs)
            
            # Process responses
            for sent, received in answered:
                device = {
                    "ip": received.psrc,
                    "mac": received.hwsrc.upper(),
                    "vendor": self._get_vendor(received.hwsrc),
                    "hostname": self._resolve_hostname(received.psrc),
                    "last_seen": datetime.now().isoformat()
                }
                devices.append(device)
            
            # Sort by IP address
            devices.sort(key=lambda x: tuple(map(int, x["ip"].split("."))))
            
            with self._lock:
                self._devices = devices
                self._last_scan = datetime.now()
            
            print(f"✅ Found {len(devices)} devices")
            
        except Exception as e:
            print(f"❌ Scan error: {e}")
            
        finally:
            self._scanning = False
            
        return devices
    
    def scan_async(
        self,
        network: str = "192.168.1.0/24",
        timeout: int = 5,
        interface: Optional[str] = None
    ) -> bool:
        """
        Start network scan in background thread.
        
        Returns:
            True if scan started, False if already scanning
        """
        if self._scanning:
            return False
            
        thread = threading.Thread(
            target=self.scan,
            args=(network, timeout, interface),
            daemon=True,
            name="NetworkScanner"
        )
        thread.start()
        return True
    
    def _get_vendor(self, mac: str) -> str:
        """
        Get vendor name from MAC address OUI.
        Uses first 3 octets of MAC address.
        """
        # Common vendor OUI prefixes (expandable)
        oui_database = {
    # --- VIRTUALIZACIÓN Y CLOUD ---
    "00:50:56": "VMware",
    "00:0C:29": "VMware",
    "00:05:69": "VMware",
    "08:00:27": "VirtualBox (Oracle)",
    "52:54:00": "QEMU/KVM",
    "00:15:5D": "Microsoft Hyper-V",
    "00:03:FF": "Microsoft (Virtual PC)",
    "00:16:3E": "Xen (Citrix)",

    # --- APPLE (iPhone, Mac, iPad) ---
    "00:03:93": "Apple",
    "00:0A:27": "Apple",
    "00:0A:95": "Apple",
    "00:1C:B3": "Apple",
    "F0:18:98": "Apple",
    "AC:DE:48": "Apple",
    "00:05:02": "Apple",
    "00:0D:93": "Apple",
    "00:10:FA": "Apple",
    "00:16:CB": "Apple",
    "00:17:F2": "Apple",
    "00:19:E3": "Apple",
    "00:1D:4F": "Apple",
    "00:1E:52": "Apple",
    "00:1E:C2": "Apple",
    "00:21:E9": "Apple",
    "00:23:12": "Apple",
    "00:23:32": "Apple",
    "00:23:6C": "Apple",
    "00:24:36": "Apple",
    "00:25:4B": "Apple",
    "00:26:08": "Apple",
    "00:26:4A": "Apple",
    "00:26:B0": "Apple",
    "00:26:BB": "Apple",
    "00:CD:FE": "Apple",
    "28:CF:E9": "Apple",

    # --- DELL & HP (Portátiles y Servidores) ---
    "00:1A:A0": "Dell",
    "00:1E:C9": "Dell",
    "00:21:9B": "Dell",
    "00:14:22": "Dell",
    "00:12:3F": "Dell",
    "00:18:8B": "Dell",
    "3C:D9:2B": "HP",
    "00:1A:4B": "HP",
    "00:25:B3": "HP",
    "FC:15:B4": "HP",
    "00:24:81": "Hewlett Packard",
    "00:0B:CD": "Hewlett Packard",
    "D8:16:35": "HP Inc.",

    # --- INTEL (Tarjetas de red y Laptops) ---
    "00:1C:C0": "Intel",
    "00:1F:3B": "Intel",
    "00:1B:21": "Intel",
    "3C:97:0E": "Intel",
    "A4:C4:94": "Intel",
    "00:1B:77": "Intel",
    "00:15:00": "Intel",
    "00:13:CE": "Intel",
    "68:05:CA": "Intel",
    "00:22:FA": "Intel Corporate",

    # --- SAMSUNG (Móviles, Tablets y TVs) ---
    "8C:F5:A3": "Samsung",
    "00:16:6C": "Samsung",
    "00:1A:8A": "Samsung",
    "5C:3C:27": "Samsung",
    "CC:07:AB": "Samsung",
    "F8:04:2E": "Samsung",
    "00:23:39": "Samsung",
    "58:C3:8B": "Samsung",
    "00:26:37": "Samsung",
    "84:25:DB": "Samsung",
    "44:78:3E": "Samsung",
    "10:D5:42": "Samsung",
    "94:63:D1": "Samsung",
    "C4:42:02": "Samsung",
    "78:47:1D": "Samsung",
    "88:32:9B": "Samsung",
    "50:01:BB": "Samsung",
    "00:E0:64": "Samsung",
    "00:22:EE": "Samsung Electronics",

    # --- ASUS (Placas base y Laptops) ---
    "00:0E:C6": "ASUS",
    "00:1A:92": "ASUS",
    "00:1E:8C": "ASUS",
    "00:22:15": "ASUS",
    "00:1F:C6": "ASUS",
    "F4:6D:04": "ASUS",
    "AC:22:0B": "ASUS",
    "00:0C:6E": "ASUS",
    "00:17:31": "ASUS",
    "20:CF:30": "ASUS",
    "00:24:8C": "ASUS",
    "BC:AE:C5": "ASUS",
    "60:45:CB": "ASUS",
    "10:C3:7B": "ASUS",
    "1C:87:2C": "ASUS",
    "04:92:26": "ASUS",
    "AC:9E:17": "ASUS",
    "00:23:54": "ASUS",
    "00:26:18": "ASUS",
    "30:85:A9": "ASUS",
    "54:04:A6": "ASUS",
    "74:D0:2B": "ASUS",
    "C8:60:00": "ASUS",
    "D8:50:E6": "ASUS",
    "E0:3F:49": "ASUS",
    "F8:32:E4": "ASUS",
    "00:13:D4": "ASUS",
    "00:11:D8": "ASUS",
    "00:11:2F": "ASUS",
    "00:0E:A6": "ASUS",
    "30:5A:3A": "ASUS",
    "78:24:AF": "ASUS",
    "88:D7:F6": "ASUS",
    "A0:36:BC": "ASUS",
    "B0:6E:BF": "ASUS",
    "C8:7F:54": "ASUS",
    "E8:9C:25": "ASUS",
    "08:62:66": "ASUS",
    "2C:4D:54": "ASUS",
    "38:D5:47": "ASUS",
    "40:16:7E": "ASUS",
    "4C:ED:FB": "ASUS",
    "50:46:5D": "ASUS",
    "60:A4:4C": "ASUS",
    "70:8B:CD": "ASUS",
    "90:E6:BA": "ASUS",
    "98:90:96": "ASUS",
    "A8:5E:45": "ASUS",
    "B8:70:F4": "ASUS",
    "C4:54:44": "ASUS",
    "CC:B2:55": "ASUS",
    "D4:3D:7E": "ASUS",
    "E4:B3:18": "ASUS",
    "EC:F4:BB": "ASUS",
    "F4:6B:EF": "ASUS",
    "FC:C2:DE": "ASUS",
    "00:1D:60": "ASUS",
    "18:31:BF": "ASUS",
    "00:24:1D": "ASUS",

    # --- NETWORKING (Routers, Switches) ---
    "00:1D:7E": "Cisco",
    "00:1B:0D": "Cisco",
    "00:26:CB": "Cisco",
    "00:00:0C": "Cisco",
    "00:13:10": "Cisco",
    "00:14:BF": "Cisco Systems",
    "28:EE:52": "TP-Link",
    "50:C7:BF": "TP-Link",
    "F4:F2:6D": "TP-Link",
    "C0:06:C3": "TP-Link",
    "00:27:19": "TP-Link",
    "00:1E:58": "D-Link",
    "00:17:9A": "D-Link",
    "00:03:2F": "Global Sun (D-Link)",
    "00:0C:42": "MikroTik",
    "D4:CA:6D": "MikroTik",
    "44:F9:71": "Ubiquiti Networks",
    "78:8A:20": "Ubiquiti Networks",
    "B4:FB:E4": "Ubiquiti Networks",
    "18:E8:29": "Ubiquiti Networks",
    "00:0D:67": "Juniper Networks",

    # --- MÓVILES CHINOS & OTROS ---
    "00:9A:CD": "Huawei",
    "40:4E:36": "Huawei",
    "28:31:66": "Huawei",
    "18:4F:32": "Xiaomi",
    "64:09:80": "Xiaomi",
    "AC:F7:F3": "Xiaomi",
    "50:8F:4C": "Xiaomi",
    "1C:52:16": "OPPO Mobile",
    "3C:7C:3F": "OPPO Mobile",
    "98:ED:5C": "Vivo Mobile",
    "BC:44:86": "OnePlus",
    "00:23:76": "HTC",
    "00:1A:E8": "Motorola",
    "00:EE:BD": "Sony Mobile",

    # --- COMPONENTES OEM (Foxconn, AzureWave, Lite-On) ---
    "00:1C:7B": "AzureWave",
    "4C:BB:58": "AzureWave",
    "DC:85:DE": "AzureWave",
    "08:ED:B9": "Hon Hai (Foxconn)",
    "18:1E:78": "Hon Hai (Foxconn)",
    "60:02:B4": "Hon Hai (Foxconn)",
    "00:1E:65": "Lite-On Technology",
    "1C:EE:C9": "Lite-On Technology",
    "00:E0:4C": "Realtek",

    # --- IOT, CONSOLAS Y OTROS ---
    "B8:27:EB": "Raspberry Pi",
    "DC:A6:32": "Raspberry Pi",
    "E4:5F:01": "Raspberry Pi",
    "00:09:BF": "Nintendo",
    "00:1B:7A": "Nintendo",
    "E0:E7:51": "Nintendo",
    "00:1D:0D": "Sony PlayStation",
    "14:7D:C5": "Murata (Nintendo/Sony)",
    "00:22:48": "Microsoft (Xbox)",
    "00:BB:3A": "Amazon (Echo/Kindle)",
    "A4:77:33": "Google (Nest/Chromecast)",
    "D0:73:D5": "Espressif (ESP32/IoT)",
    "00:17:88": "Philips Hue",
    "00:0E:58": "Sonos",
    "00:13:F7": "SMC",
    "00:50:F2": "Microsoft",
    
		# --- GOOGLE PIXEL & HARDWARE ---
    "18:EE:69": "Google (Pixel)",
    "20:DF:B9": "Google (Pixel/Nest)",
    "3C:5A:B4": "Google",
    "48:D6:D5": "Google",
    "84:0D:8E": "Google",
    "94:E1:AC": "Google",
    "DA:A1:19": "Google",
    "F4:F5:D8": "Google",

    # --- SAMSUNG MOBILE (Más rangos comunes) ---
    "00:07:AB": "Samsung",
    "00:12:47": "Samsung",
    "14:BB:6E": "Samsung",
    "1C:5A:3E": "Samsung",
    "24:F5:AA": "Samsung",
    "38:AA:3C": "Samsung",
    "40:16:37": "Samsung",
    "50:85:69": "Samsung",
    "60:AF:6D": "Samsung",
    "70:2C:1F": "Samsung",
    "98:0D:2E": "Samsung",
    "A0:CC:2B": "Samsung",
    "C0:BD:D1": "Samsung",

    # --- XIAOMI, REDMI, POCO ---
    "00:EC:0A": "Xiaomi",
    "14:F6:D8": "Xiaomi",
    "28:E3:1F": "Xiaomi",
    "34:CE:00": "Xiaomi",
    "58:44:98": "Xiaomi",
    "64:90:C1": "Xiaomi",
    "7C:1D:D9": "Xiaomi",
    "8C:FD:F0": "Xiaomi",
    "98:FA:E3": "Xiaomi",
    "F4:60:E2": "Xiaomi",

    # --- OPPO, VIVO, REALME, ONEPLUS (Grupo BBK) ---
    "00:E2:EE": "OPPO",
    "10:2A:B3": "OPPO",
    "24:44:27": "OPPO",
    "48:3F:E9": "OPPO",
    "58:D5:0A": "OPPO",
    "7C:CB:95": "OPPO",
    "BC:44:86": "OnePlus",
    "50:C0:F9": "Vivo Mobile",
    "70:71:BC": "Vivo Mobile",
    "8C:11:CB": "Vivo Mobile",

    # --- HUAWEI & HONOR ---
    "00:1E:10": "Huawei",
    "00:25:9E": "Huawei",
    "10:47:80": "Huawei",
    "24:73:A0": "Huawei",
    "30:87:30": "Huawei",
    "40:CB:C0": "Huawei",
    "54:89:98": "Huawei",
    "60:14:66": "Huawei",
    "88:86:03": "Huawei",
    "DC:D2:FC": "Huawei",

    # --- MOTOROLA / LENOVO MOBILE ---
    "00:00:6B": "Motorola",
    "00:20:91": "Motorola",
    "14:30:C6": "Motorola",
    "40:40:A7": "Motorola",
    "60:BE:B5": "Motorola",
    "80:6C:1B": "Motorola",
    "A4:70:D6": "Motorola",
    "BC:F5:AC": "Motorola",

    # --- CHIPS DE MÓVILES (Si no aparece la marca, aparece el chip) ---
    "00:0A:F5": "Qualcomm (Cerebro de muchos Android)",
    "00:21:6A": "Intel (Usado en algunos modems)",
    "00:08:22": "Inari (ZTE Mobile)",
    "FC:C2:DE": "AzureWave (Módulo Wi-Fi en muchos gama media)",
    "F8:2F:A8": "Broadcom (Chip Wi-Fi común en iPhones y Pixels)",
    
    # --- ROUTERS Y ISP ---
    "44:48:B9": "Sagemcom (Router)",
    "D8:43:AE": "Humax",
    "90:31:4B": "Huawei",
    
    # --- IMPRESORAS ---
    "74:40:BB": "Brother",
    
    # --- SAMSUNG EXTRA ---
    "E0:22:A1": "Samsung",
}
        # Normalize MAC and get OUI
        mac_normalized = mac.upper().replace("-", ":")
        oui = mac_normalized[:8]
        
        return oui_database.get(oui, "Unknown")
    
    def _resolve_hostname(self, ip: str) -> Optional[str]:
        """
        Attempt to resolve hostname from IP address.
        """
        import socket
        try:
            hostname, _, _ = socket.gethostbyaddr(ip)
            return hostname
        except (socket.herror, socket.gaierror):
            return None
    
    def get_network_range(self, interface: Optional[str] = None) -> Optional[str]:
        """
        Auto-detect network range based on local IP.
        Returns CIDR notation (e.g., "192.168.1.0/24")
        """
        import socket
        try:
            # Get local IP
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            local_ip = s.getsockname()[0]
            s.close()
            
            # Assume /24 subnet
            parts = local_ip.split(".")
            network = f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"
            return network
            
        except Exception as e:
            print(f"Error detecting network range: {e}")
            return "192.168.1.0/24"
    
    def get_stats(self) -> dict:
        """Get scanner statistics."""
        return {
            "is_scanning": self._scanning,
            "device_count": len(self._devices),
            "last_scan": self._last_scan.isoformat() if self._last_scan else None
        }
