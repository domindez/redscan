"""Main packet parser - converts Scapy packets to dictionaries."""
from datetime import datetime
from typing import Optional, Any

from scapy.all import IP, IPv6, TCP, UDP, ICMP, ARP, Ether, Raw
from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.http import HTTPRequest, HTTPResponse
from scapy.layers.tls.record import TLS
from scapy.layers.tls.handshake import TLSClientHello


def parse_packet(packet, packet_id: int) -> Optional[dict]:
    """
    Parse a Scapy packet into a JSON-serializable dictionary.
    
    Args:
        packet: Scapy packet object
        packet_id: Unique packet identifier
        
    Returns:
        Dictionary with parsed packet data, or None if unparseable
    """
    try:
        parsed = {
            "id": packet_id,
            "timestamp": datetime.now().isoformat(),
            "length": len(packet),
            "layers": [],
            "summary": packet.summary(),
        }
        
        # Layer 2: Ethernet
        if Ether in packet:
            parsed["src_mac"] = packet[Ether].src
            parsed["dst_mac"] = packet[Ether].dst
            parsed["layers"].append("Ethernet")
        
        # Layer 3: IP
        if IP in packet:
            parsed["src_ip"] = packet[IP].src
            parsed["dst_ip"] = packet[IP].dst
            parsed["protocol"] = get_protocol_name(packet[IP].proto)
            parsed["ttl"] = packet[IP].ttl
            parsed["layers"].append("IPv4")
        elif IPv6 in packet:
            parsed["src_ip"] = packet[IPv6].src
            parsed["dst_ip"] = packet[IPv6].dst
            parsed["protocol"] = "IPv6"
            parsed["layers"].append("IPv6")
        elif ARP in packet:
            parsed.update(parse_arp(packet))
            parsed["layers"].append("ARP")
            return parsed
        else:
            parsed["src_ip"] = None
            parsed["dst_ip"] = None
            parsed["protocol"] = "Other"
        
        # Layer 4: Transport
        if TCP in packet:
            parsed.update(parse_tcp(packet))
            parsed["layers"].append("TCP")
        elif UDP in packet:
            parsed.update(parse_udp(packet))
            parsed["layers"].append("UDP")
        elif ICMP in packet:
            parsed.update(parse_icmp(packet))
            parsed["layers"].append("ICMP")
        
        # Layer 7: Application
        if DNS in packet:
            parsed.update(parse_dns(packet))
            parsed["layers"].append("DNS")
            parsed["protocol"] = "DNS"
            # Add domain info to summary
            if "dns_queries" in parsed and parsed["dns_queries"]:
                domain = parsed["dns_queries"][0].get("name", "")
                parsed["info"] = f"Query: {domain}"
            elif "dns_answers" in parsed and parsed["dns_answers"]:
                answers = ", ".join([f"{a.get('name', '')} → {a.get('data', '')}" for a in parsed["dns_answers"][:2]])
                parsed["info"] = f"Answer: {answers}"
        elif HTTPRequest in packet:
            parsed.update(parse_http_request(packet))
            parsed["layers"].append("HTTP")
            parsed["protocol"] = "HTTP"
        elif HTTPResponse in packet:
            parsed.update(parse_http_response(packet))
            parsed["layers"].append("HTTP")
            parsed["protocol"] = "HTTP"
        elif TLS in packet:
            parsed.update(parse_tls(packet))
            parsed["layers"].append("TLS")
            if "tls_sni" in parsed:
                parsed["protocol"] = f"HTTPS ({parsed['tls_sni']})"
                parsed["info"] = parsed["tls_sni"]
            else:
                parsed["protocol"] = "TLS/SSL"
        
        # Try to extract SNI from raw payload if HTTPS port and no SNI yet
        if TCP in packet and "tls_sni" not in parsed:
            tcp_port = parsed.get("dst_port") or parsed.get("src_port")
            if tcp_port == 443 and Raw in packet:
                sni = extract_sni_from_payload(bytes(packet[Raw].load))
                if sni:
                    parsed["tls_sni"] = sni
                    parsed["protocol"] = f"HTTPS ({sni})"
                    parsed["info"] = sni
                    if "TLS" not in parsed["layers"]:
                        parsed["layers"].append("TLS")
        
        # Check for QUIC/HTTP3 SNI
        if "quic_sni" in parsed:
            parsed["layers"].append("QUIC")
            parsed["protocol"] = f"QUIC/H3 ({parsed['quic_sni']})"
        
        # Check for SSDP info
        if "ssdp_type" in parsed:
            parsed["layers"].append("SSDP")
            parsed["protocol"] = "SSDP"
        
        # Try to detect HTTP in raw payload if not already detected
        if "http_host" not in parsed and Raw in packet and TCP in packet:
            if packet[TCP].dport == 80 or packet[TCP].sport == 80:
                http_info = parse_http_from_raw(packet)
                if http_info:
                    parsed.update(http_info)
                    parsed["layers"].append("HTTP")
                    parsed["protocol"] = "HTTP"
        
        # Raw payload
        if Raw in packet:
            raw_data = bytes(packet[Raw].load)
            # Limit payload size and try to decode as text
            if len(raw_data) > 0:
                parsed["payload_size"] = len(raw_data)
                try:
                    # Try to decode as ASCII/UTF-8 for display
                    text = raw_data[:500].decode("utf-8", errors="replace")
                    # Only include if it looks like text
                    if any(c.isprintable() for c in text):
                        parsed["payload_preview"] = text[:200]
                except:
                    parsed["payload_preview"] = raw_data[:100].hex()
        
        return parsed
        
    except Exception as e:
        print(f"Parse error: {e}")
        return None


def get_protocol_name(proto_num: int) -> str:
    """Convert IP protocol number to name."""
    protocols = {
        1: "ICMP",
        6: "TCP",
        17: "UDP",
        41: "IPv6",
        47: "GRE",
        50: "ESP",
        51: "AH",
        58: "ICMPv6",
        89: "OSPF",
        132: "SCTP",
    }
    return protocols.get(proto_num, f"Proto-{proto_num}")


def parse_tcp(packet) -> dict:
    """Parse TCP layer."""
    tcp = packet[TCP]
    
    # Determine protocol by port
    protocol_hint = None
    common_ports = {
        20: "FTP-Data", 21: "FTP", 22: "SSH", 23: "Telnet",
        25: "SMTP", 53: "DNS", 80: "HTTP", 110: "POP3",
        143: "IMAP", 443: "HTTPS", 445: "SMB", 993: "IMAPS",
        995: "POP3S", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
        8080: "HTTP-Proxy", 8443: "HTTPS-Alt"
    }
    
    for port in [tcp.sport, tcp.dport]:
        if port in common_ports:
            protocol_hint = common_ports[port]
            break
    
    # Parse TCP flags
    flags = []
    if tcp.flags.S: flags.append("SYN")
    if tcp.flags.A: flags.append("ACK")
    if tcp.flags.F: flags.append("FIN")
    if tcp.flags.R: flags.append("RST")
    if tcp.flags.P: flags.append("PSH")
    if tcp.flags.U: flags.append("URG")
    
    return {
        "src_port": tcp.sport,
        "dst_port": tcp.dport,
        "tcp_flags": flags,
        "tcp_seq": tcp.seq,
        "tcp_ack": tcp.ack,
        "protocol_hint": protocol_hint,
    }


def parse_udp(packet) -> dict:
    """Parse UDP layer."""
    udp = packet[UDP]
    
    # Determine protocol by port
    protocol_hint = None
    common_ports = {
        53: "DNS", 67: "DHCP-Server", 68: "DHCP-Client",
        69: "TFTP", 123: "NTP", 137: "NetBIOS-NS",
        138: "NetBIOS-DGM", 161: "SNMP", 162: "SNMP-Trap",
        443: "QUIC/HTTP3", 500: "IKE", 514: "Syslog", 1194: "OpenVPN",
        1900: "SSDP", 5353: "mDNS", 5355: "LLMNR",
        3478: "STUN/TURN", 3479: "STUN/TURN", 3480: "STUN/TURN"
    }
    
    for port in [udp.sport, udp.dport]:
        if port in common_ports:
            protocol_hint = common_ports[port]
            break
    
    result = {
        "src_port": udp.sport,
        "dst_port": udp.dport,
        "protocol_hint": protocol_hint,
    }
    
    # Try to parse QUIC (HTTP/3) - extracts SNI from QUIC Client Hello
    if udp.sport == 443 or udp.dport == 443:
        quic_info = parse_quic(packet)
        if quic_info:
            result.update(quic_info)
    
    # Try to parse SSDP (UPnP discovery)
    if udp.dport == 1900 or udp.sport == 1900:
        ssdp_info = parse_ssdp(packet)
        if ssdp_info:
            result.update(ssdp_info)
    
    # Try to parse mDNS
    if udp.dport == 5353 or udp.sport == 5353:
        # mDNS uses the same format as DNS
        if DNS in packet:
            result["protocol_hint"] = "mDNS"
    
    return result


def parse_icmp(packet) -> dict:
    """Parse ICMP layer."""
    icmp = packet[ICMP]
    
    icmp_types = {
        0: "Echo Reply",
        3: "Destination Unreachable",
        4: "Source Quench",
        5: "Redirect",
        8: "Echo Request",
        11: "Time Exceeded",
        12: "Parameter Problem",
        13: "Timestamp Request",
        14: "Timestamp Reply",
    }
    
    return {
        "icmp_type": icmp.type,
        "icmp_code": icmp.code,
        "icmp_type_name": icmp_types.get(icmp.type, "Unknown"),
    }


def parse_arp(packet) -> dict:
    """Parse ARP layer."""
    arp = packet[ARP]
    
    op_names = {1: "Request", 2: "Reply"}
    
    return {
        "protocol": "ARP",
        "arp_op": op_names.get(arp.op, f"Op-{arp.op}"),
        "src_ip": arp.psrc,
        "dst_ip": arp.pdst,
        "src_mac": arp.hwsrc,
        "dst_mac": arp.hwdst,
    }


def parse_dns(packet) -> dict:
    """Parse DNS layer."""
    dns = packet[DNS]
    
    result = {
        "dns_id": dns.id,
        "dns_qr": "Response" if dns.qr else "Query",
        "dns_queries": [],
        "dns_answers": [],
    }
    
    # Parse queries
    if dns.qd:
        for i in range(dns.qdcount):
            try:
                qname = dns.qd[i].qname.decode() if hasattr(dns.qd[i].qname, 'decode') else str(dns.qd[i].qname)
                result["dns_queries"].append({
                    "name": qname.rstrip('.'),
                    "type": get_dns_type(dns.qd[i].qtype),
                })
            except:
                pass
    
    # Parse answers
    if dns.an:
        for i in range(dns.ancount):
            try:
                rr = dns.an[i]
                rrname = rr.rrname.decode() if hasattr(rr.rrname, 'decode') else str(rr.rrname)
                answer = {
                    "name": rrname.rstrip('.'),
                    "type": get_dns_type(rr.type),
                    "ttl": rr.ttl,
                }
                # Get the answer data
                if hasattr(rr, 'rdata'):
                    rdata = rr.rdata
                    if hasattr(rdata, 'decode'):
                        answer["data"] = rdata.decode()
                    else:
                        answer["data"] = str(rdata)
                result["dns_answers"].append(answer)
            except:
                pass
    
    return result


def get_dns_type(qtype: int) -> str:
    """Convert DNS query type to name."""
    types = {
        1: "A", 2: "NS", 5: "CNAME", 6: "SOA",
        12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA",
        33: "SRV", 255: "ANY"
    }
    return types.get(qtype, f"Type-{qtype}")


def parse_http_request(packet) -> dict:
    """Parse HTTP request."""
    http = packet[HTTPRequest]
    
    result = {
        "http_method": http.Method.decode() if hasattr(http.Method, 'decode') else str(http.Method),
        "http_path": http.Path.decode() if hasattr(http.Path, 'decode') else str(http.Path),
        "http_host": None,
        "http_user_agent": None,
    }
    
    if hasattr(http, 'Host') and http.Host:
        result["http_host"] = http.Host.decode() if hasattr(http.Host, 'decode') else str(http.Host)
    
    if hasattr(http, 'User_Agent') and http.User_Agent:
        result["http_user_agent"] = http.User_Agent.decode() if hasattr(http.User_Agent, 'decode') else str(http.User_Agent)
    
    return result


def parse_http_response(packet) -> dict:
    """Parse HTTP response."""
    http = packet[HTTPResponse]
    
    return {
        "http_status_code": http.Status_Code.decode() if hasattr(http.Status_Code, 'decode') else str(http.Status_Code),
        "http_reason": http.Reason_Phrase.decode() if hasattr(http.Reason_Phrase, 'decode') else str(http.Reason_Phrase) if hasattr(http, 'Reason_Phrase') else None,
    }


def parse_tls(packet) -> dict:
    """Parse TLS/SSL layer to extract SNI (Server Name Indication)."""
    result = {}
    
    try:
        if TLS in packet:
            tls = packet[TLS]
            # Check if it's a Client Hello message
            if hasattr(tls, 'msg') and tls.msg:
                for msg in tls.msg:
                    if isinstance(msg, TLSClientHello):
                        # Extract SNI from extensions
                        if hasattr(msg, 'ext') and msg.ext:
                            for ext in msg.ext:
                                if hasattr(ext, 'servernames') and ext.servernames:
                                    for servername in ext.servernames:
                                        if hasattr(servername, 'servername'):
                                            sni = servername.servername
                                            if isinstance(sni, bytes):
                                                sni = sni.decode('utf-8', errors='ignore')
                                            result["tls_sni"] = sni
                                            result["tls_type"] = "Client Hello"
                                            return result
    except Exception as e:
        pass
    
    return result


def parse_http_from_raw(packet) -> Optional[dict]:
    """Try to parse HTTP request from raw TCP payload."""
    try:
        if Raw in packet:
            payload = bytes(packet[Raw].load)
            payload_str = payload.decode('utf-8', errors='ignore')
            
            # Check if it looks like an HTTP request
            if payload_str.startswith(('GET ', 'POST ', 'PUT ', 'DELETE ', 'HEAD ', 'OPTIONS ', 'PATCH ')):
                lines = payload_str.split('\r\n')
                if len(lines) > 0:
                    # Parse request line
                    request_line = lines[0].split(' ')
                    if len(request_line) >= 2:
                        method = request_line[0]
                        path = request_line[1]
                        
                        result = {
                            "http_method": method,
                            "http_path": path,
                        }
                        
                        # Parse headers to find Host
                        for line in lines[1:]:
                            if line.lower().startswith('host:'):
                                host = line[5:].strip()
                                result["http_host"] = host
                                break
                        
                        return result
    except:
        pass
    
    return None


def parse_quic(packet) -> Optional[dict]:
    """
    Try to extract SNI from QUIC Initial packet (HTTP/3).
    QUIC uses UDP on port 443 and encrypts most data, but the 
    Initial packet contains the TLS Client Hello which has SNI.
    """
    try:
        if Raw not in packet:
            return None
            
        payload = bytes(packet[Raw].load)
        
        if len(payload) < 50:
            return None
        
        # QUIC packets start with a header byte
        # Long header (Initial, Handshake, etc.) has high bit set
        header_byte = payload[0]
        
        if not (header_byte & 0x80):  # Short header, skip
            return None
        
        # This is a simplified QUIC Initial packet detection
        # Looking for TLS Client Hello pattern within the packet
        # TLS Client Hello has type 0x01 and contains extensions with SNI
        
        # Search for SNI extension pattern in the payload
        # SNI extension type is 0x0000, followed by length and server name
        sni = extract_sni_from_payload(payload)
        if sni:
            return {
                "quic_sni": sni,
                "protocol_hint": f"QUIC ({sni})"
            }
            
    except Exception as e:
        pass
    
    return None


def extract_sni_from_payload(payload: bytes) -> Optional[str]:
    """
    Extract Server Name Indication from TLS Client Hello payload.
    Works for both TLS over TCP and QUIC Initial packets.
    """
    try:
        # Look for TLS Client Hello signature
        # Handshake type 0x01 (Client Hello) followed by length
        idx = 0
        while idx < len(payload) - 10:
            # Look for SNI extension (type 0x0000)
            if payload[idx:idx+2] == b'\x00\x00':
                # Potential SNI extension found
                try:
                    ext_len = int.from_bytes(payload[idx+2:idx+4], 'big')
                    if 5 < ext_len < 256:  # Reasonable SNI length
                        list_len = int.from_bytes(payload[idx+4:idx+6], 'big')
                        name_type = payload[idx+6]
                        if name_type == 0:  # host_name type
                            name_len = int.from_bytes(payload[idx+7:idx+9], 'big')
                            if 3 < name_len < 256 and idx + 9 + name_len <= len(payload):
                                sni = payload[idx+9:idx+9+name_len].decode('ascii', errors='ignore')
                                # Validate it looks like a domain
                                if '.' in sni and all(c.isalnum() or c in '.-_' for c in sni):
                                    return sni
                except:
                    pass
            idx += 1
    except:
        pass
    return None


def parse_ssdp(packet) -> Optional[dict]:
    """Parse SSDP (Simple Service Discovery Protocol) packets."""
    try:
        if Raw not in packet:
            return None
            
        payload = bytes(packet[Raw].load).decode('utf-8', errors='ignore')
        
        result = {}
        
        if payload.startswith('M-SEARCH'):
            result["ssdp_type"] = "Discovery Request"
        elif payload.startswith('NOTIFY'):
            result["ssdp_type"] = "Advertisement"
        elif payload.startswith('HTTP/1.1 200'):
            result["ssdp_type"] = "Response"
        else:
            return None
        
        # Extract ST (Search Target) or NT (Notification Type)
        for line in payload.split('\r\n'):
            lower_line = line.lower()
            if lower_line.startswith('st:') or lower_line.startswith('nt:'):
                result["ssdp_target"] = line.split(':', 1)[1].strip()
                break
            elif lower_line.startswith('location:'):
                result["ssdp_location"] = line.split(':', 1)[1].strip()
        
        return result
    except:
        pass
    return None
