"""Header-only normalization shared by live capture and deterministic replay."""
from datetime import datetime, timezone
from scapy.all import ARP, BOOTP, DHCP, DNS, Dot1Q, Ether, ICMP, IP, IPv6, TCP, UDP


def normalize(packet, session_id: str, packet_id: int, local_ips: set[str]) -> dict:
    result = {
        "id": packet_id, "session_id": session_id,
        "timestamp": datetime.fromtimestamp(float(packet.time), timezone.utc).isoformat(),
        "length_bytes": len(packet), "src_mac": None, "dst_mac": None,
        "src_ip": None, "dst_ip": None, "ip_version": None,
        "network_protocol": "Other", "transport_protocol": "Other",
        "protocol": "Other", "application_hint": None, "src_port": None,
        "dst_port": None, "tcp_flags": None, "ttl": None,
        "icmp_type": None, "icmp_code": None, "vlan_id": None,
        "dns_name": None, "dns_rcode": None, "dhcp_type": None,
        "direction": "other",
    }
    if Ether in packet:
        result.update(src_mac=packet[Ether].src, dst_mac=packet[Ether].dst)
    if Dot1Q in packet:
        result["vlan_id"] = packet[Dot1Q].vlan
    if ARP in packet:
        layer = packet[ARP]
        result.update(src_ip=layer.psrc, dst_ip=layer.pdst, network_protocol="ARP", protocol="ARP")
    elif IP in packet or IPv6 in packet:
        v4 = IP in packet
        layer = packet[IP] if v4 else packet[IPv6]
        result.update(src_ip=layer.src, dst_ip=layer.dst, ip_version=4 if v4 else 6,
                      network_protocol="IPv4" if v4 else "IPv6", ttl=layer.ttl if v4 else layer.hlim)
        if TCP in packet or UDP in packet:
            transport = packet[TCP] if TCP in packet else packet[UDP]
            proto = "TCP" if TCP in packet else "UDP"
            result.update(protocol=proto, transport_protocol=proto,
                          src_port=transport.sport, dst_port=transport.dport)
            if TCP in packet:
                result["tcp_flags"] = str(transport.flags)
        elif ICMP in packet:
            result.update(protocol="ICMP", transport_protocol="ICMP",
                          icmp_type=packet[ICMP].type, icmp_code=packet[ICMP].code)
        elif not v4:
            current = layer.payload
            while current:
                if current.__class__.__name__.startswith("ICMPv6"):
                    result.update(protocol="ICMP", transport_protocol="ICMPv6",
                                  icmp_type=int(current.type), icmp_code=int(getattr(current, "code", 0)))
                    break
                current = current.payload
    if DNS in packet:
        dns = packet[DNS]
        result.update(application_hint="DNS", dns_rcode=int(dns.rcode))
        if dns.qd:
            result["dns_name"] = dns.qd[0].qname.decode("utf-8", errors="replace")[:253]
    if BOOTP in packet or DHCP in packet:
        result["application_hint"] = "DHCP"
        if DHCP in packet:
            for option in packet[DHCP].options:
                if isinstance(option, tuple) and option[0] == "message-type":
                    result["dhcp_type"] = str(option[1])
    source_local = result["src_ip"] in local_ips
    dest_local = result["dst_ip"] in local_ips
    if source_local != dest_local:
        result["direction"] = "outbound" if source_local else "inbound"
    return result
