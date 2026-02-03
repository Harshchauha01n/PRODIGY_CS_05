from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw

def safe_payload(pkt, max_len=32):
    if pkt.haslayer(Raw):
        data = bytes(pkt[Raw].load)
        # Return hex preview to avoid printing binary junk
        return data[:max_len].hex()
    return ""

def analyze_packet(pkt):
    if not pkt.haslayer(IP):
        return

    ip = pkt[IP]
    proto = "OTHER"
    sport = dport = "-"

    if pkt.haslayer(TCP):
        proto = "TCP"
        sport = pkt[TCP].sport
        dport = pkt[TCP].dport
    elif pkt.haslayer(UDP):
        proto = "UDP"
        sport = pkt[UDP].sport
        dport = pkt[UDP].dport
    elif pkt.haslayer(ICMP):
        proto = "ICMP"

    payload_preview = safe_payload(pkt)

    print(
        f"{proto:<5} "
        f"{ip.src}:{sport} -> {ip.dst}:{dport} "
        f"TTL={ip.ttl} "
        f"Payload(hex)={payload_preview}"
    )

if __name__ == "__main__":
    print("📡 Packet sniffer started (Ctrl+C to stop)")
    print("⚠️ Use only on networks you own or have permission to monitor\n")

    # iface can be set explicitly, e.g., iface="eth0" or "lo"
    sniff(prn=analyze_packet, store=False)
