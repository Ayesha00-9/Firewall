"""Inspect an offline raw IPv4 TCP SYN for policy replay (no transmission)."""
from ipaddress import IPv4Address
from policy import Event

def inspect_syn(packet, services, timestamp):
    """services maps (destination IP, port) to logical listener name."""
    if len(packet)<20 or packet[0]>>4 != 4:
        return None
    start=(packet[0]&15)*4
    size=int.from_bytes(packet[2:4],'big')
    if start<20 or size>len(packet) or start+20>size or packet[9]!=6:
        return None
    if int.from_bytes(packet[6:8],'big') & 0x3fff:
        return None
    tcp=packet[start:size]
    header=(tcp[12]>>4)*4
    if header<20 or header>len(tcp) or tcp[13]&0x17!=2:
        return None
    service=services.get((str(IPv4Address(packet[16:20])),int.from_bytes(tcp[2:4],'big')))
    if service is not None:
        return Event(str(IPv4Address(packet[12:16])),service,timestamp)
