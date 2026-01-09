#!/usr/bin/env python3
"""
Decode a hexdump of a pcap packet
"""
import struct
from datetime import datetime

# Hexdump data (little-endian format from hexdump output)
hex_data = """
0000000 c3d4 a1b2 0002 0004 0000 0000 0000 0000
0000010 ffff 0000 0001 0000 3df3 6961 caf6 0007
0000020 003c 0000 003c 0000 ffff ffff ffff 039e
0000030 408e 7b3a 0608 0100 0008 0406 0100 0398
0000040 408e 7a3a a8c0 2001 0000 0000 0000 a8c0
0000050 1601 0000 0000 0000 0000 0000 0000 0000
0000060 0000 0000
"""

def parse_hexdump(hex_str):
    """Convert hexdump format to bytes"""
    lines = hex_str.strip().split('\n')
    data = []
    for line in lines:
        if not line.strip():
            continue
        # Skip address column, get hex pairs
        parts = line.split()[1:]  # Skip first column (address)
        for part in parts:
            # hexdump shows as big-endian pairs, but pcap is little-endian
            # Each part is like "c3d4" which represents bytes c3 d4
            # But in little-endian format, it's actually stored as d4 c3
            # Actually, hexdump -C would show bytes in order, but regular hexdump
            # shows words in native byte order. Let me parse carefully.
            if len(part) == 4:
                # Two bytes: swap for little-endian
                byte1 = int(part[2:4], 16)
                byte2 = int(part[0:2], 16)
                data.append(byte1)
                data.append(byte2)
    return bytes(data)

def decode_pcap_header(data):
    """Decode pcap file header (24 bytes)"""
    magic, version_major, version_minor, tz, sigfigs, snaplen, network = struct.unpack('<I H H I I I I', data[:24])
    
    print("=== PCAP FILE HEADER ===")
    print(f"Magic number: 0x{magic:08x} {'(pcap)' if magic == 0xa1b2c3d4 else '(pcap-ng)'}")
    print(f"Version: {version_major}.{version_minor}")
    print(f"Timezone: {tz}")
    print(f"Timestamp accuracy: {sigfigs}")
    print(f"Snaplen: {snaplen}")
    print(f"Data link type: {network} ({'Ethernet' if network == 1 else 'Other'})")
    print()
    return data[24:]

def decode_packet_header(data):
    """Decode packet header (16 bytes)"""
    ts_sec, ts_usec, incl_len, orig_len = struct.unpack('<I I I I', data[:16])
    
    timestamp = ts_sec + ts_usec / 1_000_000
    dt = datetime.fromtimestamp(ts_sec)
    
    print("=== PACKET HEADER ===")
    print(f"Timestamp: {dt} ({ts_sec}.{ts_usec:06d})")
    print(f"Captured length: {incl_len} bytes")
    print(f"Original length: {orig_len} bytes")
    print()
    return data[16:16+incl_len]

def decode_ethernet(data):
    """Decode Ethernet frame"""
    dst_mac = ':'.join(f'{b:02x}' for b in data[0:6])
    src_mac = ':'.join(f'{b:02x}' for b in data[6:12])
    ethertype = struct.unpack('>H', data[12:14])[0]
    
    print("=== ETHERNET FRAME ===")
    print(f"Destination MAC: {dst_mac}")
    print(f"Source MAC: {src_mac}")
    print(f"EtherType: 0x{ethertype:04x} ({'ARP' if ethertype == 0x0806 else 'IPv4' if ethertype == 0x0800 else 'Other'})")
    print()
    return data[14:], ethertype

def decode_arp(data):
    """Decode ARP packet"""
    hw_type, proto_type, hw_len, proto_len, opcode = struct.unpack('>H H B B H', data[:8])
    
    sender_mac = ':'.join(f'{b:02x}' for b in data[8:14])
    sender_ip = '.'.join(str(b) for b in data[14:18])
    target_mac = ':'.join(f'{b:02x}' for b in data[18:24])
    target_ip = '.'.join(str(b) for b in data[24:28])
    
    print("=== ARP PACKET ===")
    print(f"Hardware type: {hw_type} ({'Ethernet' if hw_type == 1 else 'Other'})")
    print(f"Protocol type: 0x{proto_type:04x} ({'IPv4' if proto_type == 0x0800 else 'Other'})")
    print(f"Hardware address length: {hw_len}")
    print(f"Protocol address length: {proto_len}")
    print(f"Operation: {opcode} ({'Request' if opcode == 1 else 'Reply' if opcode == 2 else 'Other'})")
    print(f"Sender MAC: {sender_mac}")
    print(f"Sender IP: {sender_ip}")
    print(f"Target MAC: {target_mac}")
    print(f"Target IP: {target_ip}")
    print()
    
    return data[28:]

if __name__ == '__main__':
    # Parse the hexdump
    raw_data = parse_hexdump(hex_data)
    
    print(f"Total data length: {len(raw_data)} bytes\n")
    
    # Decode pcap header
    remaining = decode_pcap_header(raw_data)
    
    # Decode packet header
    packet_data = decode_packet_header(remaining)
    
    # Decode Ethernet frame
    payload, ethertype = decode_ethernet(packet_data)
    
    # Decode ARP if it's an ARP packet
    if ethertype == 0x0806:
        arp_data = decode_arp(payload)
        
        print("=== DATA BREAKDOWN ===")
        print(f"Ethernet header: 14 bytes (addressing/routing)")
        print(f"ARP payload: 28 bytes (THE ACTUAL DATA BEING TRANSFERRED)")
        print(f"Ethernet padding: {len(payload) - 28} bytes (zeros to meet 60-byte minimum)")
        print()
        print("=== THE ACTUAL DATA (ARP Information) ===")
        print("This ARP request is asking: 'Who has IP address 192.168.1.22?'")
        print("The data being transferred is:")
        print("  - Sender's identity: IP 192.168.1.32, MAC 98:03:8e:40:3a:7a")
        print("  - Question: What is the MAC address for IP 192.168.1.22?")
        print()
        print("Note: ARP packets are control/management packets.")
        print("They don't carry application data - the ARP information IS the data.")
        print("For application data, you'd need to capture TCP/UDP packets (EtherType 0x0800).")
        
        if len(arp_data) > 0:
            print(f"\nRemaining padding ({len(arp_data)} bytes): {arp_data.hex()}")
    else:
        print(f"Remaining payload ({len(payload)} bytes): {payload.hex()}")

