#! /home/jw/miniforge3/bin/python
from scapy.all import sniff, IP, TCP, UDP, Raw
from datetime import datetime
from pathlib import Path
import argparse
import sys
import signal

# ====== CONFIG ======
RNG_IP = "192.168.1.32"
INTERFACE = "enp4s0"
OUTPUT_DIR = Path("/home/jw/nvm/rng_captures")
DEBUG_MODE = False  # Set to True to see ALL packets (not just from RNG_IP)
SAVE_ALL_DATA_PACKETS = True  # Save all packets with payload data (not just RNG packets)
STRIP_PROTOCOL_HEADER = True  # Strip protocol headers and save only random data
FILTER_NON_RANDOM = True  # Filter out HTTP/UPnP and other non-random protocol packets
MIN_RANDOM_DATA_SIZE = 8  # Minimum size of random data to save (filters out very short/incomplete packets)
MIN_DATA_SIZE_TO_SAVE = 32  # Only save data if random data size >= this (None to save all)
USE_NORMALIZATION = False  # Set to True to use normalization (may cause clustering). Modulo is recommended for GCP2
USE_XOR_INSTEAD_OF_SUM = False  # If True, XOR all bytes instead of summing (may preserve more randomness)
# ====================

OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

# Parse command line arguments
parser = argparse.ArgumentParser(description='Capture and process RNG data packets')
parser.add_argument('-n', '--max-packets', type=int, default=0,
                    help='Maximum number of packets to save (0 = unlimited, default: 0)')
args = parser.parse_args()

MAX_PACKETS_TO_SAVE = args.max_packets  # 0 means unlimited
packet_counter = 0
saved_packet_count = 0

# GCP2-specific statistics
gcp2_packet_stats = {
    'total_gcp2_packets': 0,
    'flag_0_packets': 0,
    'flag_1_packets': 0,
    'total_random_bytes': 0,
    'packet_sizes': []
}

def extract_payload(pkt):
    """Extract payload data from packet"""
    # Check for Raw layer (actual payload) - this is the most common case
    if pkt.haslayer(Raw):
        return bytes(pkt[Raw].load)
    
    # For TCP/UDP packets, try to get payload from the transport layer
    if pkt.haslayer(TCP):
        payload = pkt[TCP].payload
        if payload and len(payload) > 0:
            try:
                return bytes(payload)
            except:
                pass
    
    if pkt.haslayer(UDP):
        payload = pkt[UDP].payload
        if payload and len(payload) > 0:
            try:
                return bytes(payload)
            except:
                pass
    
    return None

def is_non_random_packet(payload_data):
    """Check if packet contains non-random protocol data (HTTP/UPnP/etc)"""
    if len(payload_data) < 10:
        return False
    
    # Check for HTTP/UPnP patterns
    payload_str = payload_data[:200].decode('ascii', errors='ignore').upper()
    
    # HTTP methods
    if payload_data[:4] == b'HTTP' or payload_data[:3] == b'GET' or payload_data[:4] == b'POST':
        return True
    
    # UPnP/SSDP patterns
    if 'NOTIFY' in payload_str or 'HTTP/1.1' in payload_str or 'UPNP' in payload_str:
        return True
    if 'HOST:' in payload_str or 'SERVER:' in payload_str or 'LOCATION:' in payload_str:
        return True
    
    return False

def extract_random_data(payload_data):
    """Extract random data by stripping protocol headers (GCP2-optimized)"""
    global gcp2_packet_stats
    data = payload_data
    header_end = None
    is_gcp2_packet = False
    gcp2_flag = None
    
    # Pattern 1: GCP2 "23 3 3 0" or "23 3 3 1" header pattern
    # Format: [0x17 0x03 0x03] [flag: 0/1] [length?] [data...]
    # This looks like a TLS-like header (0x17 0x03 0x03 = TLS Application Data)
    # For GCP2, byte 4 might be a length field, but we'll be more flexible
    if len(data) >= 5 and data[0] == 0x17 and data[1] == 0x03 and data[2] == 0x03:
        # Found GCP2 "23 3 3" pattern
        is_gcp2_packet = True
        gcp2_flag = data[3]  # Flag byte (0 or 1)
        
        # Track GCP2 statistics
        gcp2_packet_stats['total_gcp2_packets'] += 1
        if gcp2_flag == 0:
            gcp2_packet_stats['flag_0_packets'] += 1
        elif gcp2_flag == 1:
            gcp2_packet_stats['flag_1_packets'] += 1
        
        # Check if byte 4 might be a length field (common in network protocols)
        # If byte 4 is reasonable (< 200), it might indicate payload length
        # Otherwise, just skip the 5-byte header
        if len(data) > 5 and data[4] < 200:
            # Byte 4 might be length - skip header + length byte = 5 bytes
            header_end = 5
        else:
            # Standard 5-byte header skip
            header_end = 5
    elif len(data) >= 4 and data[0] == 0x17 and data[1] == 0x03 and data[2] == 0x03:
        # Incomplete GCP2 header, but still has "23 3 3"
        is_gcp2_packet = True
        header_end = 4
    
    # Pattern 2: "/discover/" pattern
    if header_end is None:
        try:
            discover_pattern = b'/discover/'
            pattern_pos = data.find(discover_pattern)
            
            if pattern_pos != -1:
                # Found the pattern, now find where the ASCII string ends (null terminator)
                for i in range(pattern_pos, min(pattern_pos + 100, len(data))):
                    if data[i] == 0x00:
                        if i + 1 < len(data):
                            next_byte = data[i + 1]
                            if next_byte not in [0x00, 0x01, 0x02, 0x03, 0x04]:
                                header_end = i + 1
                                break
        except:
            pass
    
    # Fallback: Look for null byte followed by non-ASCII data
    if header_end is None:
        for i in range(min(100, len(data) - 4)):
            if data[i] == 0x00 and i > 10:
                next_bytes = data[i+1:i+5]
                if len(next_bytes) >= 4:
                    non_printable = sum(1 for b in next_bytes if b < 32 or b >= 127)
                    if non_printable >= 3:
                        header_end = i + 1
                        break
    
    if header_end and header_end < len(data) and header_end > 0:
        random_data = data[header_end:]
        header_data = data[:header_end]
        
        # Track GCP2 packet statistics
        if is_gcp2_packet:
            gcp2_packet_stats['total_random_bytes'] += len(random_data)
            gcp2_packet_stats['packet_sizes'].append(len(random_data))
        
        return random_data, header_data, is_gcp2_packet, gcp2_flag
    
    # If no header detected, assume all data is random
    return payload_data, None, False, None

def print_gcp2_statistics():
    """Print GCP2-specific statistics"""
    if gcp2_packet_stats['total_gcp2_packets'] > 0:
        print("\n" + "=" * 60)
        print("GCP2 Packet Statistics:")
        print("=" * 60)
        print(f"Total GCP2 packets detected: {gcp2_packet_stats['total_gcp2_packets']}")
        print(f"  Flag 0 packets: {gcp2_packet_stats['flag_0_packets']}")
        print(f"  Flag 1 packets: {gcp2_packet_stats['flag_1_packets']}")
        print(f"Total random bytes extracted: {gcp2_packet_stats['total_random_bytes']}")
        if gcp2_packet_stats['packet_sizes']:
            sizes = gcp2_packet_stats['packet_sizes']
            print(f"Packet size range: {min(sizes)} - {max(sizes)} bytes")
            print(f"Average packet size: {sum(sizes) / len(sizes):.1f} bytes")
        print("=" * 60 + "\n")

def signal_handler(sig, frame):
    """Handle Ctrl+C gracefully"""
    print("\n\n[!] Capture interrupted by user")
    print_gcp2_statistics()
    sys.exit(0)

def normalize_sum(total_sum, data_length):
    """Normalize sum to 0-255 range based on packet size"""
    if data_length == 0:
        return 0
    
    # For a packet of N bytes:
    # - Minimum possible sum: 0 (all bytes are 0)
    # - Maximum possible sum: N * 255 (all bytes are 255)
    # Normalize: (sum / (N * 255)) * 255, then round to nearest integer
    max_possible_sum = data_length * 255
    
    if max_possible_sum == 0:
        return 0
    
    # Normalize to 0-255 range
    normalized = (total_sum / max_possible_sum) * 255
    
    # Round to nearest integer and clamp to 0-255
    normalized_value = max(0, min(255, round(normalized)))
    
    return int(normalized_value)

def save_payload_data(payload_data, timestamp, random_only=None):
    """Sum all hex values, reduce by modulo or normalization, and append hex and decimal values to stream files"""
    # Determine which data to process
    if random_only is not None and STRIP_PROTOCOL_HEADER:
        data_to_process = random_only
    else:
        data_to_process = payload_data
    
    # Extract value using sum or XOR
    data_length = len(data_to_process)
    
    if USE_XOR_INSTEAD_OF_SUM:
        # XOR all bytes (may preserve more randomness than sum)
        value = 0
        for byte in data_to_process:
            value ^= byte
        reduced_value = value  # XOR result is already 0-255
    else:
        # Sum all hex/byte values
        total_sum = sum(data_to_process)
        
        # Reduce value to 0-255 range
        if USE_NORMALIZATION:
            # Use normalization (may cause clustering with similar packets)
            reduced_value = normalize_sum(total_sum, data_length)
        else:
            # Use modulo (wraps around, recommended for GCP2)
            reduced_value = total_sum % 256
    
    # Append hex value to stream file (one value per line)
    hex_stream_filename = OUTPUT_DIR / "rng_stream.hex"
    with open(hex_stream_filename, 'a') as f:
        f.write(f"{reduced_value:02x}\n")
    
    # Append decimal value to stream file (one value per line)
    dec_stream_filename = OUTPUT_DIR / "rng_stream.dec"
    with open(dec_stream_filename, 'a') as f:
        f.write(f"{reduced_value}\n")
    
    return [hex_stream_filename, dec_stream_filename]

def handle_packet(pkt):
    global packet_counter, saved_packet_count
    
    # Skip ARP packets - they don't carry data
    if pkt.haslayer('ARP'):
        return
    
    # Extract payload - only process packets with data
    payload = extract_payload(pkt)
    
    # Only save and report packets with payload data
    if not payload or len(payload) == 0:
        return
    
    # Filter out non-random protocol packets (HTTP/UPnP/etc) if enabled
    if FILTER_NON_RANDOM and is_non_random_packet(payload):
        return  # Skip this packet
    
    # Get timestamp
    timestamp = datetime.fromtimestamp(pkt.time)
    time_str = timestamp.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
    
    # Increment packet counter
    packet_counter += 1
    
    # Extract random data (strip protocol headers if enabled)
    random_data, header_data, is_gcp2, gcp2_flag = extract_random_data(payload)
    
    # Determine which data to check/save
    if STRIP_PROTOCOL_HEADER and header_data is not None:
        data_to_check = random_data
        header_len = len(header_data)
        random_len = len(random_data)
        
        # Filter out very short packets (likely incomplete or control packets)
        if len(data_to_check) < MIN_RANDOM_DATA_SIZE:
            return  # Skip this packet - too short
        
        # Filter by minimum data size to save (if configured)
        if MIN_DATA_SIZE_TO_SAVE is not None and len(random_data) < MIN_DATA_SIZE_TO_SAVE:
            return  # Skip this packet - data size below threshold
        
        # Check if we've reached the packet limit
        if MAX_PACKETS_TO_SAVE > 0 and saved_packet_count >= MAX_PACKETS_TO_SAVE:
            print(f"\n[!] Reached packet limit ({MAX_PACKETS_TO_SAVE}). Stopping capture.")
            print_gcp2_statistics()
            sys.exit(0)
        
        # Calculate value using sum or XOR
        if USE_XOR_INSTEAD_OF_SUM:
            value = 0
            for byte in random_data:
                value ^= byte
            reduced_value = value
            value_str = f"XOR: {value}"
        else:
            total_sum = sum(random_data)
            if USE_NORMALIZATION:
                reduced_value = normalize_sum(total_sum, len(random_data))
            else:
                reduced_value = total_sum % 256
            value_str = f"Sum: {total_sum}"
        
        gcp2_info = f" [GCP2-F{gcp2_flag}]" if is_gcp2 and gcp2_flag is not None else ""
        print(f"Packet #{packet_counter} | {time_str} | Total: {len(payload)} bytes (Header: {header_len}, Random: {random_len}){gcp2_info} | {value_str} → {reduced_value} (0x{reduced_value:02x}) | Saved: {saved_packet_count + 1}/{MAX_PACKETS_TO_SAVE if MAX_PACKETS_TO_SAVE > 0 else '∞'}")
        # Save random data only
        save_payload_data(payload, timestamp, random_only=random_data)
        saved_packet_count += 1
    else:
        data_to_check = payload
        # Also filter full payload if too short
        if len(data_to_check) < MIN_RANDOM_DATA_SIZE:
            return  # Skip this packet - too short
        
        # Filter by minimum data size to save (if configured)
        if MIN_DATA_SIZE_TO_SAVE is not None and len(payload) < MIN_DATA_SIZE_TO_SAVE:
            return  # Skip this packet - data size below threshold
        
        # Check if we've reached the packet limit
        if MAX_PACKETS_TO_SAVE > 0 and saved_packet_count >= MAX_PACKETS_TO_SAVE:
            print(f"\n[!] Reached packet limit ({MAX_PACKETS_TO_SAVE}). Stopping capture.")
            print_gcp2_statistics()
            sys.exit(0)
        
        # Calculate value using sum or XOR
        if USE_XOR_INSTEAD_OF_SUM:
            value = 0
            for byte in payload:
                value ^= byte
            reduced_value = value
            value_str = f"XOR: {value}"
        else:
            total_sum = sum(payload)
            if USE_NORMALIZATION:
                reduced_value = normalize_sum(total_sum, len(payload))
            else:
                reduced_value = total_sum % 256
            value_str = f"Sum: {total_sum}"
        
        print(f"Packet #{packet_counter} | {time_str} | {len(payload)} bytes | {value_str} → {reduced_value} (0x{reduced_value:02x}) | Saved: {saved_packet_count + 1}/{MAX_PACKETS_TO_SAVE if MAX_PACKETS_TO_SAVE > 0 else '∞'}")
        # Save full payload
        save_payload_data(payload, timestamp, random_only=None)
        saved_packet_count += 1

print("[*] Starting RNG capture...")
print(f"[*] Interface: {INTERFACE}")
if DEBUG_MODE or SAVE_ALL_DATA_PACKETS:
    print(f"[*] Capturing ALL IP packets (not just {RNG_IP})")
    filter_str = "ip and not arp"
else:
    print(f"[*] Filtering: host {RNG_IP} and not arp")
    filter_str = f"host {RNG_IP} and not arp"
if STRIP_PROTOCOL_HEADER:
    print(f"[*] Extracting and saving RANDOM DATA ONLY (protocol headers stripped)")
    if USE_XOR_INSTEAD_OF_SUM:
        print(f"[*] XORing all hex values per packet (may preserve more randomness)")
    elif USE_NORMALIZATION:
        print(f"[*] Summing all hex values per packet, normalizing to 0-255 range (WARNING: may cause clustering)")
    else:
        print(f"[*] Summing all hex values per packet, reducing modulo 256 (recommended)")
    print(f"[*] Appending hex values to: rng_stream.hex (one hex value per line)")
    print(f"[*] Appending decimal values to: rng_stream.dec (one decimal value per line)")
else:
    if USE_XOR_INSTEAD_OF_SUM:
        print(f"[*] XORing all hex values per packet (may preserve more randomness)")
    elif USE_NORMALIZATION:
        print(f"[*] Summing all hex values per packet, normalizing to 0-255 range (WARNING: may cause clustering)")
    else:
        print(f"[*] Summing all hex values per packet, reducing modulo 256 (recommended)")
    print(f"[*] Appending hex values to: rng_stream.hex (one hex value per line)")
    print(f"[*] Appending decimal values to: rng_stream.dec (one decimal value per line)")
if FILTER_NON_RANDOM:
    print(f"[*] Filtering out HTTP/UPnP and other non-random protocol packets")
print(f"[*] Minimum random data size: {MIN_RANDOM_DATA_SIZE} bytes (filters out short/incomplete packets)")
if MIN_DATA_SIZE_TO_SAVE is not None:
    print(f"[*] Only saving packets with data size >= {MIN_DATA_SIZE_TO_SAVE} bytes")
else:
    print(f"[*] Saving all packets (no minimum size filter)")
if MAX_PACKETS_TO_SAVE > 0:
    print(f"[*] Packet limit: {MAX_PACKETS_TO_SAVE} packets (will stop after limit reached)")
else:
    print(f"[*] Packet limit: unlimited")
print(f"[*] Output directory: {OUTPUT_DIR}")
print(f"[*] Waiting for data packets...\n")

# Register signal handler for graceful shutdown
signal.signal(signal.SIGINT, signal_handler)

try:
    sniff(
        iface=INTERFACE,
        filter=filter_str,  # Only IP packets, skip ARP
        prn=handle_packet,
        store=False
    )
except KeyboardInterrupt:
    signal_handler(None, None)
finally:
    print_gcp2_statistics()
