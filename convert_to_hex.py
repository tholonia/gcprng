#!/usr/bin/env python3
"""
Convert existing .bin files to .hex, .asc, binary digit (.bin), and decimal (.dec) files
Note: This converts raw binary files. The output .bin file will contain binary digits as text.
"""
from pathlib import Path
import sys

OUTPUT_DIR = Path("/home/jw/nvm/rng_captures")

def convert_bin_to_hex_ascii_binary_and_decimal(bin_file):
    """Convert a binary file to hex, ASCII, binary digit, and decimal formats"""
    # Use different naming to avoid overwriting the original binary file
    base_name = bin_file.stem
    hex_file = bin_file.parent / f"{base_name}.hex"
    ascii_file = bin_file.parent / f"{base_name}.asc"
    binary_file = bin_file.parent / f"{base_name}_binary.bin"  # Different name to avoid conflict
    decimal_file = bin_file.parent / f"{base_name}.dec"
    
    with open(bin_file, 'rb') as f:
        data = f.read()
    
    # Convert to hex string (space-separated bytes)
    hex_data = ' '.join(f'{b:02x}' for b in data) + '\n'
    with open(hex_file, 'w') as f:
        f.write(hex_data)
    
    # Convert to ASCII (replace non-printable chars with '.')
    ascii_data = ''.join(chr(b) if 32 <= b < 127 else '.' for b in data) + '\n'
    with open(ascii_file, 'w') as f:
        f.write(ascii_data)
    
    # Convert to binary digits (space-separated 8-bit binary strings)
    binary_data = ' '.join(f'{b:08b}' for b in data) + '\n'
    with open(binary_file, 'w') as f:
        f.write(binary_data)
    
    # Convert to decimal (space-separated decimal values)
    decimal_data = ' '.join(str(b) for b in data) + '\n'
    with open(decimal_file, 'w') as f:
        f.write(decimal_data)
    
    print(f"Converted: {bin_file.name} -> {hex_file.name}, {ascii_file.name}, {binary_file.name}, & {decimal_file.name} ({len(data)} bytes)")

if __name__ == '__main__':
    # Convert all .bin files in the output directory
    bin_files = list(OUTPUT_DIR.glob("*.bin"))
    
    if not bin_files:
        print(f"No .bin files found in {OUTPUT_DIR}")
        sys.exit(0)
    
    print(f"Found {len(bin_files)} .bin file(s) to convert...\n")
    
    for bin_file in sorted(bin_files):
        convert_bin_to_hex_ascii_binary_and_decimal(bin_file)
    
    print(f"\nConversion complete!")

